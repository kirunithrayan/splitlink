//go:build windows

package socks

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"splitlink/internal/ifbind"
)

// Mode is how a server sends its traffic out.
type Mode int

const (
	// ModeNetwork pins outbound sockets to one network (source address
	// plus IP_UNICAST_IF). If the network is not Up, requests are refused.
	ModeNetwork Mode = iota
	// ModeDefault uses normal Windows routing (the default network) and
	// the system's DNS.
	ModeDefault
	// ModeBlock refuses every request ("not allowed").
	ModeBlock
)

// Binding says how outbound traffic leaves. It is replaced atomically when
// the app is switched or its network's addresses change.
type Binding struct {
	Mode     Mode
	Name     string // route label for logs: network name, "default" or "blocked"
	GUID     string
	Up       bool
	IfIndex4 uint32
	IfIndex6 uint32
	Src4     netip.Addr // invalid if the network has no usable IPv4
	Src6     netip.Addr // invalid if the network has no global IPv6
	DNS      []netip.Addr
	// Why explains a refusal (for example "WiFi is not connected; the rule
	// blocks the app when its network is down").
	Why string
}

// Has4 reports whether IPv4 traffic can be sent.
func (b Binding) Has4() bool {
	switch b.Mode {
	case ModeDefault:
		return true
	case ModeBlock:
		return false
	}
	return b.Up && b.Src4.IsValid()
}

// Has6 reports whether IPv6 traffic can be sent. In ModeDefault Windows
// decides (and fails at once if it has no IPv6 route).
func (b Binding) Has6() bool {
	switch b.Mode {
	case ModeDefault:
		return true
	case ModeBlock:
		return false
	}
	return b.Up && b.Src6.IsValid()
}

// carries reports whether sessions can use this binding at all.
func (b *Binding) carries() bool {
	return b.Mode == ModeDefault || b.Mode == ModeNetwork && b.Up
}

func (b Binding) has(ip netip.Addr) bool {
	if ip.Is4() {
		return b.Has4()
	}
	return b.Has6()
}

// Stats are live counters for one server.
type Stats struct {
	TCPActive, TCPTotal, TCPFailed atomic.Int64
	TCPUp, TCPDown                 atomic.Int64 // bytes client->remote, remote->client
	UDPActive, UDPTotal            atomic.Int64
	UDPUp, UDPDown                 atomic.Int64
	UDPDropped                     atomic.Int64
}

// Session kinds tracked by a server.
type connKind int

const (
	kindPending connKind = iota // client connection still in the handshake
	kindTCP                     // client side of a CONNECT session
	kindUDP                     // control connection of a UDP association
	kindAux                     // outbound sockets
	kindRelay                   // client-facing sockets of UDP associations
)

// Server is one SOCKS5 listener. SplitLink runs one per managed app; its
// Binding is the app's current route.
type Server struct {
	// Label names the server in logs (the app's name).
	Label string
	// Logf receives failures (always) and per-connection lines (Verbose).
	Logf    func(format string, args ...any)
	Verbose bool
	// OnRefused, if set, is called for every attempt that a rule or a
	// missing network stopped.
	OnRefused func(b Binding)
	// Resolve replaces network-DNS resolution (used by tests).
	Resolve func(ctx context.Context, host string, b *Binding) ([]netip.Addr, error)
	// DialTimeout bounds each outbound connection attempt (default 10s).
	DialTimeout time.Duration
	// HalfOpenIdle ends a TCP session once one side has finished and the
	// other has sent nothing for this long (default 30s), so a peer that
	// never closes cannot leave a session stuck.
	HalfOpenIdle time.Duration

	Stats Stats

	binding atomic.Pointer[Binding]
	ln      net.Listener
	mu      sync.Mutex
	conns   map[io.Closer]connKind
	assocs  map[*association]struct{}
	// refusals is what refused has logged lately, by reason.
	refusals map[string]*refusal
	closed   bool
	wg       sync.WaitGroup
}

// NewServer returns a server for the given binding.
func NewServer(b Binding) *Server {
	s := &Server{conns: map[io.Closer]connKind{}, assocs: map[*association]struct{}{}, Logf: func(string, ...any) {}}
	s.binding.Store(&b)
	return s
}

// SetBinding replaces the binding without touching existing sessions; new
// connections use it immediately. Use it for changes that do not move the
// app (a new DNS server list).
func (s *Server) SetBinding(b Binding) { s.binding.Store(&b) }

// Switch replaces the binding and takes every session off the old route.
// The listener stays open. It returns how many TCP and UDP sessions there
// were.
//
// TCP connections cannot change address, so they are reset and the app
// reconnects through the new route. A UDP association stays open towards
// the app while its outbound sockets are replaced: the app's next datagram
// leaves through the new network. Closing it instead would only add
// silence, because a redirector hides the SOCKS5 session from the app and
// takes seconds to notice that it ended. If the new route carries nothing
// (blocked, or its network is down), associations are closed too.
//
// A session that is still being set up when Switch runs is not missed: its
// client connection is tracked from the moment it is accepted, before the
// binding is read, and an association reads the binding again when it
// registers.
func (s *Server) Switch(b Binding) (tcp, udp int) {
	s.binding.Store(&b)
	s.mu.Lock()
	defer s.mu.Unlock()
	move := b.carries()
	for _, k := range s.conns {
		switch k {
		case kindTCP:
			tcp++
		case kindUDP:
			udp++
		}
	}
	s.abortAll(func(k connKind) bool { return move && (k == kindUDP || k == kindRelay) })
	if move {
		for a := range s.assocs {
			a.rebind(&b)
		}
	}
	return tcp, udp
}

// abortAll resets every connection keep does not want, the apps' side
// first: if an outbound socket went first, its relay could end the app's
// side normally before the reset. The caller holds s.mu.
func (s *Server) abortAll(keep func(connKind) bool) {
	for _, outbound := range []bool{false, true} {
		for c, k := range s.conns {
			if (k == kindAux) == outbound && !keep(k) {
				abort(c)
			}
		}
	}
}

// abort closes a connection with a reset, not a normal end: the app must
// not take a cut connection for a finished one, and a redirector drops a
// session that was reset at once but waits seconds after a normal close.
func abort(c io.Closer) {
	if t, ok := c.(*net.TCPConn); ok {
		t.SetLinger(0)
	}
	c.Close()
}

// Sessions returns how many TCP and UDP sessions are open now.
func (s *Server) Sessions() (tcp, udp int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.conns {
		switch k {
		case kindTCP:
			tcp++
		case kindUDP:
			udp++
		}
	}
	return tcp, udp
}

// tracked is the number of open sockets the server holds (tests use it to
// look for leaks).
func (s *Server) tracked() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.conns)
}

// Binding returns the current binding.
func (s *Server) Binding() Binding { return *s.binding.Load() }

// Listen opens the listening socket. Only loopback addresses are accepted,
// so other machines can never use the proxy.
func (s *Server) Listen(addr string) error {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return fmt.Errorf("listen address %q: %w", addr, err)
	}
	if !ap.Addr().IsLoopback() {
		return fmt.Errorf("refusing to listen on %s: SplitLink proxies listen on loopback only", addr)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	s.ln = ln
	return nil
}

// Addr returns the listening address.
func (s *Server) Addr() netip.AddrPort {
	return s.ln.Addr().(*net.TCPAddr).AddrPort()
}

// Serve accepts connections until Close.
func (s *Server) Serve() error {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		if !s.track(c, kindPending) {
			c.Close()
			return nil
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer s.untrack(c)
			defer c.Close()
			s.handle(c)
		}()
	}
}

// Close stops the listener and closes every active connection.
func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	s.abortAll(func(connKind) bool { return false })
	s.mu.Unlock()
	var err error
	if s.ln != nil {
		err = s.ln.Close()
	}
	s.wg.Wait()
	return err
}

func (s *Server) track(c io.Closer, k connKind) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.conns[c] = k
	return true
}

// mark sets the kind of a tracked connection; false if it was closed
// meanwhile (by Switch or Close).
func (s *Server) mark(c io.Closer, k connKind) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.conns[c]; !ok {
		return false
	}
	s.conns[c] = k
	return true
}

func (s *Server) prefix(b *Binding) string {
	if s.Label == "" {
		return "[" + b.Name + "]"
	}
	return "[" + s.Label + " via " + b.Name + "]"
}

func (s *Server) untrack(c io.Closer) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func (s *Server) vlog(format string, a ...any) {
	if s.Verbose {
		s.Logf(format, a...)
	}
}

// Refused reports that something else stopped the app because its binding
// carries nothing: such an attempt never reaches the server.
func (s *Server) Refused(proto string) {
	if b := s.binding.Load(); !b.carries() {
		s.refused(b, proto)
	}
}

// refused logs that a rule or a missing network stopped an app. Apps retry
// many times a second, so the same reason is logged once per refusalEvery,
// with a count of the attempts in between.
func (s *Server) refused(b *Binding, proto string) {
	if s.OnRefused != nil {
		s.OnRefused(*b)
	}
	why := orWhy(b.Why, b.Name+" is not connected")
	if b.Mode == ModeBlock {
		why = orWhy(b.Why, "blocked by its rule")
	}
	key := proto + why
	s.mu.Lock()
	if s.refusals == nil {
		s.refusals = map[string]*refusal{}
	}
	r := s.refusals[key]
	if r == nil {
		r = &refusal{}
		s.refusals[key] = r
	}
	if time.Since(r.logged) < refusalEvery {
		r.more++
		s.mu.Unlock()
		return
	}
	more := r.more
	*r = refusal{logged: time.Now()}
	s.mu.Unlock()
	if more > 0 {
		s.Logf("%s %s refused: %s (%d more attempts since the last message)", s.prefix(b), proto, why, more)
		return
	}
	s.Logf("%s %s refused: %s", s.prefix(b), proto, why)
}

const refusalEvery = 30 * time.Second

type refusal struct {
	logged time.Time
	more   int
}

func (s *Server) handle(c net.Conn) {
	c.SetDeadline(time.Now().Add(15 * time.Second))
	methods, err := ReadGreeting(c)
	if err != nil {
		return
	}
	if !slices.Contains(methods, MethodNoAuth) {
		c.Write([]byte{Version5, MethodNoAcceptable})
		return
	}
	if _, err := c.Write([]byte{Version5, MethodNoAuth}); err != nil {
		return
	}
	cmd, addr, err := ReadRequest(c)
	if err != nil {
		var at errAtyp
		if errors.As(err, &at) {
			WriteReply(c, RepAddrNotSupported, Addr{})
		}
		return
	}
	switch cmd {
	case CmdConnect:
		s.connect(c, addr)
	case CmdUDPAssociate:
		s.udpAssociate(c, addr)
	default:
		WriteReply(c, RepCommandNotSupported, Addr{})
	}
}

// ---- CONNECT ----

func (s *Server) connect(c net.Conn, target Addr) {
	b := s.binding.Load()
	s.Stats.TCPTotal.Add(1)
	start := time.Now()
	fail := func(rep byte, why string) {
		s.Stats.TCPFailed.Add(1)
		WriteReply(c, rep, Addr{})
		s.Logf("%s CONNECT %s failed: %s (%s)", s.prefix(b), target, RepText(rep), why)
	}
	switch {
	case b.Mode == ModeBlock:
		s.Stats.TCPFailed.Add(1)
		WriteReply(c, RepNotAllowed, Addr{})
		s.refused(b, "TCP")
		return
	case b.Mode == ModeNetwork && !b.Up:
		s.Stats.TCPFailed.Add(1)
		WriteReply(c, RepNetworkUnreachable, Addr{})
		s.refused(b, "TCP")
		return
	}

	var candidates []netip.Addr
	if target.Domain == "" {
		if !b.has(target.IP) {
			fam := "IPv4"
			if target.IP.Is6() {
				fam = "IPv6"
			}
			fail(RepNetworkUnreachable, b.Name+" has no "+fam)
			return
		}
		candidates = []netip.Addr{target.IP}
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		ips, err := s.resolve(ctx, target.Domain, b)
		cancel()
		if err != nil {
			fail(RepHostUnreachable, "DNS on "+b.Name+": "+err.Error())
			return
		}
		candidates = orderCandidates(ips, b)
		if len(candidates) == 0 {
			fail(RepNetworkUnreachable, fmt.Sprintf("%s resolves only to address families %s lacks", target.Domain, b.Name))
			return
		}
	}

	timeout := s.DialTimeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	var out net.Conn
	var lastErr error
	for i, ip := range candidates {
		t := timeout
		if i < len(candidates)-1 {
			t = 3 * time.Second // leave time for the next address
		}
		out, lastErr = s.dial(ip, target.Port, b, t)
		if lastErr == nil {
			break
		}
	}
	if lastErr != nil {
		fail(repFor(lastErr), lastErr.Error())
		return
	}
	defer out.Close()
	if !s.track(out, kindAux) {
		return
	}
	defer s.untrack(out)
	if !s.mark(c, kindTCP) {
		return // switched or closed while connecting
	}

	bound := AddrFrom(out.LocalAddr().(*net.TCPAddr).AddrPort())
	if err := WriteReply(c, RepSucceeded, bound); err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	s.Stats.TCPActive.Add(1)
	defer s.Stats.TCPActive.Add(-1)
	s.vlog("%s CONNECT %s from %s ok in %s", s.prefix(b), target, bound.IP, time.Since(start).Round(time.Millisecond))
	idle := s.HalfOpenIdle
	if idle <= 0 {
		idle = 30 * time.Second
	}
	up, down := relay(c, out, &s.Stats.TCPUp, &s.Stats.TCPDown, idle)
	s.vlog("%s CONNECT %s closed: %d bytes up, %d down", s.prefix(b), target, up, down)
}

func (s *Server) dial(ip netip.Addr, port uint16, b *Binding, timeout time.Duration) (net.Conn, error) {
	network, src, idx := "tcp4", b.Src4, b.IfIndex4
	if ip.Is6() {
		network, src, idx = "tcp6", b.Src6, b.IfIndex6
	}
	d := ifbind.DialerFor(network, src, idx)
	d.Timeout = timeout
	return d.Dial(network, netip.AddrPortFrom(ip, port).String())
}

// orderCandidates keeps the families the network has, IPv4 first. IPv6 is
// the fallback: on the phone tether IPv6 connections were seen to open and
// then carry no data, which a connect-time fallback cannot catch, while
// Windows itself had already stopped handing apps IPv6 addresses.
func orderCandidates(ips []netip.Addr, b *Binding) []netip.Addr {
	var v6, v4 []netip.Addr
	for _, ip := range ips {
		ip = ip.Unmap()
		switch {
		case ip.Is4() && b.Has4():
			v4 = append(v4, ip)
		case ip.Is6() && b.Has6():
			v6 = append(v6, ip)
		}
	}
	return append(v4, v6...)
}

// Windows socket error numbers used to choose a reply code.
const (
	wsaeAddrNotAvail = syscall.Errno(10049)
	wsaeNetDown      = syscall.Errno(10050)
	wsaeNetUnreach   = syscall.Errno(10051)
	wsaeConnRefused  = syscall.Errno(10061)
	wsaeHostDown     = syscall.Errno(10064)
	wsaeHostUnreach  = syscall.Errno(10065)
	wsaeTimedOut     = syscall.Errno(10060)
)

// repFor maps a dial error to a SOCKS reply code.
func repFor(err error) byte {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case wsaeConnRefused:
			return RepConnectionRefused
		case wsaeNetUnreach, wsaeNetDown, wsaeAddrNotAvail:
			return RepNetworkUnreachable
		case wsaeHostUnreach, wsaeHostDown, wsaeTimedOut:
			return RepHostUnreachable
		}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return RepHostUnreachable
	}
	return RepGeneralFailure
}

type countingWriter struct {
	w io.Writer
	n *atomic.Int64
	t int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n.Add(int64(n))
	c.t += int64(n)
	return n, err
}

// relay copies both ways until both directions finish, passing half-closes
// through. It returns bytes client->remote and remote->client.
func relay(client, remote net.Conn, upCtr, downCtr *atomic.Int64, halfOpenIdle time.Duration) (up, down int64) {
	var wg sync.WaitGroup
	var oneDone atomic.Bool
	cp := func(dst, src net.Conn, ctr *atomic.Int64, total *int64) {
		defer wg.Done()
		cw := &countingWriter{w: dst, n: ctr}
		_, err := io.Copy(cw, &idleReader{c: src, half: &oneDone, idle: halfOpenIdle})
		*total = cw.t
		if err != nil || oneDone.Swap(true) {
			// A real error (reset, abort, idle after half-close), or both
			// directions are now done: tear both sides down.
			client.Close()
			remote.Close()
			return
		}
		// This direction ended cleanly: pass the close on and let the
		// other direction finish (bounded by halfOpenIdle).
		if hc, ok := dst.(interface{ CloseWrite() error }); ok {
			hc.CloseWrite()
		} else {
			dst.Close()
		}
		src.SetReadDeadline(time.Now()) // nothing more to read here
		other := remote
		if src == remote {
			other = client
		}
		other.SetReadDeadline(time.Now().Add(halfOpenIdle))
	}
	wg.Add(2)
	go cp(remote, client, upCtr, &up)
	go cp(client, remote, downCtr, &down)
	wg.Wait()
	return up, down
}

// idleReader extends the read deadline before every read once the other
// direction has finished, so a half-closed session ends after a quiet
// period but a long one-way transfer keeps going.
type idleReader struct {
	c    net.Conn
	half *atomic.Bool
	idle time.Duration
}

func (r *idleReader) Read(p []byte) (int, error) {
	if r.half.Load() {
		r.c.SetReadDeadline(time.Now().Add(r.idle))
	}
	return r.c.Read(p)
}

// ---- UDP ASSOCIATE ----

func (s *Server) udpAssociate(c net.Conn, req Addr) {
	b := s.binding.Load()
	switch {
	case b.Mode == ModeBlock:
		WriteReply(c, RepNotAllowed, Addr{})
		s.refused(b, "UDP")
		return
	case b.Mode == ModeNetwork && !b.Up:
		WriteReply(c, RepNetworkUnreachable, Addr{})
		s.refused(b, "UDP")
		return
	}
	clientIP := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	relayConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: clientIP.AsSlice()})
	if err != nil {
		WriteReply(c, RepGeneralFailure, Addr{})
		return
	}
	if !s.track(relayConn, kindRelay) {
		relayConn.Close()
		return
	}
	defer s.untrack(relayConn)

	a := &association{s: s, relay: relayConn, clientIP: clientIP, cache: map[string]dnsEntry{}}
	if b = s.register(a, c); b == nil {
		relayConn.Close()
		return // switched to a route that carries nothing, or closed
	}
	defer s.unregister(a)
	if req.Domain == "" && req.IP.IsValid() && !req.IP.IsUnspecified() && req.Port != 0 {
		a.fixedClient = netip.AddrPortFrom(req.IP, req.Port)
	}
	bound := AddrFrom(relayConn.LocalAddr().(*net.UDPAddr).AddrPort())
	if err := WriteReply(c, RepSucceeded, bound); err != nil {
		relayConn.Close()
		return
	}
	c.SetDeadline(time.Time{})
	s.Stats.UDPTotal.Add(1)
	s.Stats.UDPActive.Add(1)
	defer s.Stats.UDPActive.Add(-1)
	s.vlog("%s UDP ASSOCIATE relay %s for %s", s.prefix(b), bound, c.RemoteAddr())

	done := make(chan struct{})
	go func() {
		a.clientLoop()
		close(done)
	}()
	// The association lives as long as the TCP control connection.
	io.Copy(io.Discard, c)
	a.close()
	<-done
	s.vlog("%s UDP ASSOCIATE %s closed", s.prefix(b), bound)
}

// register makes c the control connection of a and gives a the current
// binding, which may have changed since the request was read. From here on
// Switch moves the association. It returns nil if the session must end.
func (s *Server) register(a *association, c net.Conn) *Binding {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.binding.Load()
	if _, ok := s.conns[c]; !ok || s.closed || !b.carries() {
		return nil
	}
	s.conns[c] = kindUDP
	s.assocs[a] = struct{}{}
	a.b = b
	return b
}

func (s *Server) unregister(a *association) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.assocs, a)
}

type dnsEntry struct {
	ips []netip.Addr
	exp time.Time
}

type association struct {
	s           *Server
	relay       *net.UDPConn
	clientIP    netip.Addr
	fixedClient netip.AddrPort

	mu     sync.Mutex
	b      *Binding       // replaced by rebind
	client netip.AddrPort // learned from the first datagram
	out4   *net.UDPConn
	out6   *net.UDPConn
	// allowed holds the remotes the client has sent to, with the last
	// send time. Only they may send datagrams back (like a home router's
	// NAT). Old entries are pruned so peer-to-peer apps cannot grow it
	// without limit.
	allowed   map[netip.Addr]time.Time
	lastPrune time.Time
	cache     map[string]dnsEntry
	warned6   bool
	closed    bool
	outWG     sync.WaitGroup
}

// Remotes not sent to for this long can no longer send back.
const allowIdle = 5 * time.Minute

func (a *association) allow(ip netip.Addr) {
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.allowed == nil {
		a.allowed = map[netip.Addr]time.Time{}
	}
	a.allowed[ip] = now
	if len(a.allowed) > 1024 && now.Sub(a.lastPrune) > 30*time.Second {
		a.lastPrune = now
		for k, t := range a.allowed {
			if now.Sub(t) > allowIdle {
				delete(a.allowed, k)
			}
		}
	}
}

// rebind moves the association to another network. Its outbound sockets are
// closed, so nothing can arrive from the old network any more, and new ones
// open with the next datagram. Addresses looked up through the old network
// are forgotten.
func (a *association) rebind(b *Binding) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.b = b
	if a.out4 != nil {
		a.out4.Close()
		a.out4 = nil
	}
	if a.out6 != nil {
		a.out6.Close()
		a.out6 = nil
	}
	a.allowed = nil
	a.cache = map[string]dnsEntry{}
	a.warned6 = false
}

func (a *association) binding() *Binding {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.b
}

func (a *association) close() {
	a.mu.Lock()
	a.closed = true
	if a.out4 != nil {
		a.out4.Close()
	}
	if a.out6 != nil {
		a.out6.Close()
	}
	a.mu.Unlock()
	a.relay.Close()
	a.outWG.Wait()
}

func (a *association) clientLoop() {
	buf := make([]byte, 64*1024)
	for {
		n, from, err := a.relay.ReadFromUDPAddrPort(buf)
		if err != nil {
			if isConnReset(err) {
				continue
			}
			return
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		if !a.acceptClient(from) {
			a.s.Stats.UDPDropped.Add(1)
			continue
		}
		dst, payload, err := ParseUDP(buf[:n])
		if err != nil {
			a.s.Stats.UDPDropped.Add(1)
			continue
		}
		ip, ok := a.destination(dst)
		if !ok {
			a.s.Stats.UDPDropped.Add(1)
			continue
		}
		out, err := a.outFor(ip)
		if err != nil {
			a.s.Stats.UDPDropped.Add(1)
			continue
		}
		a.allow(ip)
		if _, err := out.WriteToUDPAddrPort(payload, netip.AddrPortFrom(ip, dst.Port)); err == nil {
			a.s.Stats.UDPUp.Add(int64(len(payload)))
		} else {
			a.s.Stats.UDPDropped.Add(1)
		}
	}
}

// acceptClient enforces that only the client that opened the association
// (same IP as the control connection, and the port it named or first used)
// can send through it.
func (a *association) acceptClient(from netip.AddrPort) bool {
	if from.Addr() != a.clientIP {
		return false
	}
	if a.fixedClient.IsValid() {
		return from == a.fixedClient
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.client.IsValid() {
		a.client = from
		return true
	}
	return a.client == from
}

func (a *association) destination(dst Addr) (netip.Addr, bool) {
	b := a.binding()
	if dst.Domain == "" {
		if !b.has(dst.IP) {
			a.warnFamily(dst.IP)
			return netip.Addr{}, false
		}
		return dst.IP, true
	}
	a.mu.Lock()
	e, ok := a.cache[dst.Domain]
	a.mu.Unlock()
	if !ok || time.Now().After(e.exp) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ips, err := a.s.resolve(ctx, dst.Domain, b)
		cancel()
		if err != nil {
			return netip.Addr{}, false
		}
		e = dnsEntry{ips: orderCandidates(ips, b), exp: time.Now().Add(60 * time.Second)}
		a.mu.Lock()
		moved := a.b != b
		if !moved {
			a.cache[dst.Domain] = e
		}
		a.mu.Unlock()
		if moved {
			return netip.Addr{}, false // answered by the old network
		}
	}
	if len(e.ips) == 0 {
		return netip.Addr{}, false
	}
	return e.ips[0], true // IPv4 first (orderCandidates)
}

func (a *association) warnFamily(ip netip.Addr) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.warned6 {
		return
	}
	a.warned6 = true
	fam := "IPv4"
	if ip.Is6() {
		fam = "IPv6"
	}
	a.s.vlog("%s UDP to %s dropped: %s has no %s", a.s.prefix(a.b), ip, a.b.Name, fam)
}

func (a *association) outFor(ip netip.Addr) (*net.UDPConn, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil, net.ErrClosed
	}
	if !a.b.has(ip) {
		// Moved since destination checked: without an address to bind to,
		// the socket would use whatever network Windows picks.
		return nil, net.ErrClosed
	}
	slot, network, src, idx := &a.out4, "udp4", a.b.Src4, a.b.IfIndex4
	if ip.Is6() {
		slot, network, src, idx = &a.out6, "udp6", a.b.Src6, a.b.IfIndex6
	}
	if *slot != nil {
		return *slot, nil
	}
	c, err := ifbind.ListenUDP(context.Background(), network, src, idx)
	if err != nil {
		a.s.Logf("%s UDP socket on %s failed: %v", a.s.prefix(a.b), src, err)
		return nil, err
	}
	*slot = c
	a.outWG.Add(1)
	go a.remoteLoop(c)
	return c, nil
}

func (a *association) remoteLoop(c *net.UDPConn) {
	defer a.outWG.Done()
	buf := make([]byte, 64*1024)
	pkt := make([]byte, 0, 64*1024+32)
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			if isConnReset(err) {
				continue
			}
			return
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		a.mu.Lock()
		if c != a.out4 && c != a.out6 {
			a.mu.Unlock()
			return // the association moved to another network meanwhile
		}
		t, ok := a.allowed[from.Addr()]
		ok = ok && time.Since(t) < allowIdle
		client := a.client
		if a.fixedClient.IsValid() {
			client = a.fixedClient
		}
		a.mu.Unlock()
		if !ok || !client.IsValid() {
			a.s.Stats.UDPDropped.Add(1)
			continue
		}
		pkt = AppendUDPHeader(pkt[:0], AddrFrom(from))
		pkt = append(pkt, buf[:n]...)
		if _, err := a.relay.WriteToUDPAddrPort(pkt, client); err == nil {
			a.s.Stats.UDPDown.Add(int64(n))
		}
	}
}

// isConnReset is true for the WSAECONNRESET Windows reports on a UDP
// socket after an ICMP port-unreachable; the socket is still usable.
func isConnReset(err error) bool {
	var errno syscall.Errno
	return errors.As(err, &errno) && errno == syscall.Errno(10054)
}

// ---- DNS through the network ----

// Lookup resolves host the way the proxy does: with the network's own DNS
// servers, reached over the network itself.
func (s *Server) Lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return s.resolve(ctx, host, s.binding.Load())
}

// resolve looks up host using the network's own DNS servers, reached over
// the network itself.
func (s *Server) resolve(ctx context.Context, host string, b *Binding) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	if s.Resolve != nil {
		return s.Resolve(ctx, host, b)
	}
	if b.Mode == ModeDefault {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
	var servers []netip.Addr
	for _, d := range b.DNS {
		d = d.Unmap()
		if d.IsLinkLocalUnicast() || d.IsUnspecified() || d.IsLoopback() || strings.HasPrefix(d.String(), "fec0:") {
			continue
		}
		if b.has(d) {
			servers = append(servers, d)
		}
	}
	if len(servers) == 0 {
		return nil, fmt.Errorf("%s has no usable DNS server", b.Name)
	}
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			proto := "udp"
			if strings.HasPrefix(network, "tcp") {
				proto = "tcp"
			}
			var lastErr error
			for _, srv := range servers {
				fam, src, idx := "4", b.Src4, b.IfIndex4
				if srv.Is6() {
					fam, src, idx = "6", b.Src6, b.IfIndex6
				}
				d := ifbind.DialerFor(proto+fam, src, idx)
				d.Timeout = 3 * time.Second
				c, err := d.DialContext(ctx, proto+fam, netip.AddrPortFrom(srv, 53).String())
				if err == nil {
					return c, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
	ips, err := r.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	return ips, nil
}

func orWhy(why, fallback string) string {
	if why != "" {
		return why
	}
	return fallback
}
