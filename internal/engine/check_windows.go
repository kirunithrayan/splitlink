//go:build windows

package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"splitlink/internal/ifbind"
	"splitlink/internal/netinfo"
	"splitlink/internal/socks"
)

// CheckOptions control RunCheck.
type CheckOptions struct {
	DownloadBytes int // 0 skips the download
	DNSQueries    int // UDP burst size (default 300)
	Attempts      int // tries when other apps' traffic hides the result (default 3)
}

// NetCheck is the outcome of checking one network's proxy. Findings are
// sorted into four kinds:
//
//	OK        proven by measurement
//	Network   failed through SplitLink and also directly on the network
//	          (a limit of the network, reported, never worked around)
//	Problems  failed through SplitLink only: a SplitLink fault
//	Unproven  could not be shown either way (for example both adapters
//	          busy with other apps' traffic)
type NetCheck struct {
	Name    string
	GUID    string
	Binding socks.Binding

	Bound4, Bound6 socks.Addr
	Trace4, Trace6 Trace
	STUN           netip.AddrPort
	DNS            UDPBurst
	Download       DownloadResult

	OK, Network, Problems, Unproven []string
}

func (r *NetCheck) ok(f string, a ...any)      { r.OK = append(r.OK, fmt.Sprintf(f, a...)) }
func (r *NetCheck) network(f string, a ...any) { r.Network = append(r.Network, fmt.Sprintf(f, a...)) }
func (r *NetCheck) problem(f string, a ...any) { r.Problems = append(r.Problems, fmt.Sprintf(f, a...)) }
func (r *NetCheck) unproven(f string, a ...any) {
	r.Unproven = append(r.Unproven, fmt.Sprintf(f, a...))
}

// Network names a network to check.
type Network struct {
	GUID string
	Name string
}

// RunCheck starts a temporary app port routed to each network (on free
// 127.0.0.1 ports) and checks them one after another, so one check's
// traffic does not land in another's counters.
func RunCheck(ctx context.Context, nets []Network, adapters []netinfo.Adapter, o CheckOptions) ([]NetCheck, error) {
	if o.DNSQueries == 0 {
		o.DNSQueries = 300
	}
	if o.Attempts == 0 {
		o.Attempts = 3
	}
	names := map[string]string{}
	for _, n := range nets {
		names[strings.ToUpper(n.GUID)] = n.Name
	}
	eng := New()
	eng.NetworkName = func(guid, alias string) string {
		if n := names[strings.ToUpper(guid)]; n != "" {
			return n
		}
		return alias
	}
	eng.SetAdapters(adapters)
	defer eng.Close()
	for i, n := range nets {
		if err := eng.Add(App{ID: fmt.Sprintf("check-%d", i), Name: "check " + n.Name, Route: Via(n.GUID)}); err != nil {
			return nil, err
		}
	}

	m := meter{watch: map[string]netinfo.Adapter{}}
	for _, n := range nets {
		if a, ok := find(adapters, n.GUID); ok {
			m.watch[a.GUID] = a
		}
	}
	var out []NetCheck
	for i := range nets {
		out = append(out, checkOne(ctx, eng.proxy(fmt.Sprintf("check-%d", i)), m, o))
	}
	return out, nil
}

// ---- adapter counters ----

type meter struct{ watch map[string]netinfo.Adapter }

func (m meter) read() map[string]netinfo.Counters {
	c := map[string]netinfo.Counters{}
	for g, a := range m.watch {
		if v, err := netinfo.ReadCounters(a.LUID); err == nil {
			c[g] = v
		}
	}
	return c
}

// window is the counter change over a span of time.
type window struct {
	d   map[string]netinfo.Counters
	dur time.Duration
}

func (m meter) span(before map[string]netinfo.Counters, start time.Time) window {
	after := m.read()
	w := window{d: map[string]netinfo.Counters{}, dur: time.Since(start)}
	for g, b := range before {
		if a, ok := after[g]; ok {
			w.d[g] = a.Sub(b)
		}
	}
	return w
}

// background samples every adapter for d to estimate other apps' traffic.
func (m meter) background(d time.Duration) window {
	before, start := m.read(), time.Now()
	time.Sleep(d)
	return m.span(before, start)
}

type counterField struct {
	unit string
	get  func(netinfo.Counters) int64
}

var (
	outPackets = counterField{"packets sent", func(c netinfo.Counters) int64 { return int64(c.OutPackets) }}
	inBytes    = counterField{"bytes received", func(c netinfo.Counters) int64 { return int64(c.InOctets) }}
)

type verdict int

const (
	proven     verdict = iota
	notCounted         // our adapter did not count the traffic: it went elsewhere
	busy               // other traffic hides the answer
)

// judge decides whether amount (packets or bytes) went out through the
// network's own adapter. Bytes cannot arrive on two adapters at once, so
// either signal is enough: our adapter counted the amount while it was
// otherwise quiet, or our adapter counted it and every other adapter
// counted less than half of it.
func (m meter) judge(own string, w, bg window, amount int64, f counterField) (verdict, []string) {
	var lines []string
	ownCount := f.get(w.d[own])
	ownNoise := int64(0)
	if bg.dur > 0 {
		ownNoise = int64(float64(f.get(bg.d[own])) * w.dur.Seconds() / bg.dur.Seconds())
	}
	lines = append(lines, fmt.Sprintf("%s's adapter counted %d %s (other apps' usual share: about %d)", m.watch[own].Alias, ownCount, f.unit, ownNoise))
	if ownCount*10 < amount*9 {
		return notCounted, lines
	}
	othersQuiet := true
	keys := make([]string, 0, len(w.d))
	for g := range w.d {
		keys = append(keys, g)
	}
	sort.Strings(keys)
	for _, g := range keys {
		if g == own {
			continue
		}
		c := f.get(w.d[g])
		lines = append(lines, fmt.Sprintf("%s's adapter counted %d %s", m.watch[g].Alias, c, f.unit))
		if c*2 >= amount {
			othersQuiet = false
		}
	}
	if ownNoise*4 < amount || othersQuiet {
		return proven, lines
	}
	return busy, lines
}

// ---- direct (no proxy) paths, for telling network faults from ours ----

func directDial(b socks.Binding, network string) DialFunc {
	src, idx := b.Src4, b.IfIndex4
	if network == "tcp6" {
		src, idx = b.Src6, b.IfIndex6
	}
	return func(ctx context.Context, hostport string) (net.Conn, error) {
		d := ifbind.DialerFor(network, src, idx)
		return d.DialContext(ctx, network, hostport)
	}
}

type directPath struct {
	c   *net.UDPConn
	dst netip.AddrPort
}

func (d *directPath) Send(p []byte) error { _, err := d.c.WriteToUDPAddrPort(p, d.dst); return err }
func (d *directPath) Recv(p []byte) (int, error) {
	n, _, err := d.c.ReadFromUDPAddrPort(p)
	return n, err
}
func (d *directPath) SetReadDeadline(t time.Time) error { return d.c.SetReadDeadline(t) }
func (d *directPath) Close() error                      { return d.c.Close() }

// directUDP opens a UDP socket bound to the network's IPv4 address, aimed
// at dst; host names are resolved with the network's own DNS.
func directUDP(ctx context.Context, p *Proxy, dst string) (PacketPath, error) {
	host, port, err := net.SplitHostPort(dst)
	if err != nil {
		return nil, err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		ips, err := p.Server.Lookup(ctx, host)
		if err != nil {
			return nil, err
		}
		for _, x := range ips {
			if x.Is4() {
				ip = x
				break
			}
		}
		if !ip.IsValid() {
			return nil, fmt.Errorf("%s has no IPv4 address", host)
		}
	}
	ap, err := netip.ParseAddrPort(net.JoinHostPort(ip.String(), port))
	if err != nil {
		return nil, err
	}
	b := p.Server.Binding()
	c, err := ifbind.ListenUDP(ctx, "udp4", b.Src4, b.IfIndex4)
	if err != nil {
		return nil, err
	}
	return &directPath{c: c, dst: ap}, nil
}

// ---- the check ----

func checkOne(ctx context.Context, p *Proxy, m meter, o CheckOptions) NetCheck {
	b := p.Server.Binding()
	r := NetCheck{Name: p.Name, GUID: p.GUID, Binding: b}
	if !b.Up {
		r.problem("%s is not connected", p.Name)
		return r
	}
	via := ViaProxy(p.Addr)

	// TCP over IPv4: the proxy's reply says which address it bound; the
	// trace page says what the internet saw.
	if b.Has4() {
		c, cancel := context.WithTimeout(ctx, 20*time.Second)
		conn, bound, err := socks.Dial(c, p.Addr, socks.Addr{IP: netip.MustParseAddr("1.1.1.1"), Port: 443})
		cancel()
		r.Bound4 = bound
		switch {
		case err != nil:
			r.problem("TCP (IPv4) through the proxy failed: %v", err)
		case bound.IP != b.Src4:
			conn.Close()
			r.problem("TCP left from %s, not %s's address %s", bound.IP, p.Name, b.Src4)
		default:
			conn.Close()
			r.ok("TCP (IPv4) left from %s, %s's own address", bound.IP, p.Name)
		}
		c, cancel = context.WithTimeout(ctx, 20*time.Second)
		r.Trace4, err = GetTrace(c, via, TraceURL)
		cancel()
		if err == nil {
			r.ok("HTTPS over IPv4 works; the internet saw %s", r.Trace4.PublicIP)
		} else {
			c, cancel = context.WithTimeout(ctx, 20*time.Second)
			_, derr := GetTrace(c, directDial(b, "tcp4"), TraceURL)
			cancel()
			if derr != nil {
				r.network("HTTPS to %s fails on this network, with or without SplitLink: %v", TraceURL, derr)
			} else {
				r.problem("HTTPS over IPv4 fails through the proxy (%v) but works directly", err)
			}
		}
	} else {
		r.network("%s has no IPv4 internet path", p.Name)
	}

	// IPv6: with IPv6 the traffic must leave from the network's IPv6
	// address and carry data; without, the proxy must refuse at once.
	checkIPv6(ctx, p, &r, via)

	if !b.Has4() {
		return r
	}
	checkUDP(ctx, p, &r, m, o)
	if o.DownloadBytes > 0 {
		checkDownload(ctx, p, &r, m, o, via)
	}
	return r
}

func checkIPv6(ctx context.Context, p *Proxy, r *NetCheck, via DialFunc) {
	b := r.Binding
	c, cancel := context.WithTimeout(ctx, 15*time.Second)
	start := time.Now()
	conn, bound, err := socks.Dial(c, p.Addr, socks.Addr{IP: netip.MustParseAddr("2606:4700:4700::1111"), Port: 443})
	took := time.Since(start)
	cancel()
	if conn != nil {
		conn.Close()
	}
	r.Bound6 = bound
	var re *socks.ReplyError
	if !b.Has6() {
		switch {
		case errors.As(err, &re) && re.Code == socks.RepNetworkUnreachable && took < 500*time.Millisecond:
			r.ok("IPv6 refused in %s (%s has no IPv6), so apps move on to IPv4 at once", took.Round(time.Millisecond), p.Name)
		case err == nil:
			r.problem("an IPv6 connection succeeded although %s has no IPv6 (bound %s)", p.Name, bound)
		default:
			r.problem("IPv6 was not refused quickly: %v after %s", err, took.Round(time.Millisecond))
		}
		return
	}
	switch {
	case err != nil:
		r.problem("TCP over IPv6 through the proxy failed although %s has IPv6: %v", p.Name, err)
		return
	case bound.IP != b.Src6:
		r.problem("TCP over IPv6 left from %s, not %s's address %s", bound.IP, p.Name, b.Src6)
		return
	}
	r.ok("TCP (IPv6) left from %s, %s's own address", bound.IP, p.Name)
	c, cancel = context.WithTimeout(ctx, 15*time.Second)
	r.Trace6, err = GetTrace(c, via, TraceURL6)
	cancel()
	if err == nil {
		r.ok("HTTPS over IPv6 works; the internet saw %s", r.Trace6.PublicIP)
		return
	}
	c, cancel = context.WithTimeout(ctx, 15*time.Second)
	_, derr := GetTrace(c, directDial(b, "tcp6"), TraceURL6)
	cancel()
	if derr != nil {
		r.network("IPv6 connections open but carry no data on this network, with or without SplitLink (%v). Host names sent to the proxy use IPv4 first, so most apps are unaffected", derr)
	} else {
		r.problem("HTTPS over IPv6 fails through the proxy (%v) but works directly", err)
	}
}

func checkUDP(ctx context.Context, p *Proxy, r *NetCheck, m meter, o CheckOptions) {
	// Round trip: STUN reports the public address UDP came from.
	c, cancel := context.WithTimeout(ctx, 15*time.Second)
	roundTrip := false
	if path, err := UDPViaProxy(c, p.Addr, STUNServer); err != nil {
		r.problem("UDP ASSOCIATE failed: %v", err)
	} else {
		r.STUN, err = STUN(c, path)
		path.Close()
		if err == nil {
			roundTrip = true
			r.ok("UDP round trip works (STUN); the internet saw UDP from %s", r.STUN)
		} else if dp, derr := directUDP(c, p, STUNServer); derr == nil {
			_, derr = STUN(c, dp)
			dp.Close()
			if derr != nil {
				r.network("%s gets no STUN answer on this network, with or without SplitLink", STUNServer)
			} else {
				r.problem("STUN works directly but not through the proxy: %v", err)
			}
		}
	}
	cancel()

	// Counters: a burst of DNS queries must show up as packets sent on
	// this network's adapter.
	var w window
	var v verdict
	var lines []string
	for attempt := 1; attempt <= o.Attempts; attempt++ {
		bg := m.background(500 * time.Millisecond)
		c, cancel := context.WithTimeout(ctx, 30*time.Second)
		path, err := UDPViaProxy(c, p.Addr, DNSServer)
		if err != nil {
			cancel()
			r.problem("UDP ASSOCIATE failed: %v", err)
			return
		}
		before, start := m.read(), time.Now()
		upBefore := p.Server.Stats.UDPUp.Load()
		want := int64(o.DNSQueries * len(dnsQuery(0, "example.com")))
		r.DNS, err = DNSBurst(path, o.DNSQueries, func() {
			// The client has handed every datagram to the proxy; wait
			// until the proxy has forwarded them all (or 2s) before
			// closing the counter window.
			deadline := time.Now().Add(2 * time.Second)
			for p.Server.Stats.UDPUp.Load()-upBefore < want && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			// WiFi drivers update their counters late and in batches (up
			// to a few hundred ms, measured), so give our adapter up to
			// 1.5s to show the burst. Other traffic cannot fake it: judge
			// compares against what the adapter usually counts.
			for settle := time.Now().Add(1500 * time.Millisecond); ; {
				time.Sleep(150 * time.Millisecond)
				w = m.span(before, start)
				if outPackets.get(w.d[p.GUID]) >= int64(o.DNSQueries) || time.Now().After(settle) {
					break
				}
			}
		})
		path.Close()
		cancel()
		if err != nil {
			r.problem("UDP send through the proxy failed: %v", err)
			return
		}
		v, lines = m.judge(p.GUID, w, bg, int64(r.DNS.Sent), outPackets)
		if v != busy {
			break
		}
	}
	report(r, v, fmt.Sprintf("%d UDP datagrams sent through the proxy", r.DNS.Sent), lines)

	if r.DNS.Answered > 0 {
		roundTrip = true
	}
	if r.DNS.Answered*10 < r.DNS.Sent*9 {
		// Some networks throttle DNS bursts. Back-to-back runs are unfair
		// (the throttle's state differs), so alternate queries through the
		// proxy and directly in the same time window and compare.
		c, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		time.Sleep(2 * time.Second)
		via, direct, n, err := interleavedDNS(c, p, 100, 10*time.Millisecond)
		switch {
		case err != nil:
			r.unproven("only %d of %d DNS queries were answered through the proxy; the direct comparison failed: %v", r.DNS.Answered, r.DNS.Sent, err)
		case via+15 >= direct:
			r.network("this network throttles DNS traffic to %s: of a burst, %d of %d were answered; sent alternately in the same moment, %d of %d through SplitLink and %d of %d directly", DNSServer, r.DNS.Answered, r.DNS.Sent, via, n, direct, n)
		default:
			r.problem("UDP replies lost in the proxy: sent alternately in the same moment, %d of %d answered through it and %d of %d directly", via, n, direct, n)
		}
	} else {
		r.ok("%d of %d DNS queries over UDP answered", r.DNS.Answered, r.DNS.Sent)
	}
	if !roundTrip {
		r.unproven("no UDP reply came back on %s, so the UDP round trip could not be shown there", p.Name)
	}
}

// interleavedDNS sends n queries through the proxy and n directly,
// alternating, one pair every gap, and counts the answers on each path.
func interleavedDNS(ctx context.Context, p *Proxy, n int, gap time.Duration) (via, direct, sent int, err error) {
	pp, err := UDPViaProxy(ctx, p.Addr, DNSServer)
	if err != nil {
		return 0, 0, 0, err
	}
	defer pp.Close()
	dp, err := directUDP(ctx, p, DNSServer)
	if err != nil {
		return 0, 0, 0, err
	}
	defer dp.Close()
	count := func(path PacketPath, out *int, done chan<- struct{}) {
		seen := map[uint16]bool{}
		buf := make([]byte, 1500)
		for {
			path.SetReadDeadline(time.Now().Add(3 * time.Second))
			m, err := path.Recv(buf)
			if err != nil {
				break
			}
			if m >= 12 && buf[2]&0x80 != 0 {
				seen[binary.BigEndian.Uint16(buf)] = true
			}
		}
		*out = len(seen)
		done <- struct{}{}
	}
	done := make(chan struct{}, 2)
	go count(pp, &via, done)
	go count(dp, &direct, done)
	for i := 0; i < n; i++ {
		q := dnsQuery(uint16(i), "example.com")
		pp.Send(q)
		time.Sleep(gap / 2)
		dp.Send(q)
		time.Sleep(gap / 2)
	}
	<-done
	<-done
	return via, direct, n, nil
}

// A check download stops after downloadLimit on a slow network; less than
// minDownload would drown in other apps' traffic and proves nothing.
const (
	downloadLimit = 10 * time.Second
	minDownload   = 100_000
)

func checkDownload(ctx context.Context, p *Proxy, r *NetCheck, m meter, o CheckOptions, via DialFunc) {
	var w window
	var v verdict
	var lines []string
	for attempt := 1; attempt <= o.Attempts; attempt++ {
		bg := m.background(500 * time.Millisecond)
		var before map[string]netinfo.Counters
		var start time.Time
		c, cancel := context.WithTimeout(ctx, 90*time.Second)
		var err error
		r.Download, err = Download(c, via, o.DownloadBytes, downloadLimit,
			func() { before, start = m.read(), time.Now() },
			func() { w = m.span(before, start) })
		cancel()
		if err != nil {
			c, cancel := context.WithTimeout(ctx, 90*time.Second)
			_, derr := Download(c, directDial(r.Binding, "tcp4"), o.DownloadBytes, downloadLimit, nil, nil)
			cancel()
			if derr != nil {
				r.network("the test download fails on this network, with or without SplitLink: %v", derr)
			} else {
				r.problem("download through the proxy failed (%v) but works directly", err)
			}
			return
		}
		if r.Download.Bytes < min(minDownload, int64(o.DownloadBytes)) {
			r.unproven("only %d bytes arrived in %s; this network is too slow right now to prove a download with counters", r.Download.Bytes, downloadLimit)
			return
		}
		v, lines = m.judge(p.GUID, w, bg, r.Download.Bytes, inBytes)
		if v != busy {
			break
		}
	}
	report(r, v, fmt.Sprintf("%d bytes downloaded through the proxy (%.1f Mbit/s)", r.Download.Bytes, r.Download.Mbps()), lines)
}

func report(r *NetCheck, v verdict, what string, lines []string) {
	detail := ""
	for _, l := range lines {
		detail += "; " + l
	}
	switch v {
	case proven:
		r.ok("%s went through %s%s", what, r.Name, detail)
	case notCounted:
		r.problem("%s did NOT show up on %s's adapter%s", what, r.Name, detail)
	case busy:
		r.unproven("%s: other apps' traffic on both adapters hid the result%s", what, detail)
	}
}
