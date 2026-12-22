//go:build windows

package socks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"
)

// These tests run entirely on 127.0.0.1: a local echo server stands in for
// the internet, and the binding's source address is loopback. Binding to
// real adapters is covered by the live tests in internal/proxy.

var lo4 = netip.MustParseAddr("127.0.0.1")
var lo6 = netip.MustParseAddr("::1")

func loBinding() Binding {
	return Binding{Name: "test", Up: true, Src4: lo4}
}

func startServer(t *testing.T, b Binding, opts ...func(*Server)) *Server {
	t.Helper()
	s := NewServer(b)
	s.Logf = t.Logf
	for _, o := range opts {
		o(s)
	}
	s.Resolve = func(_ context.Context, host string, b *Binding) ([]netip.Addr, error) {
		switch host {
		case "echo.test":
			return []netip.Addr{lo4}, nil
		case "v6only.test":
			return []netip.Addr{lo6}, nil
		case "both.test":
			return []netip.Addr{lo6, lo4}, nil
		}
		return nil, fmt.Errorf("no such host %s", host)
	}
	if err := s.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	go s.Serve()
	t.Cleanup(func() { s.Close() })
	return s
}

// tcpEcho echoes and, on EOF from the client, closes its write side.
func tcpEcho(t *testing.T, network string) netip.AddrPort {
	t.Helper()
	addr := "127.0.0.1:0"
	if network == "tcp6" {
		addr = "[::1]:0"
	}
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
				c.(*net.TCPConn).CloseWrite()
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).AddrPort()
}

// udpEcho echoes datagrams and records who sent them.
type udpEchoServer struct {
	pc    *net.UDPConn
	mu    sync.Mutex
	froms []netip.AddrPort
}

func udpEcho(t *testing.T) *udpEchoServer {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	e := &udpEchoServer{pc: pc}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFromUDPAddrPort(buf)
			if err != nil {
				var errno syscall.Errno
				if errors.As(err, &errno) && errno == 10054 {
					continue
				}
				return
			}
			e.mu.Lock()
			e.froms = append(e.froms, from)
			e.mu.Unlock()
			pc.WriteToUDPAddrPort(buf[:n], from)
		}
	}()
	return e
}

func (e *udpEchoServer) addr() netip.AddrPort { return e.pc.LocalAddr().(*net.UDPAddr).AddrPort() }

func (e *udpEchoServer) senders() []netip.AddrPort {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]netip.AddrPort(nil), e.froms...)
}

func ctx5(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return c
}

func wantReply(t *testing.T, err error, code byte) {
	t.Helper()
	var re *ReplyError
	if !errors.As(err, &re) || re.Code != code {
		t.Fatalf("want reply %q, got %v", RepText(code), err)
	}
}

func roundTrip(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != msg {
		t.Fatalf("echo: got %q, %v", got, err)
	}
}

// ---- TCP CONNECT ----

func TestConnectIPv4(t *testing.T) {
	s := startServer(t, loBinding())
	echo := tcpEcho(t, "tcp4")
	c, bound, err := Dial(ctx5(t), s.Addr(), AddrFrom(echo))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if bound.IP != lo4 || bound.Port == 0 {
		t.Fatalf("bound address in reply = %v, want 127.0.0.1:<port>", bound)
	}
	roundTrip(t, c, "hello through the proxy")
	// Half-close passes through: the echo server sees EOF and closes, so
	// the client then reads EOF.
	c.(*net.TCPConn).CloseWrite()
	if n, err := c.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("after half-close: n=%d err=%v, want EOF", n, err)
	}
	waitFor(t, func() bool { return s.Stats.TCPActive.Load() == 0 })
	if up, down := s.Stats.TCPUp.Load(), s.Stats.TCPDown.Load(); up != 23 || down != 23 {
		t.Fatalf("byte counters up=%d down=%d, want 23/23", up, down)
	}
}

func TestConnectDomainUsesResolver(t *testing.T) {
	s := startServer(t, loBinding())
	echo := tcpEcho(t, "tcp4")
	c, _, err := Dial(ctx5(t), s.Addr(), Addr{Domain: "echo.test", Port: echo.Port()})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	roundTrip(t, c, "by name")

	_, _, err = Dial(ctx5(t), s.Addr(), Addr{Domain: "missing.test", Port: 1})
	wantReply(t, err, RepHostUnreachable)
}

func TestConnectRefused(t *testing.T) {
	s := startServer(t, loBinding())
	ln, _ := net.Listen("tcp4", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	_, _, err := Dial(ctx5(t), s.Addr(), Addr{IP: lo4, Port: uint16(port)})
	wantReply(t, err, RepConnectionRefused)
	if s.Stats.TCPFailed.Load() != 1 {
		t.Fatalf("failed counter %d", s.Stats.TCPFailed.Load())
	}
}

func TestIPv6FailsFastWithoutIPv6(t *testing.T) {
	s := startServer(t, loBinding()) // no Src6
	start := time.Now()
	_, _, err := Dial(ctx5(t), s.Addr(), Addr{IP: netip.MustParseAddr("2606:4700:4700::1111"), Port: 443})
	wantReply(t, err, RepNetworkUnreachable)
	if d := time.Since(start); d > 200*time.Millisecond {
		t.Fatalf("IPv6 refusal took %s; it must be immediate", d)
	}
	// A name that has only IPv6 addresses fails the same way.
	_, _, err = Dial(ctx5(t), s.Addr(), Addr{Domain: "v6only.test", Port: 443})
	wantReply(t, err, RepNetworkUnreachable)
}

func TestDomainPrefersIPv4ThenFallsBackToIPv6(t *testing.T) {
	b := loBinding()
	b.Src6 = lo6
	s := startServer(t, b)
	// both.test has IPv6 and IPv4 addresses: IPv4 is used first.
	echo4 := tcpEcho(t, "tcp4")
	c, bound, err := Dial(ctx5(t), s.Addr(), Addr{Domain: "both.test", Port: echo4.Port()})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if bound.IP != lo4 {
		t.Fatalf("used %v first, want IPv4", bound.IP)
	}
	// With nothing listening on IPv4 at that port, it falls back to IPv6.
	echo6 := tcpEcho(t, "tcp6")
	c, bound, err = Dial(ctx5(t), s.Addr(), Addr{Domain: "both.test", Port: echo6.Port()})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if bound.IP != lo6 {
		t.Fatalf("fell back to %v, want ::1", bound.IP)
	}
	roundTrip(t, c, "fallback")
}

func TestConnectIPv6(t *testing.T) {
	b := loBinding()
	b.Src6 = lo6
	s := startServer(t, b)
	echo := tcpEcho(t, "tcp6")
	c, bound, err := Dial(ctx5(t), s.Addr(), AddrFrom(echo))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if bound.IP != lo6 {
		t.Fatalf("bound %v, want ::1", bound.IP)
	}
	roundTrip(t, c, "v6")
}

func TestNetworkDownRefusesThenRecovers(t *testing.T) {
	s := startServer(t, loBinding())
	echo := tcpEcho(t, "tcp4")
	down := loBinding()
	down.Up = false
	s.SetBinding(down)
	_, _, err := Dial(ctx5(t), s.Addr(), AddrFrom(echo))
	wantReply(t, err, RepNetworkUnreachable)
	_, err = Associate(ctx5(t), s.Addr())
	wantReply(t, err, RepNetworkUnreachable)

	s.SetBinding(loBinding())
	c, _, err := Dial(ctx5(t), s.Addr(), AddrFrom(echo))
	if err != nil {
		t.Fatalf("after reconnect: %v", err)
	}
	c.Close()
}

func rawRequest(t *testing.T, s *Server, greeting, req []byte) []byte {
	t.Helper()
	c, err := net.Dial("tcp", s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	c.Write(greeting)
	m := make([]byte, 2)
	if _, err := io.ReadFull(c, m); err != nil {
		t.Fatal(err)
	}
	if req == nil {
		return m
	}
	c.Write(req)
	r, _ := io.ReadAll(c)
	return r
}

func TestProtocolErrors(t *testing.T) {
	s := startServer(t, loBinding())
	// Only username/password offered: no acceptable method.
	if m := rawRequest(t, s, []byte{5, 1, 2}, nil); !bytes.Equal(m, []byte{5, 0xFF}) {
		t.Fatalf("method reply % x, want 05 ff", m)
	}
	// BIND is not supported.
	r := rawRequest(t, s, []byte{5, 1, 0}, AppendAddr([]byte{5, CmdBind, 0}, Addr{IP: lo4, Port: 1}))
	if len(r) < 2 || r[1] != RepCommandNotSupported {
		t.Fatalf("BIND reply % x", r)
	}
	// Unknown address type.
	r = rawRequest(t, s, []byte{5, 1, 0}, []byte{5, CmdConnect, 0, 0x09, 1, 2, 3, 4})
	if len(r) < 2 || r[1] != RepAddrNotSupported {
		t.Fatalf("bad ATYP reply % x", r)
	}
	// SOCKS4 is closed without a reply.
	c, _ := net.Dial("tcp", s.Addr().String())
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	c.Write([]byte{4, 1, 0, 80, 127, 0, 0, 1, 0})
	if b, _ := io.ReadAll(c); len(b) != 0 {
		t.Fatalf("SOCKS4 got % x", b)
	}
}

func TestListenLoopbackOnly(t *testing.T) {
	for _, a := range []string{"0.0.0.0:0", "[::]:0", "10.10.223.37:0"} {
		s := NewServer(loBinding())
		if err := s.Listen(a); err == nil {
			s.Close()
			t.Fatalf("Listen(%s) accepted a non-loopback address", a)
		}
	}
}

func TestCloseEndsActiveConnections(t *testing.T) {
	s := startServer(t, loBinding())
	echo := tcpEcho(t, "tcp4")
	c, _, err := Dial(ctx5(t), s.Addr(), AddrFrom(echo))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	done := make(chan struct{})
	go func() { s.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Close hung with an active connection")
	}
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection still open after Close")
	}
}

func TestManyConcurrentConnections(t *testing.T) {
	s := startServer(t, loBinding())
	echo := tcpEcho(t, "tcp4")
	var wg sync.WaitGroup
	errs := make(chan error, 50)
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c, _, err := Dial(context.Background(), s.Addr(), AddrFrom(echo))
			if err != nil {
				errs <- err
				return
			}
			defer c.Close()
			msg := bytes.Repeat([]byte{byte(i)}, 64*1024)
			go c.Write(msg)
			got := make([]byte, len(msg))
			c.SetReadDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, msg) {
				errs <- fmt.Errorf("conn %d: %v", i, err)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestReplyCodes(t *testing.T) {
	for errno, want := range map[syscall.Errno]byte{
		10061: RepConnectionRefused,
		10051: RepNetworkUnreachable,
		10065: RepHostUnreachable,
		10060: RepHostUnreachable,
		10049: RepNetworkUnreachable,
	} {
		err := &net.OpError{Op: "dial", Err: &osSyscallErr{errno}}
		if got := repFor(err); got != want {
			t.Errorf("errno %d -> %q, want %q", errno, RepText(got), RepText(want))
		}
	}
}

type osSyscallErr struct{ e syscall.Errno }

func (o *osSyscallErr) Error() string { return o.e.Error() }
func (o *osSyscallErr) Unwrap() error { return o.e }

// ---- UDP ASSOCIATE ----

func TestUDPAssociateEcho(t *testing.T) {
	s := startServer(t, loBinding())
	e := udpEcho(t)
	u, err := Associate(ctx5(t), s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if u.Relay().Addr() != lo4 {
		t.Fatalf("relay on %v, want loopback", u.Relay())
	}
	for i, dst := range []Addr{AddrFrom(e.addr()), {Domain: "echo.test", Port: e.addr().Port()}} {
		msg := fmt.Sprintf("datagram %d", i)
		if err := u.WriteTo([]byte(msg), dst); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 1500)
		u.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, from, err := u.ReadFrom(buf)
		if err != nil || string(buf[:n]) != msg {
			t.Fatalf("to %v: got %q from %v, %v", dst, buf[:n], from, err)
		}
		if from.IP != lo4 || from.Port != e.addr().Port() {
			t.Fatalf("reply header says it came from %v, want %v", from, e.addr())
		}
	}
	if s.Stats.UDPUp.Load() == 0 || s.Stats.UDPDown.Load() == 0 {
		t.Fatal("UDP byte counters not updated")
	}
	// The outbound socket is not the client's socket: the echo server saw
	// the proxy's own address.
	for _, f := range e.senders() {
		if f == u.LocalAddr() {
			t.Fatal("datagram reached the echo server from the client socket directly")
		}
	}
}

func TestUDPDropsUnsolicitedAndStrangers(t *testing.T) {
	s := startServer(t, loBinding())
	e := udpEcho(t)
	u, err := Associate(ctx5(t), s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	u.WriteTo([]byte("first"), AddrFrom(e.addr()))
	buf := make([]byte, 1500)
	u.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := u.ReadFrom(buf); err != nil {
		t.Fatal(err)
	}
	outbound := e.senders()[0] // the proxy's outbound UDP socket

	// A host (IP) the client never sent to must not get through. Replies
	// are accepted from any port of a contacted IP, like most home routers.
	stranger, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)})
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Close()
	dropped := s.Stats.UDPDropped.Load()
	stranger.WriteToUDPAddrPort([]byte("unsolicited"), outbound)
	waitFor(t, func() bool { return s.Stats.UDPDropped.Load() > dropped })
	u.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, _, err := u.ReadFrom(buf); err == nil {
		t.Fatalf("unsolicited datagram delivered: %q", buf[:n])
	}

	// Other local sockets must not be able to use the client's relay:
	// neither another IP nor another port on the client's own IP.
	samePort, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer samePort.Close()
	for _, other := range []*net.UDPConn{stranger, samePort} {
		dropped = s.Stats.UDPDropped.Load()
		before := len(e.senders())
		pkt := append(AppendUDPHeader(nil, AddrFrom(e.addr())), "hijack"...)
		other.WriteToUDPAddrPort(pkt, u.Relay())
		waitFor(t, func() bool { return s.Stats.UDPDropped.Load() > dropped })
		time.Sleep(100 * time.Millisecond)
		if len(e.senders()) != before {
			t.Fatalf("%v could send through another client's association", other.LocalAddr())
		}
	}
}

func TestUDPIPv6DroppedWithoutIPv6(t *testing.T) {
	s := startServer(t, loBinding())
	u, err := Associate(ctx5(t), s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	u.WriteTo([]byte("x"), Addr{IP: netip.MustParseAddr("2606:4700:4700::1111"), Port: 53})
	waitFor(t, func() bool { return s.Stats.UDPDropped.Load() == 1 })
	if s.Stats.UDPUp.Load() != 0 {
		t.Fatal("IPv6 datagram was sent on a network without IPv6")
	}
}

func TestUDPAssociationEndsWithControlConnection(t *testing.T) {
	s := startServer(t, loBinding())
	u, err := Associate(ctx5(t), s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return s.Stats.UDPActive.Load() == 1 })
	relay := u.Relay()
	u.ctrl.Close() // the app closes the TCP connection
	waitFor(t, func() bool { return s.Stats.UDPActive.Load() == 0 })
	// The relay port is closed: binding it again succeeds.
	pc, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(relay))
	if err != nil {
		t.Fatalf("relay port still in use after the association ended: %v", err)
	}
	pc.Close()
	u.pc.Close()
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached within 3s")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
