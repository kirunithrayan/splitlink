//go:build windows

package socks

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Two "networks" on loopback: 127.0.0.1 and 127.0.0.2. The echo servers
// record the source address of each connection, which shows which network
// a session used.

var lo2 = netip.MustParseAddr("127.0.0.2")

func netA() Binding { return Binding{Name: "A", Up: true, Src4: lo4} }
func netB() Binding { return Binding{Name: "B", Up: true, Src4: lo2} }

// sourceEcho accepts TCP connections and first writes back the client's
// source IP (16 bytes, as text padded), then echoes.
func sourceEcho(t *testing.T) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp4", "0.0.0.0:0")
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
				src := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().String()
				b := make([]byte, 16)
				copy(b, src)
				c.Write(b)
				io.Copy(c, c)
			}()
		}
	}()
	return netip.AddrPortFrom(lo4, uint16(ln.Addr().(*net.TCPAddr).Port))
}

func dialSource(t *testing.T, s *Server, echo netip.AddrPort) (net.Conn, string) {
	t.Helper()
	c, _, err := Dial(ctx5(t), s.Addr(), AddrFrom(echo))
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 16)
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(c, b); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Time{})
	n := 0
	for n < len(b) && b[n] != 0 {
		n++
	}
	return c, string(b[:n])
}

func closedSoon(c net.Conn) bool {
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err := c.Read(make([]byte, 1))
	var ne net.Error
	return err != nil && !(errors.As(err, &ne) && ne.Timeout())
}

// wasReset is closedSoon, and the close was a reset rather than a normal
// end of data.
func wasReset(c net.Conn) bool {
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err := c.Read(make([]byte, 1))
	return errors.Is(err, windows.WSAECONNRESET)
}

// udpSource sends one datagram and returns the address the echo server saw
// it come from.
func udpSource(t *testing.T, u *UDPAssociation, e *udpEchoServer) netip.Addr {
	t.Helper()
	u.WriteTo([]byte("hi"), AddrFrom(e.addr()))
	u.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := u.ReadFrom(make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	f := e.senders()
	return f[len(f)-1].Addr()
}

func TestSwitchMovesOnlyThatApp(t *testing.T) {
	echo, ue := sourceEcho(t), udpEcho(t)
	appX := startServer(t, netA())
	appY := startServer(t, netA())
	appX.Label, appY.Label = "X", "Y"

	x1, src := dialSource(t, appX, echo)
	if src != "127.0.0.1" {
		t.Fatalf("app X on A came from %s", src)
	}
	defer x1.Close()
	ux, err := Associate(ctx5(t), appX.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer ux.Close()
	if got := udpSource(t, ux, ue); got != lo4 {
		t.Fatalf("app X's UDP on A came from %s", got)
	}
	y1, _ := dialSource(t, appY, echo)
	defer y1.Close()
	waitFor(t, func() bool { tcp, udp := appX.Sessions(); return tcp == 1 && udp == 1 })

	tcp, udp := appX.Switch(netB())
	if tcp != 1 || udp != 1 {
		t.Fatalf("Switch reported %d TCP and %d UDP sessions, want 1 and 1", tcp, udp)
	}
	if !wasReset(x1) {
		t.Fatal("app X's TCP session was not reset by the switch")
	}
	// The same UDP association carries on, now from network B.
	if got := udpSource(t, ux, ue); got != lo2 {
		t.Fatalf("app X's UDP came from %s after the switch, want 127.0.0.2", got)
	}
	// App Y is untouched: same connection still echoes.
	roundTrip(t, y1, "Y still here")
	// App X reconnects and now uses network B.
	x2, src := dialSource(t, appX, echo)
	defer x2.Close()
	if src != "127.0.0.2" {
		t.Fatalf("after the switch app X came from %s, want 127.0.0.2", src)
	}
	// And back.
	appX.Switch(netA())
	if !closedSoon(x2) {
		t.Fatal("second switch left the session open")
	}
	x3, src := dialSource(t, appX, echo)
	defer x3.Close()
	if src != "127.0.0.1" {
		t.Fatalf("after switching back app X came from %s", src)
	}
	roundTrip(t, y1, "Y never dropped")

	// A route that carries nothing ends the association, with a reset so a
	// redirector drops it at once.
	if got := udpSource(t, ux, ue); got != lo4 {
		t.Fatalf("app X's UDP came from %s after switching back", got)
	}
	appX.Switch(Binding{Mode: ModeBlock, Name: "blocked"})
	if !wasReset(ux.ctrl) {
		t.Fatal("blocked app kept its UDP association")
	}
}

// TestSwitchDropsLateUDPReplies: an answer that the old network delivers
// after the switch must not reach the app.
func TestSwitchDropsLateUDPReplies(t *testing.T) {
	remote, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	s := startServer(t, netA())
	u, err := Associate(ctx5(t), s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	dst := AddrFrom(remote.LocalAddr().(*net.UDPAddr).AddrPort())
	buf := make([]byte, 100)
	remote.SetReadDeadline(time.Now().Add(3 * time.Second))
	u.WriteTo([]byte("before"), dst)
	_, old, err := remote.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatal(err)
	}
	s.Switch(netB())
	remote.WriteToUDPAddrPort([]byte("late"), old)
	u.WriteTo([]byte("after"), dst)
	n, now, err := remote.ReadFromUDPAddrPort(buf)
	for err != nil && isConnReset(err) { // the late answer found the old socket closed
		n, now, err = remote.ReadFromUDPAddrPort(buf)
	}
	if err != nil || string(buf[:n]) != "after" || now.Addr() != lo2 {
		t.Fatalf("after the switch the server got %q from %s (%v)", buf[:n], now, err)
	}
	remote.WriteToUDPAddrPort([]byte("fresh"), now)
	u.SetReadDeadline(time.Now().Add(3 * time.Second))
	if n, _, err := u.ReadFrom(buf); err != nil || string(buf[:n]) != "fresh" {
		t.Fatalf("the app received %q (%v), want only the new network's answer", buf[:n], err)
	}
}

func TestSwitchUDPMovesNetwork(t *testing.T) {
	e := udpEcho(t) // listens on 127.0.0.1; sees the sender's address
	s := startServer(t, netA())
	send := func() netip.Addr {
		u, err := Associate(ctx5(t), s.Addr())
		if err != nil {
			t.Fatal(err)
		}
		defer u.Close()
		u.WriteTo([]byte("hi"), AddrFrom(e.addr()))
		u.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, _, err := u.ReadFrom(make([]byte, 100)); err != nil {
			t.Fatal(err)
		}
		f := e.senders()
		return f[len(f)-1].Addr()
	}
	if got := send(); got != lo4 {
		t.Fatalf("UDP on A came from %s", got)
	}
	s.Switch(netB())
	if got := send(); got != lo2 {
		t.Fatalf("UDP after switch came from %s, want 127.0.0.2", got)
	}
}

func TestBlockAndDefaultModes(t *testing.T) {
	echo := tcpEcho(t, "tcp4")
	s := startServer(t, Binding{Mode: ModeBlock, Name: "blocked"})
	_, _, err := Dial(ctx5(t), s.Addr(), AddrFrom(echo))
	wantReply(t, err, RepNotAllowed)
	_, err = Associate(ctx5(t), s.Addr())
	wantReply(t, err, RepNotAllowed)

	// Default mode: no source bind, normal routing.
	s.Switch(Binding{Mode: ModeDefault, Name: "default"})
	c, bound, err := Dial(ctx5(t), s.Addr(), AddrFrom(echo))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if bound.IP != lo4 {
		t.Fatalf("default route to 127.0.0.1 bound %v", bound.IP)
	}
	roundTrip(t, c, "default")
	// Blocking an app closes its open sessions at once.
	s.Switch(Binding{Mode: ModeBlock, Name: "blocked"})
	if !closedSoon(c) {
		t.Fatal("blocked app kept its session")
	}
}

func TestDownNetworkExplainsWhy(t *testing.T) {
	const why = "WiFi is not connected; the rule blocks the app"
	logged := make(chan string, 4)
	s := startServer(t, Binding{Name: "WiFi", Up: false, Why: why}, func(s *Server) {
		s.Logf = func(f string, a ...any) { logged <- fmt.Sprintf(f, a...) }
	})
	_, _, err := Dial(ctx5(t), s.Addr(), Addr{IP: lo4, Port: 9})
	wantReply(t, err, RepNetworkUnreachable)
	select {
	case l := <-logged:
		if !strings.Contains(l, why) {
			t.Fatalf("log %q does not give the reason", l)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the refusal was not logged")
	}
	// An app that keeps trying does not fill the log.
	for range 20 {
		Dial(ctx5(t), s.Addr(), Addr{IP: lo4, Port: 9})
	}
	select {
	case l := <-logged:
		t.Fatalf("logged again at once: %q", l)
	case <-time.After(100 * time.Millisecond):
	}
}

var procHandleCount = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessHandleCount")

func handleCount(t *testing.T) int {
	var n uint32
	r, _, err := procHandleCount.Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&n)))
	if r == 0 {
		t.Fatal(err)
	}
	return int(n)
}

// TestFiftySwitchesNoLeaks switches an app 50 times while it holds a TCP
// session and a UDP association each time, checks every switch moved it
// and closed its sessions, and that another app stayed connected. Then it
// does 50 more: a leak grows with every batch (one socket per switch would
// add 50+ handles), while the Go runtime's own threads level off, so the
// second batch may add at most one thread's handles.
func TestFiftySwitchesNoLeaks(t *testing.T) {
	echo := sourceEcho(t)
	e := udpEcho(t)
	s := startServer(t, netA())
	other := startServer(t, netA())
	keep, _ := dialSource(t, other, echo) // another app, must survive
	defer keep.Close()

	nets := []Binding{netB(), netA()}
	want := []string{"127.0.0.2", "127.0.0.1"}
	batch := func(name string) (goroutines, handles int) {
		for i := 0; i < 50; i++ {
			// The proxy notices a moment later that the last round's apps
			// closed; every round must end with nothing left.
			waitFor(t, func() bool { return s.tracked() == 0 })
			c, _ := dialSource(t, s, echo)
			u, err := Associate(ctx5(t), s.Addr())
			if err != nil {
				t.Fatal(err)
			}
			u.WriteTo([]byte("x"), AddrFrom(e.addr()))
			u.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, _, err := u.ReadFrom(make([]byte, 10)); err != nil {
				t.Fatalf("%s switch %d: UDP: %v", name, i, err)
			}
			tcp, udp := s.Switch(nets[i%2])
			if tcp != 1 || udp != 1 {
				t.Fatalf("%s switch %d reported %d TCP / %d UDP sessions", name, i, tcp, udp)
			}
			if !closedSoon(c) {
				t.Fatalf("%s switch %d left the TCP session open", name, i)
			}
			if got := udpSource(t, u, e); got.String() != want[i%2] {
				t.Fatalf("%s switch %d: UDP came from %s, want %s", name, i, got, want[i%2])
			}
			c.Close()
			u.Close()
			c2, src := dialSource(t, s, echo)
			if src != want[i%2] {
				t.Fatalf("%s switch %d: new session came from %s, want %s", name, i, src, want[i%2])
			}
			c2.Close()
		}
		waitFor(t, func() bool { return s.tracked() == 0 })
		if tcp, udp := s.Sessions(); tcp != 0 || udp != 0 {
			t.Fatalf("stuck sessions after %s: %d TCP, %d UDP", name, tcp, udp)
		}
		if a := s.Stats.TCPActive.Load() + s.Stats.UDPActive.Load(); a != 0 {
			t.Fatalf("%d sessions still counted active after %s", a, name)
		}
		runtime.GC()
		time.Sleep(300 * time.Millisecond)
		return runtime.NumGoroutine(), handleCount(t)
	}
	g1, h1 := batch("first 50")
	roundTrip(t, keep, "the other app stayed connected through 50 switches")
	g2, h2 := batch("second 50")
	roundTrip(t, keep, "and through 100")
	t.Logf("after 50 switches: %d goroutines, %d OS handles; after 100: %d goroutines, %d OS handles", g1, h1, g2, h2)
	if g2 > g1 {
		t.Errorf("goroutines grew from %d to %d over 50 more switches", g1, g2)
	}
	// Go may start a few more threads, at 8 handles each. A socket leaked
	// per switch would add 50 or more.
	if h2 > h1+40 {
		t.Errorf("OS handles grew from %d to %d over 50 more switches", h1, h2)
	}
}

// silentServer accepts, reads until EOF, then never writes or closes
// until the test ends; or, with stream, keeps sending a byte every
// 50 ms after the client half-closes.
func silentServer(t *testing.T, stream bool) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { close(done); ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(io.Discard, c)
				for stream {
					select {
					case <-done:
						return
					case <-time.After(50 * time.Millisecond):
					}
					if _, err := c.Write([]byte{'.'}); err != nil {
						return
					}
				}
				<-done
			}()
		}
	}()
	return netip.AddrPortFrom(lo4, uint16(ln.Addr().(*net.TCPAddr).Port))
}

func TestHalfClosedSessionEndsWhenIdle(t *testing.T) {
	s := startServer(t, netA(), func(s *Server) { s.HalfOpenIdle = 300 * time.Millisecond })
	c, _, err := Dial(ctx5(t), s.Addr(), AddrFrom(silentServer(t, false)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.(*net.TCPConn).CloseWrite() // we are done sending; the server never answers or closes
	start := time.Now()
	waitFor(t, func() bool { tcp, _ := s.Sessions(); return tcp == 0 })
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("stuck half-closed session took %s to end", d)
	}
	if !closedSoon(c) {
		t.Fatal("client side not closed")
	}
}

func TestHalfClosedStreamKeepsGoing(t *testing.T) {
	// A one-way stream after the client half-closes is not idle: it must
	// outlive HalfOpenIdle.
	s := startServer(t, netA(), func(s *Server) { s.HalfOpenIdle = 300 * time.Millisecond })
	c, _, err := Dial(ctx5(t), s.Addr(), AddrFrom(silentServer(t, true)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.(*net.TCPConn).CloseWrite()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := 0
	start := time.Now()
	buf := make([]byte, 64)
	for time.Since(start) < 1200*time.Millisecond {
		n, err := c.Read(buf)
		if err != nil {
			t.Fatalf("stream cut after %s and %d bytes: %v", time.Since(start), got, err)
		}
		got += n
	}
	if got < 10 {
		t.Fatalf("only %d bytes in 1.2s", got)
	}
}

// TestNoSocketWithoutAnAddress: a datagram checked just before a switch must
// not open a socket the new network has no address for; Windows would send
// it over any network.
func TestNoSocketWithoutAnAddress(t *testing.T) {
	b := netB() // IPv4 only
	a := &association{s: NewServer(b), b: &b}
	if c, err := a.outFor(netip.MustParseAddr("2001:db8::1")); err == nil {
		c.Close()
		t.Fatalf("opened %s for IPv6 on a network without it", c.LocalAddr())
	}
}
