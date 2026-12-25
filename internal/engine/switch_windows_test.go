//go:build windows

package engine

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"splitlink/internal/netinfo"
	"splitlink/internal/socks"
)

// Two fake networks on loopback. Their "adapters" have interface index 0,
// so only the source address differs: 127.0.0.1 for LO1, 127.0.0.2 for
// LO2. A test server reports each connection's source, which shows the
// network a session used.

const lo1, lo2 = "{00000000-0000-0000-0000-0000000000A1}", "{00000000-0000-0000-0000-0000000000A2}"

func loAdapter(guid, alias, ip string) netinfo.Adapter {
	return netinfo.Adapter{GUID: guid, Alias: alias, Up: true, Type: "ethernet",
		IPv4: netinfo.FamilyInfo{Addresses: []netinfo.AddrInfo{addr(ip)}, Gateways: []netip.Addr{netip.MustParseAddr(ip)}}}
}

func bothNets() []netinfo.Adapter {
	return []netinfo.Adapter{loAdapter(lo1, "LO1", "127.0.0.1"), loAdapter(lo2, "LO2", "127.0.0.2")}
}

type recorder struct {
	mu  sync.Mutex
	evs []Event
}

func (r *recorder) add(e Event) { r.mu.Lock(); r.evs = append(r.evs, e); r.mu.Unlock() }
func (r *recorder) texts() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, e := range r.evs {
		out = append(out, string(e.Kind)+": "+e.Text)
	}
	return out
}

func newEngine(t *testing.T, apps ...App) (*Engine, *recorder) {
	t.Helper()
	e := New()
	e.Logf = t.Logf
	rec := &recorder{}
	e.OnEvent = rec.add
	e.SetAdapters(bothNets())
	for _, a := range apps {
		if err := e.Add(a); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(e.Close)
	return e, rec
}

// sourceServer writes the connecting source IP, then echoes.
func sourceServer(t *testing.T) netip.AddrPort {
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
				b := make([]byte, 16)
				copy(b, c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().String())
				c.Write(b)
				io.Copy(c, c)
			}()
		}
	}()
	return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(ln.Addr().(*net.TCPAddr).Port))
}

func connect(t *testing.T, e *Engine, id string, srv netip.AddrPort) (net.Conn, string, error) {
	t.Helper()
	st, ok := e.App(id)
	if !ok {
		t.Fatalf("no app %s", id)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, _, err := socks.Dial(ctx, st.Addr, socks.AddrFrom(srv))
	if err != nil {
		return nil, "", err
	}
	b := make([]byte, 16)
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(c, b); err != nil {
		c.Close()
		return nil, "", err
	}
	c.SetReadDeadline(time.Time{})
	return c, strings.TrimRight(string(b), "\x00"), nil
}

func mustConnect(t *testing.T, e *Engine, id string, srv netip.AddrPort, wantSrc string) net.Conn {
	t.Helper()
	c, src, err := connect(t, e, id, srv)
	if err != nil {
		t.Fatalf("%s: %v", id, err)
	}
	if src != wantSrc {
		c.Close()
		t.Fatalf("%s came from %s, want %s", id, src, wantSrc)
	}
	return c
}

func isClosed(c net.Conn) bool {
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err := c.Read(make([]byte, 1))
	var ne net.Error
	return err != nil && !(errors.As(err, &ne) && ne.Timeout())
}

func stillOpen(t *testing.T, c net.Conn) {
	t.Helper()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	defer c.SetDeadline(time.Time{})
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatalf("connection dropped: %v", err)
	}
	b := make([]byte, 4)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "ping" {
		t.Fatalf("connection dropped: %v", err)
	}
}

func TestSwitchMovesOneAppLive(t *testing.T) {
	srv := sourceServer(t)
	e, rec := newEngine(t,
		App{ID: "dl", Name: "Downloader", Route: Via(lo1)},
		App{ID: "chat", Name: "Chat", Route: Via(lo1)})
	dl := mustConnect(t, e, "dl", srv, "127.0.0.1")
	chat := mustConnect(t, e, "chat", srv, "127.0.0.1")
	defer chat.Close()
	port := appAddr(t, e, "dl")

	res, err := e.Switch("dl", Via(lo2))
	if err != nil {
		t.Fatal(err)
	}
	if res.TCP != 1 || res.Effective != "LO2" {
		t.Fatalf("switch result %+v", res)
	}
	if !isClosed(dl) {
		t.Fatal("the switched app's session stayed open")
	}
	stillOpen(t, chat) // the other app is not affected
	dl2 := mustConnect(t, e, "dl", srv, "127.0.0.2")
	dl2.Close()

	// The port never changed: the redirector needs no reload.
	if now := appAddr(t, e, "dl"); now != port {
		t.Fatalf("port changed from %s to %s", port, now)
	}
	if _, err := e.Switch("dl", Via(lo1)); err != nil {
		t.Fatal(err)
	}
	dl3 := mustConnect(t, e, "dl", srv, "127.0.0.1")
	dl3.Close()
	stillOpen(t, chat)
	var got []string
	for _, s := range rec.texts() { // "reconnected" events come at any time
		if strings.HasPrefix(s, string(EventSwitched)+": ") {
			got = append(got, s)
		}
	}
	if len(got) != 2 || !strings.Contains(got[0], "Downloader moved to LO2") {
		t.Fatalf("switch events %q, all %q", got, rec.texts())
	}
}

func appAddr(t *testing.T, e *Engine, id string) netip.AddrPort {
	st, _ := e.App(id)
	return st.Addr
}

func TestSwitchToDownNetworkKeepsRoute(t *testing.T) {
	srv := sourceServer(t)
	e, _ := newEngine(t, App{ID: "a", Name: "App", Route: Via(lo1)})
	c := mustConnect(t, e, "a", srv, "127.0.0.1")
	defer c.Close()
	e.SetAdapters(bothNets()[:1]) // LO2 unplugged
	_, err := e.Switch("a", Via(lo2))
	if !errors.Is(err, ErrNetworkDown) {
		t.Fatalf("switch to a down network: %v", err)
	}
	if !strings.Contains(err.Error(), "App stays on LO1") {
		t.Fatalf("warning does not say the route was kept: %v", err)
	}
	st, _ := e.App("a")
	if !st.Route.Equal(Via(lo1)) {
		t.Fatalf("route changed to %v", st.Route)
	}
	stillOpen(t, c) // nothing was closed
	_, err = e.Switch("a", Via("{00000000-0000-0000-0000-00000000FFFF}"))
	if !errors.Is(err, ErrNetworkDown) {
		t.Fatalf("switch to an unknown network: %v", err)
	}
}

func TestSameRouteIsNoOp(t *testing.T) {
	srv := sourceServer(t)
	e, rec := newEngine(t, App{ID: "a", Name: "App", Route: Via(lo1)})
	c := mustConnect(t, e, "a", srv, "127.0.0.1")
	defer c.Close()
	res, err := e.Switch("a", Via(strings.ToLower(lo1)))
	if err != nil || !res.Unchanged {
		t.Fatalf("%+v %v", res, err)
	}
	stillOpen(t, c)
	if len(rec.texts()) != 0 {
		t.Fatal("no-op switch sent an event")
	}
}

func TestNetworkDropBlockOrFallback(t *testing.T) {
	srv := sourceServer(t)
	e, rec := newEngine(t,
		App{ID: "strict", Name: "Strict", Route: Via(lo2)}, // block on drop (default)
		App{ID: "loose", Name: "Loose", Route: Via(lo2), OnDrop: DropFallback},
		App{ID: "other", Name: "Other", Route: Via(lo1)})
	s1 := mustConnect(t, e, "strict", srv, "127.0.0.2")
	l1 := mustConnect(t, e, "loose", srv, "127.0.0.2")
	o1 := mustConnect(t, e, "other", srv, "127.0.0.1")
	defer o1.Close()

	evs := e.SetAdapters(bothNets()[:1]) // LO2 drops
	if len(evs) != 2 {
		t.Fatalf("drop events %v", rec.texts())
	}
	if !isClosed(s1) || !isClosed(l1) {
		t.Fatal("sessions on the dropped network stayed open")
	}
	stillOpen(t, o1)
	// Strict is refused: never leaks onto LO1.
	_, _, err := connect(t, e, "strict", srv)
	var re *socks.ReplyError
	if !errors.As(err, &re) || re.Code != socks.RepNetworkUnreachable {
		t.Fatalf("strict app while its network is down: %v", err)
	}
	// Loose falls back to normal routing, and says so.
	l2 := mustConnect(t, e, "loose", srv, "127.0.0.1")
	st, _ := e.App("loose")
	if !strings.Contains(st.Effective, "fallback") {
		t.Fatalf("effective %q does not mention the fallback", st.Effective)
	}
	texts := strings.Join(rec.texts(), "\n")
	if !strings.Contains(texts, "Strict: LO2 dropped; its traffic is blocked") || !strings.Contains(texts, "Loose: LO2 dropped; using the default network") {
		t.Fatalf("events:\n%s", texts)
	}

	e.SetAdapters(bothNets()) // LO2 returns
	if !isClosed(l2) {
		t.Fatal("fallback session kept after the network returned")
	}
	mustConnect(t, e, "strict", srv, "127.0.0.2").Close()
	mustConnect(t, e, "loose", srv, "127.0.0.2").Close()
	if !strings.Contains(strings.Join(rec.texts(), "\n"), "Loose: LO2 is back") {
		t.Fatalf("no return event: %v", rec.texts())
	}
	stillOpen(t, o1)
}

func TestAddressChangeMovesApp(t *testing.T) {
	srv := sourceServer(t)
	e, rec := newEngine(t, App{ID: "a", Name: "App", Route: Via(lo2)})
	c := mustConnect(t, e, "a", srv, "127.0.0.2")
	nets := bothNets()
	nets[1] = loAdapter(lo2, "LO2", "127.0.0.3") // new DHCP lease
	e.SetAdapters(nets)
	if !isClosed(c) {
		t.Fatal("session on the old address stayed open")
	}
	mustConnect(t, e, "a", srv, "127.0.0.3").Close()
	if !strings.Contains(strings.Join(rec.texts(), "\n"), "new address") {
		t.Fatalf("events %v", rec.texts())
	}
	// A DNS change alone moves nobody.
	c = mustConnect(t, e, "a", srv, "127.0.0.3")
	defer c.Close()
	nets[1].DNS = []netip.Addr{netip.MustParseAddr("127.0.0.53")}
	e.SetAdapters(nets)
	stillOpen(t, c)
}

func TestBlockAndDefaultRoutes(t *testing.T) {
	srv := sourceServer(t)
	e, _ := newEngine(t, App{ID: "a", Name: "App", Route: Via(lo2)}, App{ID: "d", Name: "OnDefault"})
	c := mustConnect(t, e, "a", srv, "127.0.0.2")
	if _, err := e.Switch("a", BlockRoute()); err != nil {
		t.Fatal(err)
	}
	if !isClosed(c) {
		t.Fatal("blocking kept the session")
	}
	_, _, err := connect(t, e, "a", srv)
	var re *socks.ReplyError
	if !errors.As(err, &re) || re.Code != socks.RepNotAllowed {
		t.Fatalf("blocked app: %v", err)
	}
	// Managed app on the default network keeps its port and moves with
	// the default.
	d := mustConnect(t, e, "d", srv, "127.0.0.1")
	if n := e.DefaultChanged(); n != 1 {
		t.Fatalf("DefaultChanged moved %d apps, want 1", n)
	}
	if !isClosed(d) {
		t.Fatal("app on the default kept its session after the default changed")
	}
	// And it can move off the default and back.
	if _, err := e.Switch("d", Via(lo2)); err != nil {
		t.Fatal(err)
	}
	mustConnect(t, e, "d", srv, "127.0.0.2").Close()
	if _, err := e.Switch("d", DefaultRoute()); err != nil {
		t.Fatal(err)
	}
	mustConnect(t, e, "d", srv, "127.0.0.1").Close()
}

func TestSwitchManyAndRemove(t *testing.T) {
	srv := sourceServer(t)
	e, _ := newEngine(t, App{ID: "a", Name: "A", Route: Via(lo1)}, App{ID: "b", Name: "B", Route: Via(lo1)}, App{ID: "c", Name: "C", Route: Via(lo1)})
	cc := mustConnect(t, e, "c", srv, "127.0.0.1")
	defer cc.Close()
	res, errs := e.SwitchMany([]string{"a", "b", "nope"}, Via(lo2))
	if len(res) != 2 || !errors.Is(errs["nope"], ErrUnknownApp) {
		t.Fatalf("%v %v", res, errs)
	}
	mustConnect(t, e, "a", srv, "127.0.0.2").Close()
	mustConnect(t, e, "b", srv, "127.0.0.2").Close()
	stillOpen(t, cc)

	st, _ := e.App("a")
	if err := e.Remove("a"); err != nil {
		t.Fatal(err)
	}
	if !PortFree(st.Addr.Port()) {
		t.Fatal("removed app's port still open")
	}
	if err := e.Add(App{ID: "x", Name: "X", Port: appAddr(t, e, "b").Port()}); err == nil {
		t.Fatal("two apps on one port")
	}
	stillOpen(t, cc)
}

func TestSetOnDropAppliesNow(t *testing.T) {
	srv := sourceServer(t)
	e, _ := newEngine(t, App{ID: "a", Name: "A", Route: Via(lo2)})
	e.SetAdapters(bothNets()[:1])
	if _, _, err := connect(t, e, "a", srv); err == nil {
		t.Fatal("blocked app connected")
	}
	if err := e.SetOnDrop("a", DropFallback); err != nil {
		t.Fatal(err)
	}
	mustConnect(t, e, "a", srv, "127.0.0.1").Close()
}

// TestDefaultChangeMovesOnlyAppsOnIt feeds the watcher a sequence of
// default networks and checks which connections survive each step.
func TestDefaultChangeMovesOnlyAppsOnIt(t *testing.T) {
	srv := sourceServer(t)
	e, rec := newEngine(t,
		App{ID: "def", Name: "OnDefault"},
		App{ID: "fall", Name: "Fallback", Route: Via("{00000000-0000-0000-0000-0000000000B1}"), OnDrop: DropFallback},
		App{ID: "ruled", Name: "Ruled", Route: Via(lo2)})
	wifi := defaultNet{if4: 11, src4: netip.MustParseAddr("10.0.0.5")}
	tether := defaultNet{if4: 10, src4: netip.MustParseAddr("10.1.0.9"), if6: 10}
	now := wifi
	e.readDefault = func() defaultNet { return now }

	ruled := mustConnect(t, e, "ruled", srv, "127.0.0.2")
	defer ruled.Close()
	def := mustConnect(t, e, "def", srv, "127.0.0.1")
	fall := mustConnect(t, e, "fall", srv, "127.0.0.1")
	quiet := func(step string) {
		t.Helper()
		e.watchDefault()
		stillOpen(t, def)
		stillOpen(t, fall)
		if len(rec.texts()) != 0 {
			t.Fatalf("%s: events %v", step, rec.texts())
		}
	}
	quiet("first look")
	quiet("no change")
	now = defaultNet{}
	quiet("no default for a moment")
	now = wifi
	quiet("same default is back")
	now.if6 = 11
	quiet("IPv6 appeared on the same network")

	now = tether
	e.watchDefault()
	if !isClosed(def) || !isClosed(fall) {
		t.Fatal("an app following the default kept its old connection")
	}
	stillOpen(t, ruled) // has its own network: not touched
	if got := strings.Join(rec.texts(), "\n"); !strings.Contains(got, "OnDefault follows the new default") || !strings.Contains(got, "Fallback follows the new default") || strings.Contains(got, "Ruled") {
		t.Fatalf("events:\n%s", got)
	}

	// Same network, new address: old connections are dead, so reconnect.
	def = mustConnect(t, e, "def", srv, "127.0.0.1")
	now.src4 = netip.MustParseAddr("10.1.0.77")
	e.watchDefault()
	if !isClosed(def) {
		t.Fatal("kept a connection from the default's old address")
	}
	stillOpen(t, ruled)
}

func TestRevertToDownNetworkFollowsTheRule(t *testing.T) {
	srv := sourceServer(t)
	e, _ := newEngine(t, App{ID: "a", Name: "App", Route: Via(lo1)}, App{ID: "f", Name: "Falls", Route: Via(lo1), OnDrop: DropFallback})
	e.SetAdapters(bothNets()[:1]) // LO2 unplugged
	for id, want := range map[string]string{"a": "blocked: LO2", "f": "default network (fallback"} {
		if _, err := e.Revert(id, Via(lo2)); err != nil {
			t.Fatal(err)
		}
		if st, _ := e.App(id); !strings.HasPrefix(st.Effective, want) {
			t.Errorf("%s is on %q, want %q", id, st.Effective, want)
		}
	}
	if c, src, err := connect(t, e, "a", srv); err == nil {
		c.Close()
		t.Fatalf("the app got out from %s although its rule blocks it", src)
	}
	e.SetAdapters(bothNets())
	mustConnect(t, e, "a", srv, "127.0.0.2").Close()
}

func TestBlockedAppIsReportedOnce(t *testing.T) {
	srv := sourceServer(t)
	e, rec := newEngine(t, App{ID: "a", Name: "App", Route: BlockRoute()})
	count := func() int { return strings.Count(strings.Join(rec.texts(), "|"), "tried to go online") }
	for range 3 {
		connect(t, e, "a", srv)
	}
	if n := count(); n != 1 {
		t.Errorf("reported %d times, want 1: %q", n, rec.texts())
	}
	e.Switch("a", Via(lo1))
	e.Refused("a", "TCP") // too late: it may go online now
	e.Switch("a", BlockRoute())
	if n := count(); n != 1 {
		t.Errorf("after switches: %d reports, want 1", n)
	}
	for range 3 { // Windows' firewall can be what stops it
		e.Refused("a", "UDP")
	}
	connect(t, e, "a", srv)
	e.Refused("nobody", "TCP")
	if n := count(); n != 2 {
		t.Errorf("after a new switch to block: %d reports, want 2", n)
	}
}
