//go:build windows

package rules

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"splitlink/internal/api"
	"splitlink/internal/config"
	"splitlink/internal/engine"
	"splitlink/internal/firewall"
	"splitlink/internal/netinfo"
	"splitlink/internal/protect"
	"splitlink/internal/redirect"
)

// fakeGuard records what is blocked.
type fakeGuard struct {
	mu sync.Mutex
	// now holds the offline programs' names; and after a semicolon those of
	// the redirected ones, "but" the networks they may use. It is "-" if
	// nothing is blocked.
	now      string
	log      []string
	attempts chan firewall.Attempt // nil if nobody can hear of them
}

func (g *fakeGuard) set(s string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.now != s {
		g.log = append(g.log, s)
	}
	g.now = s
}
func (g *fakeGuard) Block(offline, redirected []string, covered []uint64) error {
	s := bases(offline)
	if len(redirected) > 0 {
		s += fmt.Sprintf("; %s but %d", bases(redirected), covered)
	}
	g.set(s)
	return nil
}
func (g *fakeGuard) Unblock() error { g.set("-"); return nil }
func (g *fakeGuard) Attempts() (<-chan firewall.Attempt, error) {
	if g.attempts == nil {
		return nil, errors.New("this is not a firewall")
	}
	return g.attempts, nil
}
func (g *fakeGuard) took() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := strings.Join(g.log, ", ")
	g.log = nil
	return out
}

func bases(programs []string) string {
	var names []string
	for _, p := range programs {
		names = append(names, strings.TrimSuffix(filepath.Base(p), ".exe"))
	}
	slices.Sort(names)
	return strings.Join(names, " ")
}

// diesOnDemand is a redirector whose service can die.
type diesOnDemand struct {
	fakeRedirector
	guard      *fakeGuard
	atReload   []string // what was blocked when each Reload ran
	reloadErr  error
	lost, back chan struct{}
}

func (d *diesOnDemand) Reload(ctx context.Context, c []byte) error {
	d.guard.mu.Lock()
	d.atReload = append(d.atReload, d.guard.now)
	d.guard.mu.Unlock()
	d.fakeRedirector.Reload(ctx, c)
	return d.reloadErr
}
func (d *diesOnDemand) Watch(ctx context.Context, _ time.Duration, lost func(), back func(time.Duration)) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-d.lost:
			lost()
			d.lost <- struct{}{}
		case <-d.back:
			back(time.Second)
			d.back <- struct{}{}
		}
	}
}

// guarded4 is a runner with a guard and an app of every kind. closed gets
// whose connections were closed, from where, and what was blocked then.
func guarded4(t *testing.T) (f *fixture, g *fakeGuard, d *diesOnDemand, exe func(name string) string, closed *[]string) {
	dir := t.TempDir()
	exe = func(name string) string {
		p := filepath.Join(dir, name, name+".exe")
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte("MZ"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	f = &fixture{t: t}
	f.setNets(true, true)
	eng := engine.New()
	eng.SetAdapters(f.nets)
	g = &fakeGuard{now: "-", attempts: make(chan firewall.Attempt)}
	d = &diesOnDemand{guard: g, lost: make(chan struct{}), back: make(chan struct{})}
	d.see(map[uint64]bool{1: true, 2: false})
	f.Runner = NewRunner(filepath.Join(dir, "config.json"), eng)
	f.Adapters = func() []netinfo.Adapter { f.mu.Lock(); defer f.mu.Unlock(); return f.nets }
	f.OpenRedirector = func() (Redirector, error) { return d, nil }
	f.Guard = g
	f.Logf = func(s string, a ...any) { f.mu.Lock(); f.log = append(f.log, fmt.Sprintf(s, a...)); f.mu.Unlock() }
	f.uses = func() uint32 { return 0 }
	closed = &[]string{}
	f.CloseOld = func(programs []string, from ...netip.Addr) (int, error) {
		g.mu.Lock()
		defer g.mu.Unlock()
		*closed = append(*closed, fmt.Sprintf("%s from %v / %s", bases(programs), from, g.now))
		return 0, nil
	}
	c := &config.Config{Version: 1, Networks: map[string]*config.Network{}, Apps: map[string]*config.App{}}
	for _, a := range []struct{ name, route, drop string }{
		{"strict", guidA, "block"}, {"lenient", guidA, "fallback"}, {"normal", "default", ""}, {"never", "block", ""},
	} {
		app, err := c.AddApp(a.name, exe(a.name), engine.PortFree)
		if err != nil {
			t.Fatal(err)
		}
		app.Route, app.OnNetworkDown = a.route, a.drop
	}
	if err := c.Save(f.path); err != nil {
		t.Fatal(err)
	}
	return f, g, d, exe, closed
}

func TestManagedAppsAreBlockedWithoutTheRedirector(t *testing.T) {
	f, g, d, exe, closed := guarded4(t)
	if err := f.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer f.Stop()
	if got := g.took(); got != "never strict, never; strict but [1]" {
		t.Errorf("while starting, blocked %q", got)
	}
	if want := []string{"lenient never normal strict from [] / never strict"}; !slices.Equal(*closed, want) {
		t.Errorf("old connections were closed for %q, want %q", *closed, want)
	}

	// Adding an app: the new list counts at once.
	f.edit(func(c *config.Config) {
		a, err := c.AddApp("late", exe("late"), engine.PortFree)
		if err != nil {
			t.Fatal(err)
		}
		a.Route = guidB
	})
	if got := g.took(); got != "never; late strict but [1], late never strict, never; late strict but [1]" || len(d.atReload) != 1 || d.atReload[0] != "late never strict" {
		t.Errorf("for a restart, blocked %q; during it %q", got, d.atReload)
	}

	// An app that may use the default network is let go. The redirector
	// dying blocks the others everywhere, and what changes meanwhile counts
	// at once.
	if _, err := f.Switch("late", engine.DefaultRoute()); err != nil {
		t.Fatal(err)
	}
	if got := g.took(); got != "never; strict but [1]" || f.Held() {
		t.Errorf("a switch blocked %q", got)
	}
	d.lost <- struct{}{}
	<-d.lost
	if got := g.took(); got != "never strict" || !f.Held() {
		t.Errorf("when the redirector died, blocked %q", got)
	}
	if _, err := f.Switch("normal", engine.Via(guidB)); err != nil {
		t.Fatal(err)
	}
	if err := f.SetOnDrop("strict", engine.DropFallback); err != nil {
		t.Fatal(err)
	}
	if got := g.took(); got != "never normal strict, never normal" {
		t.Errorf("after rule changes meanwhile, blocked %q", got)
	}
	f.lookAtNetworks(true) // says that it still gets apps' traffic
	if got := g.took(); got != "" {
		t.Errorf("a look at the networks meanwhile: %q", got)
	}
	d.back <- struct{}{}
	<-d.back
	if got := g.took(); got != "never; normal but [1]" || f.Held() {
		t.Errorf("when it ran again: %q", got)
	}

	// A protected program is let go before the restart, not blocked in it.
	f.edit(func(c *config.Config) { c.Protected.Add = append(c.Protected.Add, "normal.exe") })
	if got := g.took(); got != "never" || len(d.atReload) != 2 || d.atReload[1] != "never" {
		t.Errorf("protecting an app: blocked %q, during the restart %q", got, d.atReload)
	}

	// A restart that did not happen is repeated, and the block stays.
	d.reloadErr = redirect.ErrNotReloaded
	f.edit(func(c *config.Config) { c.RemoveApp("lenient") })
	if got := g.took(); got != "" || g.now != "never" || !f.Held() {
		t.Errorf("after a failed restart: %q, then %q", got, g.now)
	}
	d.reloadErr = nil
	f.again = time.Now().Add(-time.Second)
	f.look()
	if got := g.took(); got != "" || g.now != "never" || f.Held() {
		t.Errorf("after it was repeated: %q, then %q", got, g.now)
	}
	if err := f.Stop(); err != nil {
		t.Fatal(err)
	}
	if got := g.took(); got != "-" {
		t.Errorf("after stopping: %q", got)
	}
}

// Programs can use a new network a moment before the redirector notices it.
func TestManagedAppsWaitForTheRedirectorOnANewNetwork(t *testing.T) {
	f, g, d, _, closed := guarded4(t)
	if err := f.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer f.Stop()
	g.took()
	*closed = nil

	// follow does this by itself; the test wants to see every step.
	for _, step := range []struct {
		what    string
		sees    map[uint64]bool
		blocked string
		closed  []string
	}{
		{"nothing new", map[uint64]bool{1: true, 2: false}, "", nil},
		{"B is noticed", map[uint64]bool{1: true, 2: true}, "never; strict but [1 2]", []string{"lenient normal from [127.0.0.3] / never; strict but [1 2]"}},
		{"A goes", map[uint64]bool{2: true}, "never; strict but [2]", nil},
		{"the driver does not answer", nil, "", nil},
		{"A returns, not noticed yet", map[uint64]bool{1: false, 2: true}, "", nil},
		{"both go", map[uint64]bool{}, "never; strict but []", nil},
		{"A is noticed", map[uint64]bool{1: true}, "never; strict but [1]", []string{"lenient normal from [127.0.0.2] / never; strict but [1]"}},
		{"one without an address", map[uint64]bool{1: true, 9: true}, "never; strict but [1 9]", nil},
	} {
		d.see(step.sees)
		f.lookAtNetworks(false)
		if got := g.took(); got != step.blocked || !slices.Equal(*closed, step.closed) {
			t.Errorf("%s: blocked %q, want %q; closed %q, want %q", step.what, got, step.blocked, *closed, step.closed)
		}
		*closed = nil
	}
	if f.Held() {
		t.Error("the redirector runs, but the status says it does not")
	}

	// Without a strict app nothing has to be blocked.
	for _, name := range []string{"never", "strict"} {
		if _, err := f.Switch(name, engine.DefaultRoute()); err != nil {
			t.Fatal(err)
		}
	}
	if got := g.took(); got != "; strict but [1 9], -" {
		t.Errorf("without a strict app: %q", got)
	}
}

// An app without a network of its own stays offline, and is let go as soon as
// it has one. What the redirector sees makes no difference.
func TestAppsWithoutANetworkAreOffline(t *testing.T) {
	f, g, d, exe, closed := guarded4(t)
	if err := f.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer f.Stop()
	nets := func(a, b bool) func() error {
		return func() error { f.mu.Lock(); f.setNets(a, b); f.mu.Unlock(); f.lookAtNetworks(true); return nil }
	}
	to := func(name string, r engine.Route) func() error {
		return func() error { _, err := f.Switch(name, r); return err }
	}
	g.took()
	*closed = nil
	for _, step := range []struct {
		what    string
		do      func() error
		blocked string
	}{
		{"B goes", nets(true, false), ""},
		{"A goes too", nets(false, false), "never strict"},
		{"only B returns", nets(false, true), ""},
		{"A returns", nets(true, true), "never; strict but [1]"},
		{"blocking an app", to("strict", engine.BlockRoute()), "never strict"},
		{"letting both go online", func() error { return errors.Join(to("never", engine.Via(guidB))(), to("strict", engine.Via(guidA))()) },
			"strict; never but [1], ; never strict but [1]"},
		{"for a while only", func() error { _, err := f.SwitchTemporarily("strict", engine.BlockRoute()); return err }, "strict; never but [1]"},
		{"B goes again", nets(true, false), "never strict"},
		{"not blocking it then", func() error { return f.SetOnDrop("never", engine.DropFallback) }, "strict"},
		{"blocking it then", func() error { return f.SetOnDrop("never", engine.DropBlock) }, "never strict"},
	} {
		if err := step.do(); err != nil {
			t.Fatalf("%s: %v", step.what, err)
		}
		if got := g.took(); got != step.blocked {
			t.Errorf("%s: blocked %q, want %q", step.what, got, step.blocked)
		}
	}
	if len(*closed) > 0 {
		t.Errorf("connections were closed for %q", *closed)
	}

	// A list that could not be read says nothing.
	f.mu.Lock()
	f.nets = nil
	f.mu.Unlock()
	f.lookAtNetworks(true)
	if got := g.took(); got != "" {
		t.Errorf("without a list of networks: %q", got)
	}

	// While the redirector is gone a network may return. The app may not use
	// it before the redirector is back.
	d.lost <- struct{}{}
	<-d.lost
	nets(true, true)()
	if got := g.took(); got != "" {
		t.Errorf("a network without the redirector: %q", got)
	}
	d.back <- struct{}{}
	<-d.back
	if got := g.took(); got != "strict; never but [1]" {
		t.Errorf("when both are back: %q", got)
	}

	// What the guard stops is reported like what the app's port refuses, but
	// only if the route is the reason.
	eng := f.Engine
	told := make(chan string, 10)
	eng.OnEvent = func(ev engine.Event) { told <- string(ev.Kind) + " " + ev.App }
	for _, name := range []string{"never", "strict", "normal", "strict"} {
		g.attempts <- firewall.Attempt{Program: exe(name), Proto: "TCP"}
	}
	g.attempts <- firewall.Attempt{Program: `C:\gone.exe`, Proto: "TCP"} // the one before it has been dealt with now
	if got := <-told; got != "blocked strict" || len(told) > 0 {
		t.Errorf("told %q and %d more", got, len(told))
	}
}

// follow sees a network that the redirector notices, without being told.
func TestFollow(t *testing.T) {
	f, g, d, _, _ := guarded4(t)
	if err := f.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer f.Stop()
	g.took()
	d.see(map[uint64]bool{2: true})
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if got := g.took(); got == "never; strict but [2]" {
			break
		} else if got != "" || time.Now().After(end) {
			t.Fatalf("blocked %q", got)
		}
	}

	// It also sees that a network is gone.
	f.mu.Lock()
	f.setNets(false, true)
	f.mu.Unlock()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if got := g.took(); got == "never strict" {
			break
		} else if got != "" || time.Now().After(end) {
			t.Fatalf("without A blocked %q", got)
		}
	}
}

// If nobody can tell which networks the redirector has noticed, managed apps
// must still work, and those without a network must not. Not hearing of
// attempts changes nothing.
func TestBlindToNetworks(t *testing.T) {
	f, g, d, _, _ := guarded4(t)
	d.see(nil)
	g.attempts = nil
	if err := f.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer f.Stop()
	if got := g.took(); got != "never strict, never" || !f.logged("cannot see which networks") || !f.logged("not a firewall") {
		t.Errorf("blocked %q; log %q", got, f.log)
	}
	d.see(map[uint64]bool{1: true})
	f.lookAtNetworks(false)
	if got := g.took(); got != "never; strict but [1]" && got != "" { // follow may have been first
		t.Errorf("after it answered: %q", got)
	}
}

// The network Windows uses is not noticed: the redirector gets one restart,
// then the user is told.
func TestNetworkTheRedirectorDoesNotNotice(t *testing.T) {
	for _, c := range []struct {
		name     string
		sees     map[uint64]bool
		restarts int // until the user is told
		looks    int
	}{
		{"the driver knows it", map[uint64]bool{1: true, 2: false}, 1, 8},
		{"the driver does not know it", map[uint64]bool{1: true}, 0, 3},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, g, d, _, _ := guarded4(t)
			f.nets[1].IfIndex = 7
			f.uses = func() uint32 { return 7 }
			d.see(c.sees)
			if err := f.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			defer f.Stop()
			ctx := context.Background()
			for i := 1; i < c.looks; i++ {
				f.check(ctx, true)
				if f.Unseen() != "" {
					t.Fatalf("told after %d looks", i)
				}
			}
			f.check(ctx, true)
			if f.Unseen() != "B" || len(d.atReload) != c.restarts || !f.logged("blocked on B, the network Windows uses now") {
				t.Errorf("unseen %q, %d restarts, log %q", f.Unseen(), len(d.atReload), f.log)
			}
			for range 10 {
				f.check(ctx, true)
			}
			if len(d.atReload) != c.restarts {
				t.Errorf("it was restarted %d times", len(d.atReload))
			}
			g.took()
			d.see(map[uint64]bool{1: true, 2: true})
			f.lookAtNetworks(false)
			f.check(ctx, true)
			if f.Unseen() != "" || !f.logged("can go online again") {
				t.Errorf("after it was noticed: unseen %q, log %q", f.Unseen(), f.log)
			}

			// It goes away while it is not noticed.
			d.see(c.sees)
			f.lookAtNetworks(false)
			for range c.looks {
				f.check(ctx, true)
			}
			told := f.Unseen()
			f.uses = func() uint32 { return 0 }
			f.check(ctx, true)
			if told != "B" || f.Unseen() != "" {
				t.Errorf("unseen %q, and without any network %q", told, f.Unseen())
			}
		})
	}
}

// If the redirector cannot be started at all, the caller still has the
// block and decides.
func TestFailedStartStaysBlocked(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "app", "strict.exe")
	os.MkdirAll(filepath.Dir(exe), 0o755)
	os.WriteFile(exe, []byte("MZ"), 0o755)
	c := &config.Config{Version: 1, Networks: map[string]*config.Network{}, Apps: map[string]*config.App{}}
	a, err := c.AddApp("strict", exe, engine.PortFree)
	if err != nil {
		t.Fatal(err)
	}
	a.Route = "block"
	path := filepath.Join(dir, "config.json")
	c.Save(path)
	g := &fakeGuard{now: "-"}
	r := NewRunner(path, engine.New())
	r.Guard = g
	r.OpenRedirector = func() (Redirector, error) { return nil, redirect.ErrNotInstalled }
	if err := r.Start(context.Background()); !errors.Is(err, redirect.ErrNotInstalled) {
		t.Fatal(err)
	}
	if g.now != "strict" {
		t.Errorf("blocked %q", g.now)
	}
}

func TestLastGoodRules(t *testing.T) {
	dir := t.TempDir()
	path, good := filepath.Join(dir, "config.json"), filepath.Join(dir, "good.json")
	run := func(text string) (*Runner, *[]string, error) {
		var log []string
		if text != "" {
			os.WriteFile(path, []byte(text), 0o644)
		}
		r := NewRunner(path, engine.New())
		r.LastGood = good
		r.Logf = func(f string, a ...any) { log = append(log, f) }
		t.Cleanup(func() { r.Stop() })
		return r, &log, r.Start(context.Background())
	}
	broken := `{"apps": {"x": {"nam": "X"}}}`
	if _, _, err := run(broken); err == nil {
		t.Error("a broken file was used although there is no copy")
	}
	r, _, err := run(`{"apps": {"x": {"name": "X", "match": "sltest-x.exe", "route": "block"}}}`)
	if err != nil {
		t.Fatal(err)
	}
	r.Stop()
	r, log, err := run(broken)
	if err != nil || r.Config().Apps["x"] == nil || r.Mistake() == "" || len(*log) == 0 {
		t.Fatalf("a broken file at the start: %v, mistake %q, log %q", err, r.Mistake(), *log)
	}
	if b, _ := os.ReadFile(path); string(b) != broken {
		t.Error("the user's file was written over")
	}
	if err := r.Edit(context.Background(), func(*config.Config) error { return nil }); err == nil {
		t.Error("an edit of a broken file was accepted")
	}
}

func TestEditIsUsedAtOnce(t *testing.T) {
	f := start(t, `{"apps": {"x": {"name": "X", "match": "`+strings.ReplaceAll(os.Args[0], `\`, `\\`)+`", "route": "A"}}}`)
	err := f.Edit(context.Background(), func(c *config.Config) error { c.Apps["x"].Route = guidB; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := f.Engine.App("x"); !strings.EqualFold(s.Route.Network, guidB) {
		t.Errorf("route %v", s.Route)
	}
	no := errors.New("no")
	if err := f.Edit(context.Background(), func(c *config.Config) error { c.RemoveApp("x"); return no }); !errors.Is(err, no) {
		t.Error(err)
	}
	if _, ok := f.Engine.App("x"); !ok {
		t.Error("a refused edit was used")
	}
}

// Another program may have taken an app's port while SplitLink was off.
func TestTakenPort(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	taken := ln.Addr().(*net.TCPAddr).Port
	f := start(t, fmt.Sprintf(`{"apps": {
		"x": {"name": "X", "match": %q, "route": "A", "port": %d},
		"y": {"name": "Y", "match": "slt-y.exe", "route": "B"}}}`, os.Args[0], taken))
	x, ok := f.Engine.App("x")
	if _, other := f.Engine.App("y"); !ok || !other {
		t.Fatal("a taken port kept an app from starting")
	}
	c, err := config.Load(f.path)
	if err != nil {
		t.Fatal(err)
	}
	if int(x.Port) == taken || c.Apps["x"].Port != x.Port || !strings.HasSuffix(f.redir.apps(t), fmt.Sprintf("=%d", x.Port)) {
		t.Errorf("engine %d, saved %d, redirector %s", x.Port, c.Apps["x"].Port, f.redir.apps(t))
	}
}

// An app that is kept offline is updated. The firewall must know its new
// folder at once, before the new version starts.
func TestOfflineAppStaysOfflineAfterAnUpdate(t *testing.T) {
	f, g, _, exe, _ := guarded4(t)
	top := filepath.Join(filepath.Dir(filepath.Dir(exe("never"))), "Upd")
	put(t, top, "app-1.0.1", "slt-off.exe")
	c, err := config.Load(f.path)
	if err != nil {
		t.Fatal(err)
	}
	a, err := c.AddApp("off", filepath.Join(top, "app-*", "slt-off.exe"), engine.PortFree)
	if err != nil {
		t.Fatal(err)
	}
	a.Route = "block"
	if err := c.Save(f.path); err != nil {
		t.Fatal(err)
	}
	if err := f.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer f.Stop()
	f.look()
	if got := g.took(); !strings.HasSuffix(got, "never slt-off; strict but [1]") {
		t.Fatalf("at the start, blocked %q", got)
	}
	put(t, top, "app-1.0.2", "slt-off.exe")
	f.look()
	if got := g.took(); got != "never slt-off slt-off; strict but [1]" {
		t.Errorf("with a new version, blocked %q", got)
	}
	f.look()
	if got := g.took(); got != "" {
		t.Errorf("nothing new, blocked %q", got)
	}
}

func TestEditor(t *testing.T) {
	const a = "{AAAAAAAA-0000-0000-0000-000000000001}"
	adapters := []netinfo.Adapter{{GUID: a, Alias: "A", Up: true, IPv4: netinfo.FamilyInfo{Enabled: true, Gateways: []netip.Addr{netip.MustParseAddr("192.0.2.1")}}}}
	e := Editor{Shipped: protect.Shipped(), Adapters: adapters, Free: func(uint16) bool { return true }}
	path := filepath.Join(t.TempDir(), "config.json")
	do := func(q api.Request) (*api.Response, string) {
		t.Helper()
		if err := q.Validate(); err != nil {
			t.Fatal(err)
		}
		var out *api.Response
		_, err := EditFile(path, adapters, func(cfg *config.Config) (err error) { out, err = DoWithBackup(e, cfg, q, path); return err })
		if err != nil {
			return nil, AsError(err).Code
		}
		return out, ""
	}
	if r, code := do(api.Request{Cmd: api.CmdAddApp, App: "X", Program: os.Args[0], Route: "A"}); code != "" || r.App.RouteName != "A" || r.Missing || r.Found != nil {
		t.Fatalf("add: %+v %s", r, code)
	}
	before, _ := os.ReadFile(path)
	for _, c := range []struct {
		code string
		q    api.Request
	}{
		{api.CodeBadRequest, api.Request{Cmd: api.CmdAddApp, App: "x", Program: "slt-other.exe"}}, // the name is taken
		{api.CodeProtected, api.Request{Cmd: api.CmdAddApp, App: "Game", Program: "RocketLeague.exe"}},
		{api.CodeUnknown, api.Request{Cmd: api.CmdAddApp, App: "Y", Program: "slt-y.exe", Route: "Moon"}},
		{api.CodeUnknown, api.Request{Cmd: api.CmdSwitch, Apps: []string{"X", "nobody"}, Route: "block"}},
		{api.CodeUnknown, api.Request{Cmd: api.CmdOnDrop, App: "nobody", OnDrop: "block"}},
		{api.CodeUnknown, api.Request{Cmd: api.CmdUnprotect, Program: "slt-never.exe"}},
		{api.CodeUnknown, api.Request{Cmd: api.CmdNameNetwork, Network: "Moon", Nickname: "M"}},
		{api.CodeBadRequest, api.Request{Cmd: api.CmdImport, Rules: "{}"}},
	} {
		if _, code := do(c.q); code != c.code {
			t.Errorf("%s %+v: %q, want %q", c.q.Cmd, c.q, code, c.code)
		}
		if now, _ := os.ReadFile(path); string(now) != string(before) {
			t.Fatalf("%s was refused but changed the file:\n%s", c.q.Cmd, now)
		}
	}

	// A rule covers every version of its program, and takes the place of one
	// for a single version. Its port stays.
	top := t.TempDir()
	one, two := put(t, top, "Chat", "app-1.0.1", "slt-chat.exe"), put(t, top, "Chat", "app-1.0.2", "slt-chat.exe")
	every := filepath.Join(top, "Chat", "app-*", "slt-chat.exe")
	var port uint16
	if _, err := EditFile(path, adapters, func(cfg *config.Config) error {
		old, err := cfg.AddApp("Chat", one, e.Free)
		if err == nil {
			port, old.Route, old.OnNetworkDown = old.Port, "block", "fallback"
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// Two rules of which each is for one version can only be written by hand.
	if _, err := EditFile(path, adapters, func(cfg *config.Config) error {
		_, err := cfg.AddApp("Chat 2", two, e.Free)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, code := do(api.Request{Cmd: api.CmdAddApp, App: "Chat", Program: put(t, top, "Chat", "app-1.0.3", "slt-chat.exe")}); code != api.CodeBadRequest {
		t.Errorf("a rule that would cover another app's program: %q", code)
	}
	if _, code := do(api.Request{Cmd: api.CmdRemoveApp, App: "Chat 2"}); code != "" {
		t.Fatal(code)
	}
	for _, c := range []struct {
		what, name, program, route, code, match, drop string
	}{
		{"another version under another name", "Chat 2", two, "A", api.CodeBadRequest, "", ""},
		{"another program under a name that is used", "Chat", put(t, top, "Other", "slt-other.exe"), "A", api.CodeBadRequest, "", ""},
		{"another version", "chat", two, "A", "", every, "fallback"},
		{"it is covered now", "Chat 2", one, "A", api.CodeBadRequest, "", ""},
		{"it is covered now, and has that name", "Chat", two, "A", api.CodeBadRequest, "", ""},
		{"a new app", "Web", put(t, top, "Web", "2.4.1", "slt-web.exe"), "A", "", filepath.Join(top, "Web", "*", "slt-web.exe"), "block"},
	} {
		r, code := do(api.Request{Cmd: api.CmdAddApp, App: c.name, Program: c.program, Route: c.route})
		if code != c.code {
			t.Errorf("%s: %q, want %q", c.what, code, c.code)
		} else if code == "" && (r.App.Program != c.match || r.App.RouteName != "A" || r.App.OnDrop != c.drop || r.Missing || (c.name == "chat") != (r.App.Port == port)) {
			t.Errorf("%s: %+v", c.what, r.App)
		}
	}
	// A program that is gone gives its rule to the one that is added.
	os.RemoveAll(filepath.Join(top, "Chat"))
	if r, code := do(api.Request{Cmd: api.CmdAddApp, App: "Chat", Program: filepath.Join(top, "Other", "slt-other.exe")}); code != "" || r.App.Port != port || r.App.Program != filepath.Join(top, "Other", "slt-other.exe") || r.App.OnDrop != "fallback" {
		t.Errorf("moved: %+v %s", r, code)
	}
	// One version with an anti-cheat protects the others.
	put(t, top, "Game", "2.0.0", "EasyAntiCheat", "setup.exe")
	put(t, top, "Game", "2.0.0", "slt-game.exe")
	if _, code := do(api.Request{Cmd: api.CmdAddApp, App: "Game", Program: put(t, top, "Game", "1.0.0", "slt-game.exe")}); code != api.CodeProtected {
		t.Errorf("a game whose next version has an anti-cheat: %q", code)
	}

	// A protected app keeps its rule, but nobody can change it.
	if r, code := do(api.Request{Cmd: api.CmdProtect, Program: filepath.Base(os.Args[0])}); code != "" || len(r.Affected) != 1 {
		t.Fatalf("protect: %+v %s", r, code)
	}
	if _, code := do(api.Request{Cmd: api.CmdSwitch, Apps: []string{"x"}, Route: "block"}); code != api.CodeProtected {
		t.Errorf("switching a protected app: %q", code)
	}
}
