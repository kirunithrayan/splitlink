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
	"splitlink/internal/netinfo"
	"splitlink/internal/protect"
	"splitlink/internal/redirect"
)

// fakeGuard records what is blocked.
type fakeGuard struct {
	mu  sync.Mutex
	now string // the blocked programs' names; "-" if not blocking
	log []string
}

func (g *fakeGuard) set(s string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.now != s {
		g.log = append(g.log, s)
	}
	g.now = s
}
func (g *fakeGuard) Block(programs []string) error {
	var names []string
	for _, p := range programs {
		names = append(names, strings.TrimSuffix(filepath.Base(p), ".exe"))
	}
	slices.Sort(names)
	g.set(strings.Join(names, " "))
	return nil
}
func (g *fakeGuard) Unblock() error { g.set("-"); return nil }
func (g *fakeGuard) took() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := strings.Join(g.log, ", ")
	g.log = nil
	return out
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

func TestManagedAppsAreBlockedWithoutTheRedirector(t *testing.T) {
	dir := t.TempDir()
	exe := func(name string) string {
		p := filepath.Join(dir, name, name+".exe")
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte("MZ"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	f := &fixture{t: t}
	f.setNets(true, true)
	eng := engine.New()
	eng.SetAdapters(f.nets)
	g := &fakeGuard{now: "-"}
	d := &diesOnDemand{guard: g, lost: make(chan struct{}), back: make(chan struct{})}
	f.Runner = NewRunner(filepath.Join(dir, "config.json"), eng)
	f.Adapters = func() []netinfo.Adapter { return f.nets }
	f.OpenRedirector = func() (Redirector, error) { return d, nil }
	f.Guard = g
	f.Logf = func(string, ...any) {}
	var closed []string // whose old connections were closed, and what was still blocked then
	f.CloseOld = func(programs []string) (int, error) {
		var names []string
		for _, p := range programs {
			names = append(names, strings.TrimSuffix(filepath.Base(p), ".exe"))
		}
		slices.Sort(names)
		g.mu.Lock()
		defer g.mu.Unlock()
		closed = append(closed, strings.Join(names, " ")+" / "+g.now)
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
	if err := f.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer f.Stop()
	if got := g.took(); got != "never strict, -" {
		t.Errorf("while starting, blocked %q", got)
	}
	if want := []string{"lenient never normal strict / never strict"}; !slices.Equal(closed, want) {
		t.Errorf("old connections were closed for %q, want %q", closed, want)
	}

	// Adding an app: the new list counts, and only for the restart.
	f.edit(func(c *config.Config) {
		a, err := c.AddApp("late", exe("late"), engine.PortFree)
		if err != nil {
			t.Fatal(err)
		}
		a.Route = guidB
	})
	if got := g.took(); got != "late never strict, -" || len(d.atReload) != 1 || d.atReload[0] != "late never strict" {
		t.Errorf("for a restart, blocked %q; during it %q", got, d.atReload)
	}

	// A rule change does not block anything; the redirector dying does, and
	// what changes meanwhile counts at once.
	if _, err := f.Switch("late", engine.DefaultRoute()); err != nil {
		t.Fatal(err)
	}
	if got := g.took(); got != "" || f.Held() {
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
	d.back <- struct{}{}
	<-d.back
	if got := g.took(); got != "-" || f.Held() {
		t.Errorf("when it ran again: %q", got)
	}

	// A protected program is let go before the restart, not blocked in it.
	f.edit(func(c *config.Config) { c.Protected.Add = append(c.Protected.Add, "normal.exe") })
	if got := g.took(); got != "never, -" {
		t.Errorf("protecting an app: blocked %q", got)
	}

	// A restart that did not happen is repeated, and the block stays.
	d.reloadErr = redirect.ErrNotReloaded
	f.edit(func(c *config.Config) { c.RemoveApp("lenient") })
	if got := g.took(); got != "never" || !f.Held() {
		t.Errorf("after a failed restart: %q", got)
	}
	d.reloadErr = nil
	f.again = time.Now().Add(-time.Second)
	f.look()
	if got := g.took(); got != "-" || f.Held() {
		t.Errorf("after it was repeated: %q", got)
	}
	if err := f.Stop(); err != nil {
		t.Fatal(err)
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

func TestEditorRefusals(t *testing.T) {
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
	// A protected app keeps its rule, but nobody can change it.
	if r, code := do(api.Request{Cmd: api.CmdProtect, Program: filepath.Base(os.Args[0])}); code != "" || len(r.Affected) != 1 {
		t.Fatalf("protect: %+v %s", r, code)
	}
	if _, code := do(api.Request{Cmd: api.CmdSwitch, Apps: []string{"x"}, Route: "block"}); code != api.CodeProtected {
		t.Errorf("switching a protected app: %q", code)
	}
}
