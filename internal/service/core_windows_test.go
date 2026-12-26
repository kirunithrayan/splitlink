//go:build windows

package service

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"splitlink/internal/api"
	"splitlink/internal/engine"
	"splitlink/internal/firewall"
	"splitlink/internal/netinfo"
	"splitlink/internal/netmgr"
	"splitlink/internal/pipe"
	"splitlink/internal/redirect"
	"splitlink/internal/rules"
)

const (
	guidA = "{AAAAAAAA-0000-0000-0000-000000000001}"
	guidB = "{BBBBBBBB-0000-0000-0000-000000000002}"
)

type fakeNets struct {
	mu   sync.Mutex
	sess *netmgr.Session
	log  []string
	fail error
}

func (f *fakeNets) note(s string) { f.log = append(f.log, s) }
func (f *fakeNets) took() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := strings.Join(f.log, " ")
	f.log = nil
	return s
}
func (f *fakeNets) Session() *netmgr.Session { f.mu.Lock(); defer f.mu.Unlock(); return f.sess }
func (f *fakeNets) Retarget(guid string) ([]netmgr.Change, []string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return nil, nil, f.fail
	}
	f.sess = &netmgr.Session{Target: guid}
	f.note("default=" + guid[1:2])
	return nil, nil, nil
}
func (f *fakeNets) Reconcile() ([]netmgr.Change, error) { return nil, nil }
func (f *fakeNets) Restore() netmgr.RestoreReport {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sess = nil
	f.note("restored")
	return netmgr.RestoreReport{Complete: true}
}
func (f *fakeNets) RestoreAtShutdown() netmgr.RestoreReport {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sess = nil
	f.note("restored-at-shutdown")
	return netmgr.RestoreReport{Complete: true}
}
func (f *fakeNets) RestorePending() (netmgr.RestoreReport, bool) {
	return netmgr.RestoreReport{}, false
}
func (f *fakeNets) Close() { f.mu.Lock(); f.note("closed"); f.mu.Unlock() }

type fakeGuard struct {
	mu  sync.Mutex
	now []string
}

func (g *fakeGuard) Block(offline, redirected []string, covered []uint64) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.now = offline; len(covered) == 0 {
		g.now = append(g.now, redirected...)
	}
	return nil
}
func (g *fakeGuard) Unblock() error                             { return g.Block(nil, nil, nil) }
func (g *fakeGuard) Close() error                               { return g.Unblock() }
func (g *fakeGuard) Attempts() (<-chan firewall.Attempt, error) { return nil, nil }
func (g *fakeGuard) blocked() int                               { g.mu.Lock(); defer g.mu.Unlock(); return len(g.now) }

type fakeRedirector struct{ slowStart, slow time.Duration }

func (f *fakeRedirector) Start(context.Context, []byte) error {
	time.Sleep(f.slowStart)
	return nil
}
func (f *fakeRedirector) Reload(context.Context, []byte) error {
	time.Sleep(f.slow)
	return nil
}
func (f *fakeRedirector) Watch(ctx context.Context, _ time.Duration, _ func(), _ func(time.Duration)) {
	<-ctx.Done()
}
func (f *fakeRedirector) Networks() (map[uint64]bool, error) { return map[uint64]bool{1: true}, nil }
func (f *fakeRedirector) Close() error                       { return nil }

var beds, pipes atomic.Int32

type bed struct {
	*Core
	t       *testing.T
	nets    *fakeNets
	guard   *fakeGuard
	redir   *fakeRedirector
	mu      sync.Mutex
	up      map[string]bool
	noRedir error
	pipe    string
	stop    func()
	end     context.CancelCauseFunc // what Windows does to the service
	exe     string
}

func (b *bed) set(f func()) { b.mu.Lock(); defer b.mu.Unlock(); f() }

func newBed(t *testing.T, rulesText string) *bed {
	t.Helper()
	dir := t.TempDir()
	first := uint16(21801 + 20*beds.Add(1)) // each has ports of its own
	b := &bed{t: t, nets: &fakeNets{}, guard: &fakeGuard{}, redir: &fakeRedirector{}, up: map[string]bool{guidA: true, guidB: true}}
	b.exe = filepath.Join(dir, "Chat", "sltest-chat.exe")
	os.MkdirAll(filepath.Dir(b.exe), 0o755)
	os.WriteFile(b.exe, []byte("MZ"), 0o755)
	b.Core = NewCore(filepath.Join(dir, "config.json"), filepath.Join(dir, "state"), filepath.Join(dir, "logs", "service.log"), "test")
	if rulesText != "" {
		os.WriteFile(b.RulesFile, []byte(strings.NewReplacer("EXE", strings.ReplaceAll(b.exe, `\`, `\\`), "PORT", fmt.Sprint(first)).Replace(rulesText)), 0o644)
	}
	b.OpenNetworks = func(string, func(string, ...any)) (Networks, *netmgr.RestoreReport, error) { return b.nets, nil, nil }
	b.OpenGuard = func() (Guard, error) { return b.guard, nil }
	b.OpenRedirector = func(func(string, ...any)) (rules.Redirector, error) {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.noRedir != nil {
			return nil, b.noRedir
		}
		return b.redir, nil
	}
	b.Adapters = func() []netinfo.Adapter {
		b.mu.Lock()
		defer b.mu.Unlock()
		var out []netinfo.Adapter
		for i, n := range []struct{ guid, alias, ip string }{{guidA, "A", "127.0.0.2"}, {guidB, "B", "127.0.0.3"}} {
			out = append(out, netinfo.Adapter{GUID: n.guid, Alias: n.alias, Up: b.up[n.guid], Type: "ethernet", IfIndex: uint32(i + 1), IPv4: netinfo.FamilyInfo{
				Enabled: true, Gateways: []netip.Addr{netip.MustParseAddr("127.0.0.254")},
				Addresses: []netinfo.AddrInfo{{IP: netip.MustParseAddr(n.ip), Prefix: 8, State: "preferred"}}}})
		}
		return out
	}
	// Tests of other packages run at the same time and use the usual ports.
	b.Free = func(p uint16) bool { return p >= first && engine.PortFree(p) }
	b.Every, b.Retry = 50*time.Millisecond, 100*time.Millisecond
	return b
}

// start runs the core with the real pipe.
func (b *bed) start() {
	b.t.Helper()
	b.pipe = fmt.Sprintf("SplitLinkTest-%d-%d", os.Getpid(), pipes.Add(1)) // the clock is too coarse for a name
	ctx, cancel := context.WithCancelCause(context.Background())
	b.end = cancel
	up, done := make(chan struct{}), make(chan error, 1)
	var serving sync.WaitGroup
	go func() {
		done <- b.Run(ctx, func() error {
			l, err := pipe.ListenAsUser(b.pipe)
			if err != nil {
				return err
			}
			serving.Add(1)
			go func() { defer serving.Done(); l.Serve(ctx, api.MaxLine, b.Answer) }()
			close(up)
			return nil
		})
	}()
	select {
	case <-up:
	case err := <-done:
		b.t.Fatal(err)
	}
	var once sync.Once
	b.stop = func() {
		once.Do(func() {
			cancel(nil)
			serving.Wait()
			if err := <-done; err != nil {
				b.t.Error(err)
			}
		})
	}
	b.t.Cleanup(b.stop)
}

func (b *bed) ask(q api.Request) (*api.Response, error) {
	return call(context.Background(), b.pipe, uint32(os.Getpid()), q)
}

func (b *bed) must(q api.Request) *api.Response {
	b.t.Helper()
	r, err := b.ask(q)
	if err != nil {
		b.t.Fatalf("%s: %v", q.Cmd, err)
	}
	return r
}

func (b *bed) refused(code string, q api.Request) {
	b.t.Helper()
	_, err := b.ask(q)
	var e *api.Error
	if !errors.As(err, &e) || e.Code != code {
		b.t.Errorf("%s: got %v, want %s", q.Cmd, err, code)
	}
}

func (b *bed) status() *api.Status {
	b.t.Helper()
	return b.must(api.Request{Cmd: api.CmdStatus}).Status
}

func (b *bed) eventually(what string, ok func() bool) {
	b.t.Helper()
	for end := time.Now().Add(15 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			b.t.Fatalf("never happened: %s; status %+v", what, *b.status())
		}
	}
}

const oneApp = `{"apps": {"chat": {"name": "Chat", "match": "EXE", "route": "A", "port": PORT}}}`

func TestCommands(t *testing.T) {
	t.Parallel()
	b := newBed(t, "")
	b.start()
	b.must(api.Request{Cmd: api.CmdNameNetwork, Network: "B", Nickname: "Phone"})
	r := b.must(api.Request{Cmd: api.CmdAddApp, App: "Chat", Program: b.exe, Route: "phone", OnDrop: "fallback"})
	if r.App.Port == 0 || r.App.RouteName != "Phone" || r.App.OnDrop != "fallback" || r.Missing {
		t.Errorf("added: %+v", r.App)
	}
	s := b.status()
	if len(s.Apps) != 1 || s.Apps[0].Now != "Phone" || s.Problem != "" || len(s.Networks) != 2 {
		t.Fatalf("right after the answer: %+v", s)
	}

	r = b.must(api.Request{Cmd: api.CmdSwitch, Apps: []string{"chat", "nobody"}, Route: "A"})
	if len(r.Moves) != 2 || r.Moves[0].Now != "A" || r.Moves[0].Error != nil || r.Moves[1].Error == nil || r.Moves[1].Error.Code != api.CodeUnknown {
		t.Errorf("switch: %+v", r.Moves)
	}
	b.set(func() { b.up[guidB] = false })
	b.eventually("B is seen as down", func() bool {
		b.must(api.Request{Cmd: api.CmdSwitch, Apps: []string{"chat"}, Route: "A"})
		r := b.must(api.Request{Cmd: api.CmdSwitch, Apps: []string{"chat"}, Route: "Phone"})
		return r.Moves[0].Error != nil && r.Moves[0].Error.Code == api.CodeNetworkDown
	})
	if s := b.status(); s.Apps[0].Now != "A" || s.Apps[0].RouteName != "A" {
		t.Errorf("a switch to a network that is down changed something: %+v", s.Apps[0])
	}
	b.refused(api.CodeUnknown, api.Request{Cmd: api.CmdSwitch, Apps: []string{"chat"}, Route: "Moon"})
	b.refused(api.CodeUnknown, api.Request{Cmd: api.CmdRemoveApp, App: "nobody"})
	b.refused(api.CodeBadRequest, api.Request{Cmd: api.CmdAddApp, App: "Net", Program: `\\server\share\x.exe`})
	b.refused(api.CodeBadRequest, api.Request{Cmd: api.CmdAddApp, App: "Wide", Program: `C:\Program Files\*\x.exe`})
	b.refused(api.CodeProtected, api.Request{Cmd: api.CmdAddApp, App: "Game", Program: "RocketLeague.exe"})
	b.refused(api.CodeBadRequest, api.Request{Cmd: "run"})
	b.refused(api.CodeBadRequest, api.Request{Cmd: api.CmdImport, Rules: "{"})

	exported := b.must(api.Request{Cmd: api.CmdExport})
	if exported.Count != 1 || !strings.Contains(exported.Rules, `"network": "A"`) {
		t.Errorf("export: %+v", exported)
	}
	r = b.must(api.Request{Cmd: api.CmdProtect, Program: "sltest-chat.exe"})
	if len(r.Affected) != 1 || b.status().Apps[0].Protected == "" {
		t.Errorf("protect: %+v, status %+v", r, b.status().Apps)
	}
	if r := b.must(api.Request{Cmd: api.CmdSwitch, Apps: []string{"chat"}, Route: "A"}); r.Moves[0].Error == nil || r.Moves[0].Error.Code != api.CodeProtected {
		t.Errorf("switching a protected app: %+v", r.Moves)
	}
	b.must(api.Request{Cmd: api.CmdUnprotect, Program: "sltest-chat.exe"})
	b.must(api.Request{Cmd: api.CmdRemoveApp, App: "CHAT"})
	r = b.must(api.Request{Cmd: api.CmdImport, Rules: exported.Rules})
	if len(r.Imported.Added) != 1 || len(r.Notes) != 1 || b.status().Apps[0].Now != "A" {
		t.Errorf("import: %+v", r)
	}
	evs := b.must(api.Request{Cmd: api.CmdEvents}).Events
	if len(evs) < 5 {
		t.Errorf("only %d events", len(evs))
	}
	last := evs[len(evs)-1].Seq
	go func() {
		time.Sleep(100 * time.Millisecond)
		b.ask(api.Request{Cmd: api.CmdSwitch, Apps: []string{"chat"}, Route: "block"})
	}()
	began := time.Now()
	evs = b.must(api.Request{Cmd: api.CmdEvents, After: last, WaitMs: 5000}).Events
	if len(evs) == 0 || evs[0].Seq != last+1 || time.Since(began) > 3*time.Second {
		t.Errorf("waiting for an event: %+v after %s", evs, time.Since(began))
	}
	b.stop()
	if log, _ := os.ReadFile(filepath.Join(filepath.Dir(b.StateDir), "logs", "service.log")); !strings.Contains(string(log), "service stopped") {
		t.Errorf("the log file says:\n%s", log)
	}
}

func TestDefaultNetwork(t *testing.T) {
	t.Parallel()
	b := newBed(t, `{"defaultNetwork": "B"}`) // written by hand, by name
	b.set(func() { b.up[guidB] = false })
	b.start()
	b.eventually("waiting for B", func() bool { return b.status().Default.Waiting })
	if got := b.nets.took(); got != "" {
		t.Errorf("before B is connected: %s", got)
	}
	b.set(func() { b.up[guidB] = true })
	b.eventually("B is the default", func() bool { s := b.nets.Session(); return s != nil && s.Target == guidB })
	b.eventually("not waiting any more", func() bool { return !b.status().Default.Waiting })
	if c := b.status().Default.Chosen; c != "B" {
		t.Errorf("chosen %q", c)
	}

	b.must(api.Request{Cmd: api.CmdSetDefault, Network: "A"})
	b.set(func() { b.up[guidB] = false })
	b.refused(api.CodeNetworkDown, api.Request{Cmd: api.CmdSetDefault, Network: "B"})
	b.refused(api.CodeUnknown, api.Request{Cmd: api.CmdSetDefault, Network: "block"})
	b.nets.mu.Lock()
	b.nets.fail = errors.New("no route")
	b.nets.mu.Unlock()
	b.set(func() { b.up[guidB] = true })
	b.refused(api.CodeFailed, api.Request{Cmd: api.CmdSetDefault, Network: "B"})
	if c := b.status().Default.Chosen; c != "A" {
		t.Errorf("a failed change was saved: %q", c)
	}
	b.must(api.Request{Cmd: api.CmdClearDefault})
	if got := b.nets.took(); got != "default=B default=A restored" {
		t.Errorf("did %q", got)
	}
	if b.status().Default.Chosen != "" {
		t.Error("the choice was not cleared")
	}
	b.nets.mu.Lock()
	b.nets.fail = nil
	b.nets.mu.Unlock()
	b.must(api.Request{Cmd: api.CmdSetDefault, Network: "A"})
	b.stop()
	if got := b.nets.took(); got != "default=A restored closed" {
		t.Errorf("stopping the service did %q", got)
	}
}

// Windows is about to restart: programs may not start any more, so the
// default network is put back without them.
func TestShutdown(t *testing.T) {
	t.Parallel()
	b := newBed(t, "")
	b.start()
	b.must(api.Request{Cmd: api.CmdSetDefault, Network: "A"})
	b.end(ErrShutdown)
	b.stop()
	if got := b.nets.took(); got != "default=A restored-at-shutdown closed" {
		t.Errorf("did %q", got)
	}
}

// A service that has to stop while it starts leaves the network alone.
func TestStopWhileStarting(t *testing.T) {
	t.Parallel()
	b := newBed(t, strings.Replace(oneApp, "{", `{"defaultNetwork": "A", `, 1))
	b.redir.slowStart = 500 * time.Millisecond
	b.start()
	b.eventually("routing starts", func() bool { return b.status().Held })
	b.stop()
	if got := b.nets.took(); got != "closed" {
		t.Errorf("did %q", got)
	}
}

func TestStopAndStartRouting(t *testing.T) {
	t.Parallel()
	b := newBed(t, strings.Replace(oneApp, `{"apps"`, `{"defaultNetwork": "B", "apps"`, 1))
	b.start()
	b.eventually("routing", func() bool { s := b.status(); return s.Apps[0].Now == "A" && b.nets.Session() != nil })
	s := b.must(api.Request{Cmd: api.CmdStop}).Status
	if !s.Paused || s.Apps[0].Now != "" || b.nets.Session() != nil || b.guard.blocked() != 0 {
		t.Errorf("after stop: %+v", s)
	}
	b.must(api.Request{Cmd: api.CmdSwitch, Apps: []string{"chat"}, Route: "B"})
	time.Sleep(200 * time.Millisecond)
	if s := b.status(); s.Apps[0].Now != "" || s.Apps[0].RouteName != "B" {
		t.Errorf("a rule changed while stopped: %+v", s.Apps[0])
	}

	// It stays stopped when the service starts again, as after a reboot.
	b.stop()
	again := newBed(t, "")
	again.RulesFile = b.RulesFile
	again.start()
	time.Sleep(200 * time.Millisecond)
	if s := again.status(); !s.Paused || s.Apps[0].Now != "" {
		t.Errorf("after a restart: %+v", s)
	}
	if s := again.must(api.Request{Cmd: api.CmdStart}).Status; s.Paused || s.Apps[0].Now != "B" || again.nets.Session() == nil {
		t.Errorf("after start: %+v", s)
	}

	// Stopping works even if the rules file is broken.
	os.WriteFile(again.RulesFile, []byte("{"), 0o644)
	if s := again.must(api.Request{Cmd: api.CmdStop}).Status; !s.Paused || s.Held || again.runner() != nil {
		t.Errorf("stop with a broken file: %+v", s)
	}
	again.refused(api.CodeRulesFile, api.Request{Cmd: api.CmdSwitch, Apps: []string{"chat"}, Route: "A"})
}

func TestRoutingIsTriedAgain(t *testing.T) {
	t.Parallel()
	b := newBed(t, oneApp)
	b.noRedir = redirect.ErrNotInstalled
	b.start()
	b.eventually("the problem is shown", func() bool { return strings.Contains(b.status().Problem, "not installed") })
	if s := b.status(); !s.Held || b.guard.blocked() != 1 {
		t.Errorf("without a redirector the app is not blocked: %+v, %d", s, b.guard.blocked())
	}
	b.set(func() { b.noRedir = nil })
	b.eventually("routing", func() bool { return b.status().Apps[0].Now == "A" })
	if s := b.status(); s.Problem != "" || s.Held || b.guard.blocked() != 0 {
		t.Errorf("afterwards: %+v, blocked %d", s, b.guard.blocked())
	}
	warnings := 0
	for _, ev := range b.must(api.Request{Cmd: api.CmdEvents}).Events {
		if ev.Kind == "warning" {
			warnings++
		}
	}
	if warnings != 1 {
		t.Errorf("%d warnings about one lasting problem", warnings)
	}
}

// The app must stay usable while the redirector restarts, which takes
// seconds.
func TestStatusDoesNotWait(t *testing.T) {
	t.Parallel()
	b := newBed(t, oneApp)
	b.redir.slow = 2 * time.Second
	b.start()
	b.eventually("routing", func() bool { return b.status().Apps[0].Now == "A" })
	done := make(chan struct{})
	go func() {
		defer close(done)
		b.ask(api.Request{Cmd: api.CmdRemoveApp, App: "chat"})
	}()
	var slowest time.Duration
	b.eventually("the app is blocked while the redirector restarts", func() bool {
		began := time.Now()
		s := b.status()
		slowest = max(slowest, time.Since(began))
		return s.Held
	})
	if slowest > time.Second { // a busy PC took 0.4 s
		t.Errorf("a status took %s", slowest)
	}
	<-done
}

// Until the redirector runs, managed apps are blocked. The status must not
// say that they use the default network then.
func TestStatusWhileRoutingStarts(t *testing.T) {
	t.Parallel()
	b := newBed(t, oneApp)
	b.redir.slowStart = 500 * time.Millisecond
	b.start()
	for _, step := range []string{"after the service starts", "after routing is switched on"} {
		b.eventually("the app is blocked "+step, func() bool {
			s := b.status()
			return s.Held && s.Apps[0].Now == "" && b.guard.blocked() == 1
		})
		b.eventually("routing "+step, func() bool { s := b.status(); return !s.Held && s.Apps[0].Now == "A" })
		if s := b.must(api.Request{Cmd: api.CmdStop}).Status; s.Held {
			t.Errorf("%s, then stopped: %+v", step, s)
		}
		go b.ask(api.Request{Cmd: api.CmdStart})
	}
}

func TestNames(t *testing.T) {
	for name, ok := range map[string]bool{"SplitLink": true, "SplitLinkTest2": true, "": false, "Spooler": false, `SplitLink\..\x`: false, "SplitLink x": false} {
		if _, err := NewInstance(name); (err == nil) != ok {
			t.Errorf("%q: %v", name, err)
		}
	}
	if sid, name, err := SessionUser(); err != nil || !strings.HasPrefix(sid, "S-1-") {
		t.Errorf("session user %q %q: %v", sid, name, err)
	} else if me, _ := pipe.CurrentUser(); me != sid {
		t.Logf("this test runs as %s, the desktop belongs to %s", me, sid)
	}
	if (Instance{"SplitLinkNotInstalled"}).Installed() {
		t.Error("a service that does not exist is installed")
	}
	if _, err := (Instance{"SplitLinkNotInstalled"}).Call(context.Background(), api.Request{Cmd: api.CmdStatus}); !errors.Is(err, pipe.ErrNotRunning) {
		t.Error(err)
	}
}

func TestTemporaryAndProtectedAndNetworkEvents(t *testing.T) {
	t.Parallel()
	b := newBed(t, oneApp)
	b.start()
	r := b.must(api.Request{Cmd: api.CmdSwitch, Apps: []string{"chat"}, Route: "B", Temporary: true})
	if r.Moves[0].Now != "B" {
		t.Errorf("moved: %+v", r.Moves)
	}
	if a := b.status().Apps[0]; a.Now != "B" || a.RouteName != "A" || a.TemporaryName != "B" || a.Temporary != guidB {
		t.Errorf("temporary: %+v", a)
	}
	b.refused(api.CodeBadRequest, api.Request{Cmd: api.CmdOnDrop, App: "chat", OnDrop: "block", Temporary: true})

	b.must(api.Request{Cmd: api.CmdProtect, Program: "sltest-game.exe"})
	b.must(api.Request{Cmd: api.CmdUnprotect, Program: "RocketLeague.exe"})
	p := b.must(api.Request{Cmd: api.CmdProtected}).Protection
	if len(p.Added) != 1 || p.Added[0] != "sltest-game.exe" || len(p.Removed) != 1 || len(p.Shipped) == 0 || len(p.AntiCheats) == 0 {
		t.Errorf("protected: %+v", p)
	}

	b.set(func() { b.up[guidB] = false })
	seen := func(kind string) func() bool {
		return func() bool {
			for _, ev := range b.must(api.Request{Cmd: api.CmdEvents}).Events {
				if ev.Kind == kind && ev.Network == guidB {
					return true
				}
			}
			return false
		}
	}
	b.eventually("B dropped", seen(api.EventNetworkLost))
	b.set(func() { b.up[guidB] = true })
	b.eventually("B returned", seen(api.EventNetworkReturned))

	b.must(api.Request{Cmd: api.CmdStop})
	b.refused(api.CodeFailed, api.Request{Cmd: api.CmdSwitch, Apps: []string{"chat"}, Route: "B", Temporary: true})
}

// An update puts a program into another folder. The status says where each
// rule's program is now, and which one is nowhere.
func TestWhereProgramsAre(t *testing.T) {
	t.Parallel()
	b := newBed(t, `{"apps": {"chat": {"name": "Chat", "match": "EXE", "route": "A", "port": PORT},
		"gone": {"name": "Gone", "match": "EXE.gone.exe", "route": "A"}}}`)
	b.start()
	version := func(v string) string {
		exe := filepath.Join(filepath.Dir(filepath.Dir(b.exe)), "Talk_"+v+"_x64__abc123def4567", "sltest-talk.exe")
		os.MkdirAll(filepath.Dir(exe), 0o755)
		if err := os.WriteFile(exe, []byte("MZ"), 0o755); err != nil {
			t.Fatal(err)
		}
		return exe
	}
	app := func(name string) api.App {
		for _, a := range b.status().Apps {
			if a.Name == name {
				return a
			}
		}
		t.Fatalf("no app %s", name)
		return api.App{}
	}
	first := version("1.0.0.0")
	b.must(api.Request{Cmd: api.CmdAddApp, App: "Talk", Program: first, Route: "B"})
	b.eventually("the new app is routed", func() bool { return app("Talk").Now == "B" })
	if a := app("Talk"); !strings.HasSuffix(a.Program, `\Talk_*_x64__abc123def4567\sltest-talk.exe`) || !slices.Equal(a.FoundAt, []string{first}) || a.NotFound {
		t.Errorf("before the update: %+v", a)
	}
	second := version("1.1.0.0")
	b.eventually("the new version is known", func() bool { return slices.Equal(app("Talk").FoundAt, []string{first, second}) })
	if a := app("Chat"); a.NotFound || a.FoundAt != nil {
		t.Errorf("an app that is where its rule says: %+v", a)
	}
	b.eventually("the missing one is noticed", func() bool { return app("Gone").NotFound })
}
