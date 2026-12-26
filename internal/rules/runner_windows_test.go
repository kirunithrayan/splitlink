//go:build windows

package rules

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"splitlink/internal/config"
	"splitlink/internal/engine"
	"splitlink/internal/netinfo"
)

const (
	guidA = "{AAAAAAAA-0000-0000-0000-000000000001}"
	guidB = "{BBBBBBBB-0000-0000-0000-000000000002}"
)

// TestMain lets this program play a game that just runs.
func TestMain(m *testing.M) {
	if os.Getenv("SLTEST_SLEEP") != "" {
		io.Copy(io.Discard, os.Stdin) // until the test closes the pipe
		return
	}
	os.Exit(m.Run())
}

// fakeRedirector records the configurations it is given.
type fakeRedirector struct {
	mu      sync.Mutex
	configs []string // "" is nil: nothing redirected
	fail    error    // for the next Reload
	closed  bool
	sees    map[uint64]bool // see Networks; nil is an error
}

func (f *fakeRedirector) Networks() (map[uint64]bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sees == nil {
		return nil, errors.New("no answer")
	}
	return maps.Clone(f.sees), nil
}
func (f *fakeRedirector) see(nets map[uint64]bool) { f.mu.Lock(); f.sees = nets; f.mu.Unlock() }

func (f *fakeRedirector) Start(_ context.Context, c []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.configs = append(f.configs, string(c))
	return nil
}
func (f *fakeRedirector) Reload(ctx context.Context, c []byte) error {
	f.Start(ctx, c)
	err := f.fail
	f.fail = nil
	return err
}
func (f *fakeRedirector) Watch(ctx context.Context, _ time.Duration, _ func(), _ func(time.Duration)) {
	<-ctx.Done()
}
func (f *fakeRedirector) Close() error { f.closed = true; return nil }

// apps reads back "program=port" for each redirected program.
func (f *fakeRedirector) apps(t *testing.T) string {
	t.Helper()
	last := f.configs[len(f.configs)-1]
	if last == "" {
		return ""
	}
	var c struct {
		Proxies []struct {
			AppNames []string `json:"appNames"`
			Endpoint string   `json:"socks5ProxyEndpoint"`
		} `json:"proxies"`
	}
	if err := json.Unmarshal([]byte(last), &c); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, p := range c.Proxies {
		out = append(out, strings.Join(p.AppNames, ",")+"="+strings.TrimPrefix(p.Endpoint, "127.0.0.1:"))
	}
	return strings.Join(out, " ")
}

type fixture struct {
	*Runner
	t     *testing.T
	redir *fakeRedirector
	nets  []netinfo.Adapter
	mu    sync.Mutex
	log   []string
}

func network(guid, alias, ip string, up bool) netinfo.Adapter {
	return netinfo.Adapter{GUID: guid, Alias: alias, Up: up, Type: "ethernet", IfIndex: 1, IPv4: netinfo.FamilyInfo{
		Enabled: true, Gateways: []netip.Addr{netip.MustParseAddr("127.0.0.254")},
		Addresses: []netinfo.AddrInfo{{IP: netip.MustParseAddr(ip), Prefix: 8, State: "preferred"}}}}
}

// start runs a runner on the given rules file with two networks, A and B.
func start(t *testing.T, rules string) *fixture {
	t.Helper()
	f := &fixture{t: t, redir: &fakeRedirector{}}
	f.setNets(true, true)
	eng := engine.New()
	eng.SetAdapters(f.nets)
	f.Runner = NewRunner(filepath.Join(t.TempDir(), "config.json"), eng)
	f.Adapters = func() []netinfo.Adapter { return f.nets }
	f.OpenRedirector = func() (Redirector, error) { return f.redir, nil }
	f.Logf = func(s string, a ...any) { f.mu.Lock(); f.log = append(f.log, fmt.Sprintf(s, a...)); f.mu.Unlock() }
	f.write(rules)
	if err := f.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Stop() })
	return f
}

func (f *fixture) setNets(a, b bool) {
	f.nets = []netinfo.Adapter{network(guidA, "A", "127.0.0.2", a), network(guidB, "B", "127.0.0.3", b)}
	f.nets[0].LUID, f.nets[1].LUID = 1, 2
}

func (f *fixture) write(s string) {
	f.t.Helper()
	if err := os.WriteFile(f.path, []byte(s), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

// look does what Run does until a changed file has settled.
func (f *fixture) look() {
	f.check(context.Background(), false)
	f.check(context.Background(), true)
}

// edit changes the rules the way another SplitLink command does.
func (f *fixture) edit(change func(c *config.Config)) {
	f.t.Helper()
	c, _, err := Load(f.path, f.nets, engine.PortFree)
	if err != nil {
		f.t.Fatal(err)
	}
	change(c)
	if err := c.Save(f.path); err != nil {
		f.t.Fatal(err)
	}
	f.look()
}

func (f *fixture) logged(s string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Contains(strings.Join(f.log, "\n"), s)
}

// want checks each app's effective route and how often the redirector was
// given a configuration.
func (f *fixture) want(what string, configs int, routes ...string) {
	f.t.Helper()
	var got []string
	for _, s := range f.Engine.Apps() {
		got = append(got, s.ID+":"+s.Effective)
	}
	if strings.Join(got, " | ") != strings.Join(routes, " | ") {
		f.t.Errorf("%s: routes are %q, want %q\nlog: %s", what, got, routes, strings.Join(f.log, "\n"))
	}
	if len(f.redir.configs) != configs {
		f.t.Errorf("%s: the redirector was configured %d times, want %d", what, len(f.redir.configs), configs)
	}
}

const twoApps = `{"apps": {
	"chat": {"name": "Chat", "match": "C:\\slt\\slt-chat.exe", "route": "A"},
	"web":  {"name": "Web",  "match": "C:\\slt\\slt-web.exe",  "route": "b", "onNetworkDown": "fallback"}
}}`

func TestStartReadsHandWrittenRules(t *testing.T) {
	f := start(t, twoApps)
	f.want("start", 1, "chat:A", "web:B")
	c, err := config.Load(f.path)
	if err != nil {
		t.Fatal(err)
	}
	chat, web := c.Apps["chat"], c.Apps["web"]
	if chat.Route != guidA || web.Route != guidB || chat.Port == 0 || web.Port == 0 || c.Networks[guidA].LastAlias != "A" {
		t.Errorf("names and ports were not filled in: %+v %+v", chat, web)
	}
	if want := fmt.Sprintf(`C:\slt\slt-chat.exe=%d C:\slt\slt-web.exe=%d`, chat.Port, web.Port); f.redir.apps(t) != want {
		t.Errorf("redirected: %q, want %q", f.redir.apps(t), want)
	}
	f.look()
	f.want("own save", 1, "chat:A", "web:B")
	if err := f.Stop(); err != nil || !f.redir.closed {
		t.Errorf("Stop: %v, redirector closed: %v", err, f.redir.closed)
	}
}

// Changing a rule in the file touches that app only and never restarts the
// redirector.
func TestRuleChangesApplyLive(t *testing.T) {
	f := start(t, twoApps)
	web, _ := f.Engine.App("web")
	conn, err := net.Dial("tcp", web.Addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	f.edit(func(c *config.Config) { c.Apps["chat"].Route = guidB })
	f.want("route changed", 1, "chat:B", "web:B")
	f.edit(func(c *config.Config) { c.Apps["chat"].Route, c.Apps["chat"].OnNetworkDown = "block", "fallback" })
	f.want("blocked", 1, "chat:blocked by its rule", "web:B")
	if s, _ := f.Engine.App("chat"); s.OnDrop != engine.DropFallback {
		t.Error("the network-down rule was not applied")
	}
	conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("the other app's connection did not survive: %v", err)
	}
}

func TestAddAndRemoveAppsLive(t *testing.T) {
	f := start(t, twoApps)
	f.edit(func(c *config.Config) {
		a, err := c.AddApp("Mail", `C:\slt\slt-mail.exe`, engine.PortFree)
		if err != nil {
			t.Fatal(err)
		}
		a.Route = guidA
	})
	f.want("added", 2, "chat:A", "mail:A", "web:B")
	if !strings.Contains(f.redir.apps(t), "slt-mail.exe=") || !f.logged("the redirector restarted") {
		t.Errorf("redirected: %q", f.redir.apps(t))
	}
	chat, _ := f.Engine.App("chat")
	f.edit(func(c *config.Config) { c.RemoveApp("chat") })
	f.want("removed", 3, "mail:A", "web:B")
	if strings.Contains(f.redir.apps(t), "chat") {
		t.Errorf("still redirected: %q", f.redir.apps(t))
	}
	if c, err := net.Dial("tcp", chat.Addr.String()); err == nil {
		c.Close()
		t.Error("the removed app's port is still open")
	}

	// Another app may take over a port in the same edit, and the program
	// behind a rule may change.
	f.edit(func(c *config.Config) {
		port := c.Apps["mail"].Port
		c.RemoveApp("mail")
		c.Apps["chat2"] = &config.App{Name: "Chat2", Match: `C:\slt\slt-chat.exe`, Port: port, Route: guidB}
		c.Apps["web"].Match = `C:\slt\slt-web2.exe`
	})
	f.want("port taken over", 4, "chat2:B", "web:B")
	if got := f.redir.apps(t); !strings.Contains(got, fmt.Sprintf("slt-chat.exe=%d", f.cfg.Apps["chat2"].Port)) || !strings.Contains(got, "slt-web2.exe") {
		t.Errorf("redirected: %q", got)
	}
	f.edit(func(c *config.Config) { c.Apps = map[string]*config.App{} })
	f.want("all removed", 5)
	if f.redir.apps(t) != "" {
		t.Error("something is still redirected")
	}
	f.edit(func(c *config.Config) { c.AddApp("Mail", `C:\slt\slt-mail.exe`, engine.PortFree) })
	f.want("first app again", 6, "mail:default network")
}

func TestBrokenFileKeepsTheRules(t *testing.T) {
	f := start(t, twoApps)
	good, _ := os.ReadFile(f.path)
	for what, bad := range map[string]string{
		"cut off":      string(good[:len(good)/2]),
		"unknown key":  strings.Replace(string(good), `"route"`, `"rout"`, 1),
		"no such net":  strings.Replace(string(good), `"route": "`+guidA, `"route": "Nowhere`, 1),
		"same program": strings.Replace(string(good), "slt-chat.exe", "slt-web.exe", 1),
		"bad on-down":  strings.Replace(string(good), `"fallback"`, `"explode"`, 1),
	} {
		f.write(bad)
		f.look()
		f.want(what, 1, "chat:A", "web:B")
		if now, _ := os.ReadFile(f.path); string(now) != bad {
			t.Errorf("%s: the user's file was overwritten", what)
		}
		if _, err := f.Switch("chat", engine.Via(guidB)); what == "cut off" && !errors.Is(err, ErrNotSaved) {
			t.Errorf("%s: a switch says %v, want that it is not saved", what, err)
		} else if now, _ := os.ReadFile(f.path); what == "cut off" && string(now) != bad {
			t.Errorf("%s: a switch overwrote the user's file", what)
		}
		f.write(string(good))
		f.look()
		f.want(what+", corrected", 1, "chat:A", "web:B")
	}
	if !f.logged("the rules did not change") || !f.logged("line ") {
		t.Errorf("not reported: %q", f.log)
	}
	os.Remove(f.path)
	f.look()
	f.want("file deleted", 1, "chat:A", "web:B")
}

func TestSavedRouteWaitsForItsNetwork(t *testing.T) {
	f := start(t, twoApps)
	f.setNets(true, false)
	f.Engine.SetAdapters(f.nets)
	f.edit(func(c *config.Config) { c.Apps["chat"].Route = guidB })
	if s, _ := f.Engine.App("chat"); s.Effective != "A" || !f.logged("WARNING: network is not connected: B; Chat stays on A") {
		t.Errorf("chat is on %q; log %q", s.Effective, f.log)
	}
	f.look()
	f.setNets(true, true)
	f.Engine.SetAdapters(f.nets)
	f.look()
	f.want("network back", 1, "chat:B", "web:B")
}

func TestSwitchSavesTheRule(t *testing.T) {
	f := start(t, twoApps)
	saved := func() string { c, _ := config.Load(f.path); return c.Apps["chat"].Route }
	if _, err := f.Switch("CHAT", engine.Via(guidB)); err != nil || saved() != guidB {
		t.Fatalf("%v; saved %s", err, saved())
	}
	f.look()
	f.want("switched", 1, "chat:B", "web:B")
	f.setNets(false, true)
	f.Engine.SetAdapters(f.nets)
	if _, err := f.Switch("chat", engine.Via(guidA)); !errors.Is(err, engine.ErrNetworkDown) || saved() != guidB {
		t.Errorf("switch to a network that is down: %v; saved %s", err, saved())
	}
	if err := f.SetOnDrop("chat", engine.DropFallback); err != nil || f.Config().Apps["chat"].OnNetworkDown != "fallback" {
		t.Error(err)
	}
	if _, err := f.Switch("nobody", engine.BlockRoute()); err == nil {
		t.Error("an unknown app was accepted")
	}
}

func TestProtectedAppsAreLeftAlone(t *testing.T) {
	f := start(t, `{"apps": {
		"game": {"name": "Game", "match": "RocketLeague.exe", "route": "A"},
		"web":  {"name": "Web",  "match": "C:\\slt\\slt-web.exe",  "route": "B"}}}`)
	f.want("a game written into the file by hand", 1, "web:B")
	if strings.Contains(f.redir.apps(t), "Rocket") || !f.logged("PROTECTED: Game is not redirected") {
		t.Fatalf("redirected %q; log %q", f.redir.apps(t), f.log)
	}
	if _, err := f.Switch("game", engine.Via(guidB)); !errors.Is(err, ErrProtected) {
		t.Errorf("switching it says %v", err)
	}

	protectApp := func(entry string) {
		f.edit(func(c *config.Config) {
			if _, err := Protect(f.shipped, c, entry); err != nil {
				t.Fatal(err)
			}
		})
	}
	protectApp("slt-other.exe")
	f.want("an unrelated program protected", 1, "web:B")
	protectApp("SLT-Web.exe")
	f.want("a managed app protected", 2)
	if f.redir.apps(t) != "" || f.Protected()["web"] == "" {
		t.Errorf("still redirected: %q, protected %v", f.redir.apps(t), f.Protected())
	}
	f.edit(func(c *config.Config) { Unprotect(f.shipped, c, "slt-web.exe") })
	f.want("taken off again", 3, "web:B")

	// A failed restart must not bring the program back.
	f.redir.fail = errors.New("no")
	protectApp("slt-web.exe")
	f.want("protected, restart failed", 4)
	if f.redir.apps(t) != "" {
		t.Errorf("still redirected: %q", f.redir.apps(t))
	}
}

// play starts a copy of this program at dir\\name.
func play(t *testing.T, dir, name string) string {
	exe, _ := playUntil(t, dir, name)
	return exe
}

// playUntil is play with a way to end the program.
func playUntil(t *testing.T, dir, name string) (path string, end func()) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	self, _ := os.Executable()
	b, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, name)
	if err := os.WriteFile(exe, b, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), "SLTEST_SLEEP=1")
	in, _ := cmd.StdinPipe()
	if err := cmd.Start(); err != nil {
		t.Skipf("Windows did not run the copy: %v", err)
	}
	end = sync.OnceFunc(func() { in.Close(); cmd.Wait() })
	t.Cleanup(end)
	return exe, end
}

// A program known only by its file name is not redirected before its folder
// was checked, so a game with an anti-cheat never is.
func TestProgramsKnownByNameOnly(t *testing.T) {
	top := t.TempDir()
	f := start(t, `{"apps": {"g": {"name": "G", "match": "slt-named.exe", "route": "A"}}}`)
	f.want("before it runs", 1, "g:A")
	if f.redir.apps(t) != "" || !f.Missing()["g"] || !f.logged("G was not found yet") {
		t.Fatalf("redirected without a check: %q; log %q", f.redir.apps(t), f.log)
	}

	game := filepath.Join(top, "SomeGame")
	os.MkdirAll(filepath.Join(game, "EasyAntiCheat"), 0o755)
	play(t, game, "slt-named.exe")
	f.look()
	f.want("a game with that name runs", 1)
	if !f.logged("Easy Anti-Cheat was found next to it") || f.Protected()["g"] == "" {
		t.Errorf("log: %q", f.log)
	}

	// Another program with that name, which is no game, may be redirected.
	tool := play(t, filepath.Join(top, "Tool"), "slt-named.exe")
	f.edit(func(c *config.Config) { c.Apps["g"].OnNetworkDown = "fallback" })
	f.want("an ordinary program with that name runs", 2, "g:A")
	if got := f.redir.apps(t); !strings.HasPrefix(got, tool+"=") || strings.Contains(got, "SomeGame") {
		t.Errorf("redirected: %q", got)
	}
	c, _ := config.Load(f.path)
	if at := c.Apps["g"].FoundAt; len(at) != 1 || at[0] != tool {
		t.Errorf("saved places: %q", at)
	}
	f.look()
	f.look()
	f.want("nothing new", 2, "g:A")

	// A third copy joins when it runs.
	play(t, filepath.Join(top, "Tool2"), "slt-named.exe")
	f.look()
	f.want("second copy", 3, "g:A")
	if got := f.redir.apps(t); !strings.Contains(got, "Tool2") || strings.Contains(got, "SomeGame") {
		t.Errorf("redirected: %q", got)
	}
	f.look()
	f.want("nothing new", 3, "g:A")
}

// The PATH, the registry and running programs spell one path differently.
// That must not look like a new program: it would restart the redirector.
func TestAnotherSpellingIsNotANewProgram(t *testing.T) {
	tool := play(t, filepath.Join(t.TempDir(), "Tool"), "slt-spelled.exe")
	known, _ := json.Marshal(strings.ToUpper(tool))
	f := start(t, `{"apps": {"s": {"name": "S", "match": "slt-spelled.exe", "foundAt": [`+string(known)+`], "route": "A"}}}`)
	f.look()
	if _, err := f.Switch("s", engine.Via(guidB)); err != nil {
		t.Fatal(err)
	}
	f.look()
	f.edit(func(c *config.Config) { c.Apps["s"].Route = guidA })
	f.want("switched and edited", 1, "s:A")
}

func TestTemporaryRouteEndsWithTheApp(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "slt-temp.exe")
	f := start(t, `{"apps": {"chat": {"name": "Chat", "match": `+strconv.Quote(exe)+`, "route": "A"}}}`)
	f.closedFor = 0
	saved := func() string { c, _ := config.Load(f.path); return c.Apps["chat"].Route }
	temporarily := func(to engine.Route) {
		t.Helper()
		if _, err := f.SwitchTemporarily("chat", to); err != nil {
			t.Fatal(err)
		}
	}
	temporarily(engine.Via(guidB))
	f.look()
	f.look()
	f.want("not started yet", 1, "chat:B")
	if saved() != guidA || f.Temporary()["chat"] != guidB {
		t.Errorf("saved %s, temporary %v", saved(), f.Temporary())
	}
	_, end := playUntil(t, dir, "slt-temp.exe")
	f.look()
	f.look()
	f.want("running", 1, "chat:B")
	end()
	f.look()
	f.look()
	f.want("closed", 1, "chat:A")
	if len(f.Temporary()) != 0 || !f.logged("Chat was closed, so its temporary route ended") {
		t.Errorf("temporary %v, log %q", f.Temporary(), f.log)
	}

	// The saved network is gone when the app closes: its rule counts then.
	temporarily(engine.Via(guidB))
	f.setNets(false, true)
	f.Engine.SetAdapters(f.nets)
	_, end = playUntil(t, dir, "slt-temp.exe")
	f.look()
	end()
	f.look()
	f.look()
	if s, _ := f.Engine.App("chat"); !strings.HasPrefix(s.Effective, "blocked: A is not connected") {
		t.Errorf("chat is on %q", s.Effective)
	}
	f.setNets(true, true)
	f.Engine.SetAdapters(f.nets)

	// A switch that is saved ends it, and so does a new rule.
	temporarily(engine.Via(guidB))
	if _, err := f.Switch("chat", engine.BlockRoute()); err != nil || len(f.Temporary()) != 0 || saved() != "block" {
		t.Errorf("%v; temporary %v, saved %s", err, f.Temporary(), saved())
	}
	temporarily(engine.Via(guidB))
	f.edit(func(c *config.Config) { c.Apps["chat"].Route = guidA })
	if f.want("new rule", 1, "chat:A"); len(f.Temporary()) != 0 {
		t.Errorf("temporary %v", f.Temporary())
	}
	temporarily(engine.Via(guidA)) // the saved route
	if len(f.Temporary()) != 0 {
		t.Errorf("the saved route counts as temporary: %v", f.Temporary())
	}
}

// put makes a file that looks like a program.
func put(t *testing.T, parts ...string) string {
	t.Helper()
	p := filepath.Join(parts...)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("MZ"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// An update puts an app in a new folder. A rule that covers every version goes
// on without a restart of the redirector.
func TestRuleSurvivesAnUpdate(t *testing.T) {
	top := filepath.Join(t.TempDir(), "Chat")
	was := put(t, top, "app-1.0.1", "slt-upd.exe")
	match := config.AnyVersion(was)
	f := start(t, `{"apps": {"chat": {"name": "Chat", "match": `+strconv.Quote(match)+`, "route": "A"}}}`)
	at := func(want ...string) {
		t.Helper()
		if got := f.At()["chat"]; !slices.Equal(got, want) || f.Missing()["chat"] {
			t.Errorf("the rule covers %q (missing: %v), want %q", got, f.Missing()["chat"], want)
		}
	}
	at(was)
	now := put(t, top, "app-1.0.2", "slt-upd.exe")
	f.look()
	at(was, now)
	os.RemoveAll(filepath.Dir(was))
	f.look()
	at(now)

	// Between two versions there can be a moment without one.
	os.RemoveAll(filepath.Dir(now))
	f.look()
	at()
	now = put(t, top, "app-1.0.3", "slt-upd.exe")
	f.look()
	at(now)
	f.want("updated three times", 1, "chat:A")
	if f.logged("not where its rule says") || !strings.HasPrefix(f.redir.apps(t), match+"=") {
		t.Errorf("redirected %q, log %q", f.redir.apps(t), f.log)
	}

	// A new version can bring an anti-cheat. It is left alone before it runs.
	game := put(t, top, "app-2.0.0", "slt-upd.exe")
	put(t, top, "app-2.0.0", "EasyAntiCheat", "setup.exe")
	f.look()
	f.want("a version with an anti-cheat", 2)
	if f.redir.apps(t) != "" || f.Protected()["chat"] == "" {
		t.Errorf("%s is redirected: %q", game, f.redir.apps(t))
	}
}

// If an update moves a program out of its rule's reach, somebody must say so.
func TestProgramThatIsGone(t *testing.T) {
	top := t.TempDir()
	exact, late := put(t, top, "Web", "slt-web.exe"), filepath.Join(top, "Late", "app-*", "slt-late.exe")
	f := start(t, `{"apps": {
		"web":  {"name": "Web",  "match": `+strconv.Quote(exact)+`, "route": "A"},
		"gone": {"name": "Gone", "match": `+strconv.Quote(filepath.Join(top, "Gone", "slt-gone.exe"))+`, "route": "A"},
		"late": {"name": "Late", "match": `+strconv.Quote(late)+`, "route": "B"}}}`)
	missing := func(what string, want ...string) {
		t.Helper()
		if got := keys(f.Missing()); !slices.Equal(got, want) {
			t.Errorf("%s: missing %q, want %q", what, got, want)
		}
	}
	missing("at the start", "gone", "late")
	if !f.logged("Gone is not where its rule says") || f.logged("Web is not where") || strings.Contains(f.redir.apps(t), "slt-late") {
		t.Errorf("redirected %q, log %q", f.redir.apps(t), f.log)
	}

	// It is not reported while an update may be running.
	os.RemoveAll(filepath.Dir(exact))
	f.look()
	missing("just gone", "gone", "late")
	f.lostAfter = 0
	f.look()
	f.look()
	missing("gone for long", "gone", "late", "web")
	if n := strings.Count(strings.Join(f.log, "\n"), "Web is not where its rule says"); n != 1 {
		t.Errorf("logged %d times: %q", n, f.log)
	}
	f.want("nothing to restart for", 1, "gone:A", "late:B", "web:A")
	put(t, exact)
	f.look()
	missing("back", "gone", "late")
	if !f.logged("Web is where its rule says again") {
		t.Errorf("log %q", f.log)
	}

	// The first program of a rule is redirected before it runs.
	put(t, top, "Late", "app-1.0", "slt-late.exe")
	f.look()
	missing("installed", "gone")
	f.want("installed", 2, "gone:A", "late:B", "web:A")
	if !strings.Contains(f.redir.apps(t), late+"=") {
		t.Errorf("redirected %q", f.redir.apps(t))
	}
}
