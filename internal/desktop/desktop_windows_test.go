//go:build windows

package desktop

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"splitlink/internal/api"
	"splitlink/internal/netinfo"
	"splitlink/internal/pipe"
	"splitlink/internal/protect"
	"splitlink/internal/service"
)

const (
	guidA = "{AAAAAAAA-0000-0000-0000-000000000001}"
	guidB = "{BBBBBBBB-0000-0000-0000-000000000002}"
)

func TestNotices(t *testing.T) {
	apps := func(list ...api.App) *api.Status {
		return &api.Status{Apps: list, Networks: []api.Network{{GUID: guidA, Name: "Home", Connected: true}, {GUID: guidB, Name: "Phone"}}}
	}
	on := func(name, route, drop string) api.App { return api.App{Name: name, Route: route, OnDrop: drop} }
	lost, back := api.Event{Kind: api.EventNetworkLost, Network: guidB}, api.Event{Kind: api.EventNetworkReturned, Network: guidA}
	temp := on("Tmp", guidA, "block")
	temp.Temporary = guidB
	game := on("Game", guidB, "block")
	game.Protected = "EAC"
	paused := apps(on("Chat", guidB, "block"))
	paused.Paused = true
	for _, c := range []struct {
		name string
		ev   api.Event
		s    *api.Status
		want string // "" is no notice
	}{
		{"one blocked", lost, apps(on("Chat", guidB, "block"), on("Web", guidA, "block")), "Phone dropped|Chat is blocked until it returns."},
		{"both kinds", lost, apps(on("Chat", guidB, "block"), on("Web", guidB, "fallback")), "Phone dropped|Chat is blocked until it returns. Web uses the default network for now."},
		{"many", lost, apps(on("A", guidB, "block"), on("B", guidB, "block"), on("C", guidB, "block"), on("D", guidB, "block")), "Phone dropped|A, B and 2 more are blocked until it returns."},
		{"nobody", lost, apps(on("Web", guidA, "block"), game), "Phone dropped|No app has a rule for it."},
		{"temporary route", lost, apps(temp), "Phone dropped|Tmp is blocked until it returns."},
		{"back", back, apps(on("Chat", guidA, "block"), on("Web", guidA, "fallback")), "Home is back|Chat and Web are on it again."},
		{"changed again", api.Event{Kind: api.EventNetworkLost, Network: guidA}, apps(), ""},
		{"routing stopped", lost, paused, ""},
	} {
		n, ok := networkNotice(c.ev, c.s)
		if got := n.Title + "|" + n.Text; ok != (c.want != "") || ok && got != c.want {
			t.Errorf("%s: %v %q, want %q", c.name, ok, got, c.want)
		}
	}
	if n, ok := appNotice(api.Event{Kind: "blocked", App: "Chat"}); !ok || n.Title != "Chat was blocked" {
		t.Errorf("blocked: %+v", n)
	}
	if _, ok := appNotice(api.Event{Kind: "switched", App: "Chat"}); ok {
		t.Error("the user moved the app, so that is no news")
	}
}

func TestLostNotice(t *testing.T) {
	const chat, web = `C:\Chat\chat.exe`, `C:\Web\app-*\web.exe`
	app := func(name, program, now string, gone bool) api.App {
		return api.App{Name: name, Program: program, Now: now, NotFound: gone}
	}
	there, gone := app("Chat", chat, "WiFi", false), app("Chat", chat, "WiFi", true)
	for _, c := range []struct {
		name  string
		apps  []api.App
		told  []string
		title string // "" is no notice
		now   []string
	}{
		{"all there", []api.App{there}, nil, "", nil},
		{"gone", []api.App{gone}, nil, "SplitLink can't find Chat", []string{chat}},
		{"told before", []api.App{gone}, []string{chat}, "", []string{chat}},
		{"back", []api.App{there}, []string{chat}, "", nil},
		{"routing is off, so nobody knows", []api.App{app("Chat", chat, "", false)}, []string{chat}, "", []string{chat}},
		{"its rule was removed", nil, []string{chat}, "", nil},
		{"two at once", []api.App{gone, app("Web", web, "WiFi", true)}, nil, "SplitLink can't find 2 apps", []string{chat, web}},
		{"one more", []api.App{gone, app("Web", web, "WiFi", true)}, []string{chat}, "SplitLink can't find Web", []string{chat, web}},
		{"known by its name only", []api.App{app("Chat", "chat.exe", "WiFi", true)}, nil, "", nil},
	} {
		n, tell, now := lostNotice(&api.Status{Apps: c.apps}, c.told)
		if tell != (c.title != "") || n.Title != c.title || !slices.Equal(now, c.now) {
			t.Errorf("%s: %v %q, told %q; want %q, told %q", c.name, tell, n.Title, now, c.title, c.now)
		}
	}
}

type fakeService struct {
	mu      sync.Mutex
	err     error
	missing bool
	status  api.Status
	events  []api.Event
	asked   []string
}

func (f *fakeService) Installed() bool { return !f.missing }
func (f *fakeService) Call(ctx context.Context, q api.Request) (*api.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	switch q.Cmd {
	case api.CmdStatus:
		s := f.status
		return &api.Response{Status: &s}, nil
	case api.CmdEvents:
		var out []api.Event
		for _, ev := range f.events {
			if ev.Seq > q.After {
				out = append(out, ev)
			}
		}
		if len(out) == 0 {
			f.mu.Unlock()
			time.Sleep(10 * time.Millisecond)
			f.mu.Lock()
		}
		return &api.Response{Events: out}, nil
	}
	f.asked = append(f.asked, q.Cmd)
	return nil, &api.Error{Code: api.CodeProtected, Text: "no"}
}
func (f *fakeService) set(change func()) { f.mu.Lock(); defer f.mu.Unlock(); change() }

func TestHub(t *testing.T) {
	f := &fakeService{status: api.Status{PID: 1, Apps: []api.App{{Name: "Chat", Port: 1, Route: guidB, OnDrop: "block"}},
		Networks: []api.Network{{GUID: guidB, Name: "Phone", Connected: true}}}, events: []api.Event{{Seq: 1, Kind: "blocked", App: "Old"}}}
	h := NewHub(f)
	h.Often, h.Seldom, h.Settle = 10*time.Millisecond, 20*time.Millisecond, 30*time.Millisecond
	h.Monitor.Adapters = func() ([]netinfo.Adapter, error) { return nil, nil }
	var mu sync.Mutex
	var notices []string
	events := 0
	h.OnNotice = func(n Notice) { mu.Lock(); notices = append(notices, n.Title); mu.Unlock() }
	h.OnEvent = func(api.Event) { mu.Lock(); events++; mu.Unlock() }
	told := func() string { mu.Lock(); defer mu.Unlock(); return strings.Join(notices, "|") }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.Run(ctx)
	h.Look(true)
	eventually := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(3 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("never happened: %s; state %+v, notices %q", what, h.State(), told())
			}
		}
	}
	eventually("running", func() bool { return h.State().Service == Running })
	go func() {
		for ctx.Err() == nil { // about 8 Mbit/s
			time.Sleep(5 * time.Millisecond)
			f.set(func() { f.status.Apps = []api.App{f.status.Apps[0]}; f.status.Apps[0].TCPDown += 5000 })
		}
	}()
	eventually("traffic", func() bool { return h.State().Traffic["Chat"].Down > 1e6 })

	time.Sleep(50 * time.Millisecond) // events of before are read
	f.set(func() {
		f.status.Networks = []api.Network{{GUID: guidB, Name: "Phone"}}
		f.events = append(f.events, api.Event{Seq: 2, Kind: api.EventNetworkLost, Network: guidB, Text: "Phone is not connected any more"},
			api.Event{Seq: 3, Kind: "blocked", App: "Chat"})
	})
	eventually("both notices", func() bool { return told() == "Chat was blocked|Phone dropped" })
	f.set(func() { f.status.Problem = "no driver" })
	eventually("the problem", func() bool { return strings.HasSuffix(told(), "|Apps are not routed") })
	time.Sleep(60 * time.Millisecond)
	if strings.Count(told(), "not routed") != 1 {
		t.Errorf("told more than once: %s", told())
	}
	mu.Lock()
	if events != 2 {
		t.Errorf("%d events reached the window, want 2", events)
	}
	mu.Unlock()
	if r := h.Ask(ctx, api.Request{Cmd: api.CmdStop}); r.Error == nil || r.Error.Code != api.CodeProtected {
		t.Errorf("a refusal became %+v", r)
	}

	var kept [][]string
	h.OnLost = func(p []string) { mu.Lock(); kept = append(kept, p); mu.Unlock() }
	f.set(func() { f.status.Apps[0].Program, f.status.Apps[0].NotFound = `C:\Chat\chat.exe`, true })
	eventually("the lost program", func() bool { return strings.HasSuffix(told(), "|SplitLink can't find Chat") })
	time.Sleep(60 * time.Millisecond)
	mu.Lock()
	if n := strings.Count(strings.Join(notices, "|"), "can't find"); n != 1 || len(kept) != 1 || !slices.Equal(kept[0], []string{`C:\Chat\chat.exe`}) {
		t.Errorf("told %d times, kept %q", n, kept)
	}
	mu.Unlock()

	f.set(func() { f.err = pipe.ErrNotRunning })
	eventually("stopped", func() bool { return h.State().Service == Stopped })
	if r := h.Ask(ctx, api.Request{Cmd: api.CmdStop}); r.Error == nil || !strings.Contains(r.Error.Text, "not running") {
		t.Errorf("no service: %+v", r)
	}
	f.set(func() { f.missing = true })
	eventually("missing", func() bool { return h.State().Service == Missing })
}

func TestSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "SplitLink", "app.json")
	s := LoadSettings(path)
	if s.Theme != "system" || !s.CloseToTray || !s.Notifications {
		t.Errorf("without a file: %+v", s)
	}
	s.Theme, s.Notifications, s.Lost = "dark", false, []string{`C:\Chat\chat.exe`}
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}
	if got := LoadSettings(path); !reflect.DeepEqual(got, s) {
		t.Errorf("read back %+v, want %+v", got, s)
	}
	if s.Theme = "pink"; s.Save(path) == nil {
		t.Error("an unknown theme was saved")
	}
	os.WriteFile(path, []byte("{"), 0o644)
	if got := LoadSettings(path); got.Theme != "system" {
		t.Errorf("from a broken file: %+v", got)
	}
}

func TestProgramsAndIcons(t *testing.T) {
	list, err := Programs(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	win := strings.ToLower(os.Getenv("SystemRoot"))
	for _, p := range list {
		if p.Name == "" || !filepath.IsAbs(p.Path) || strings.HasPrefix(strings.ToLower(p.Path), win) {
			t.Errorf("odd program %+v", p)
		}
	}
	t.Logf("%d programs", len(list))

	const chat, tool = `C:\Slt\Chat\app-1.0.2\Chat.exe`, `C:\Slt\Tool\tool.exe`
	f := newFacts(&api.Protection{Added: []string{tool}}, &api.Status{Apps: []api.App{
		{Name: "Talk", Program: `C:\Slt\Chat\app-*\chat.exe`}, {Name: "Web", Program: "slt-web.exe"}}}, []protect.Process{
		{PID: 1, Name: "Chat.exe", Path: chat}, {PID: 2, Name: "tool.exe", Path: tool},
		{PID: 3, Parent: 1, Name: "msedgewebview2.exe", Path: `C:\Slt\View\msedgewebview2.exe`}, {PID: 4, Parent: 3, Name: "msedgewebview2.exe", Path: `C:\Slt\View\msedgewebview2.exe`}})
	for _, w := range []Program{
		{Name: "Chat", Path: chat, Rule: "Talk", AnyVersion: true, WebView: true},
		{Name: "tool", Path: tool, Protected: "tool.exe is on the protected list"},
		{Name: "slt-web", Path: `D:\slt-web.exe`, Rule: "Web"},
		{Name: "msedgewebview2", Path: `C:\Slt\View\msedgewebview2.exe`},
	} {
		if got := f.program(w.Path); got != w {
			t.Errorf("%+v, want %+v", got, w)
		}
	}
	if self, _ := os.Executable(); Chosen(self, nil, nil).Path != self {
		t.Error("a chosen file has another path")
	}
	var ic Icons
	notepad := filepath.Join(os.Getenv("SystemRoot"), "System32", "notepad.exe")
	if u := ic.Get(notepad, nil); !strings.HasPrefix(u, "data:image/png;base64,") {
		t.Errorf("icon %.40q", u)
	}
	if u := ic.Get("sltest-nobody.exe", nil); u != "" {
		t.Errorf("icon of nothing: %.40q", u)
	}
	if err := Elevate(0, "splitlink.exe", service.Main, "format"); err == nil {
		t.Error("something that is not on the list was run")
	}
}

func TestTray(t *testing.T) {
	st := State{Service: Running, Status: &api.Status{Default: api.Default{IPv4: "Home"},
		Networks: []api.Network{{GUID: guidB, Name: "Phone & car"}, {GUID: guidA, Name: "Home", Connected: true, Default: true}},
		Apps: []api.App{
			{Name: "Chat", Route: guidA, RouteName: "Home"},
			{Name: "Tmp", Route: "default", RouteName: "default network", Temporary: "block", TemporaryName: "blocked"},
			{Name: "Gone", Program: `C:\Gone\gone.exe`, Route: "block", RouteName: "blocked", NotFound: true},
			{Name: "Game", Route: guidB, Protected: "EAC"}}}}
	var b strings.Builder
	var show func(items []Item, in string)
	show = func(items []Item, in string) {
		for _, i := range items {
			mark := map[bool]string{true: "*"}[i.Checked] + map[bool]string{true: "-"}[i.Disabled]
			if i.Line {
				b.WriteString(in + "---\n")
				continue
			}
			b.WriteString(in + mark + i.Label + "\n")
			show(i.Sub, in+"  ")
		}
	}
	tr := NewTray(st)
	show(tr.Items, "")
	want := `*Routing
---
Chat: Home
  *Home
  -Phone && car (not connected)
  ---
  Default network (Home)
  Block
Tmp: blocked
  Home
  -Phone && car (not connected)
  ---
  Default network (Home)
  *Block
Gone: program not found
  Home
  -Phone && car (not connected)
  ---
  Default network (Home)
  *Block
-Game: protected
`
	if b.String() != want {
		t.Errorf("the menu is\n%s\nwant\n%s", b.String(), want)
	}
	if do := tr.Items[2].Sub[0].Do; do.Cmd != api.CmdSwitch || do.Route != guidA || do.Apps[0] != "Chat" || do.Validate() != nil {
		t.Errorf("a click asks for %+v", do)
	}
	if tr.Items[0].Do.Cmd != api.CmdStop {
		t.Error("the first line does not stop routing")
	}
	st.Status.Paused = true
	if tr := NewTray(st); tr.Items[0].Do.Cmd != api.CmdStart || tr.Items[0].Checked {
		t.Errorf("stopped: %+v", tr.Items[0])
	}
	if tr := NewTray(State{Service: Stopped}); len(tr.Items) != 0 || tr.Tooltip == "" {
		t.Errorf("no service: %+v", tr)
	}
}
