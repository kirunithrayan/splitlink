//go:build windows

package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"splitlink/internal/config"
	"splitlink/internal/netinfo"
	"splitlink/internal/protect"
)

func load(t *testing.T, body string, nets []netinfo.Adapter) *config.Config {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	c, _, err := Load(p, nets, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestExportImport(t *testing.T) {
	here := []netinfo.Adapter{network(guidA, "WiFi", "127.0.0.2", true), network(guidB, "Phone", "127.0.0.3", true)}
	c := load(t, `{"apps": {
		"chat": {"name": "Chat", "match": "C:\\Users\\*\\Chat\\slt-chat.exe", "route": "WiFi"},
		"web":  {"name": "Web", "match": "slt-web.exe", "route": "Phone", "onNetworkDown": "fallback"},
		"off":  {"name": "Off", "match": "slt-off.exe", "route": "block"}},
		"protected": {"add": ["slt-mine.exe"], "remove": ["cs2.exe"]}}`, here)
	Remember(c, here)
	b, err := Export(c)
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	if strings.Contains(text, guidA) || strings.Contains(text, "port") || !strings.Contains(text, `"network": "WiFi"`) || strings.Contains(text, "cs2.exe") {
		t.Errorf("exported:\n%s", text)
	}

	// The same PC: nothing changes.
	same, rep, err := Import(c, protect.Shipped(), b, ImportOptions{Adapters: here})
	if err != nil || len(rep.Same) != 3 || len(rep.Added)+len(rep.Changed)+len(rep.Removed)+len(rep.Refused)+len(rep.Protected) != 0 {
		t.Fatalf("%+v %v", rep, err)
	}
	if same.Apps["chat"].Port != c.Apps["chat"].Port {
		t.Errorf("chat changed: %+v", same.Apps["chat"])
	}

	// Another PC, with other GUIDs, another name for the WiFi and an app.
	const guidC = "{CCCCCCCC-0000-0000-0000-000000000003}"
	there := []netinfo.Adapter{network(guidC, "Wi-Fi 2", "127.0.0.2", true), network(guidA, "Phone", "127.0.0.3", true)}
	d := load(t, `{"apps": {"old": {"name": "Old", "match": "slt-old.exe"}, "web": {"name": "Web", "match": "slt-web.exe"}}}`, there)
	if _, _, err := Import(d, protect.Shipped(), b, ImportOptions{Adapters: there}); err == nil || !strings.Contains(err.Error(), `no network called "WiFi"`) {
		t.Errorf("unknown network: %v", err)
	}
	o := ImportOptions{Adapters: there, Networks: map[string]string{"wifi": "Wi-Fi 2"}}
	n, rep, err := Import(d, protect.Shipped(), b, o)
	if err != nil {
		t.Fatal(err)
	}
	if n.Apps["chat"].Route != guidC || n.Apps["web"].Route != guidA || n.Apps["web"].OnNetworkDown != "fallback" || n.Apps["old"] == nil ||
		len(rep.Added) != 2 || len(rep.Changed) != 1 || len(rep.Protected) != 1 || d.Apps["chat"] != nil || len(d.Protected.Add) != 0 {
		t.Errorf("%+v\n%+v", n.Apps, rep)
	}
	if n.Apps["chat"].Port == n.Apps["old"].Port || n.Apps["web"].Port != d.Apps["web"].Port {
		t.Error("ports were mixed up")
	}
	o.Replace = true
	if n, rep, err = Import(d, protect.Shipped(), b, o); err != nil || n.Apps["old"] != nil || len(rep.Removed) != 1 {
		t.Errorf("replace: %+v %v", rep, err)
	}

	// A rule from before they covered every version of a program does now.
	talk := `{"splitlinkRules": 1, "apps": [{"name": "Talk", "match": "C:\\Talk\\app-1.0.1\\slt-talk.exe", "network": "Phone", "onNetworkDown": "block"}]}`
	if n, _, err = Import(d, protect.Shipped(), []byte(talk), ImportOptions{Adapters: there}); err != nil {
		t.Error(err)
	} else if m := n.Apps["talk"].Match; m != `C:\Talk\app-*\slt-talk.exe` {
		t.Errorf("imported as %s", m)
	}
}

func TestImportRefusesWhatItShould(t *testing.T) {
	nets := []netinfo.Adapter{network(guidA, "WiFi", "127.0.0.2", true)}
	c := load(t, `{"apps": {"web": {"name": "Web", "match": "slt-web.exe"}}}`, nets)
	app := func(s string) string { return `{"splitlinkRules": 1, "apps": [` + s + `]}` }
	const chat = `{"name": "Chat", "match": "slt-chat.exe", "network": "WiFi", "onNetworkDown": "block"}`
	for what, body := range map[string]string{
		"not our file":    `{"apps": []}`,
		"newer format":    `{"splitlinkRules": 2, "apps": []}`,
		"unknown key":     `{"splitlinkRules": 1, "apps": [], "run": "x.exe"}`,
		"broad match":     app(strings.Replace(chat, "slt-chat.exe", "*.exe", 1)),
		"twice":           app(chat + "," + chat),
		"no name":         app(strings.Replace(chat, `"Chat"`, `" "`, 1)),
		"no network":      app(strings.Replace(chat, "WiFi", "", 1)),
		"program in use":  app(strings.Replace(chat, "slt-chat.exe", "slt-web.exe", 1)),
		"takes names off": `{"splitlinkRules": 1, "apps": [], "protected": {"remove": ["cs2.exe"]}}`,
	} {
		if _, _, err := Import(c, protect.Shipped(), []byte(body), ImportOptions{Adapters: nets}); err == nil {
			t.Errorf("%s: accepted", what)
		}
	}
	game := strings.NewReplacer("Chat", "Game", "slt-chat.exe", "RocketLeague.exe").Replace(chat)
	n, rep, err := Import(c, protect.Shipped(), []byte(app(chat+","+game)), ImportOptions{Adapters: nets})
	if err != nil || n.Apps["game"] != nil || n.Apps["chat"] == nil || rep.Refused["Game"] == "" {
		t.Errorf("a game in the file: %+v %v", rep, err)
	}
}

func TestProtectAndUnprotect(t *testing.T) {
	c, _ := config.Load(filepath.Join(t.TempDir(), "none.json"))
	s := protect.Shipped()
	if added, err := Protect(s, c, "CS2.exe"); added || err != nil {
		t.Error("a name on SplitLink's list was added again", err)
	}
	if ours, err := Unprotect(s, c, "cs2.EXE"); !ours || err != nil || ProtectedList(s, c).Program("cs2.exe") != "" {
		t.Error(ours, err)
	}
	if added, err := Protect(s, c, "cs2.exe"); !added || err != nil || len(c.Protected.Add)+len(c.Protected.Remove) != 0 {
		t.Errorf("%v %v %+v", added, err, c.Protected)
	}
	if added, _ := Protect(s, c, "mine.exe"); !added || ProtectedList(s, c).Program("Mine.exe") == "" {
		t.Error("not protected")
	}
	if ours, err := Unprotect(s, c, "MINE.exe"); ours || err != nil || len(c.Protected.Add) != 0 {
		t.Error(ours, err)
	}
	if _, err := Unprotect(s, c, "never.exe"); err == nil {
		t.Error("took off a name that was not there")
	}
	if _, err := Protect(s, c, "all*.exe"); err == nil {
		t.Error("accepted a wildcard name")
	}
}

func TestResolveRoute(t *testing.T) {
	nets := []netinfo.Adapter{network(guidA, "WiFi", "127.0.0.2", true)}
	c := load(t, `{"networks": {
		"`+strings.ToLower(guidA)+`": {"nickname": "college", "lastAlias": "WiFi"},
		"`+guidB+`": {"nickname": "phone", "lastAlias": "Ethernet"}}}`, nets)
	const unseen = "{DDDDDDDD-0000-0000-0000-000000000004}"
	for arg, want := range map[string]string{
		"WIFI": guidA, "college": guidA, strings.Trim(guidA, "{}"): guidA, strings.ToLower(guidA): guidA,
		"phone": guidB, "ethernet": guidB, strings.Trim(guidB, "{}"): guidB, // not connected now
		unseen: unseen, "Default": "default", "blocked": "block",
	} {
		if r, err := ResolveRoute(arg, nets, c); err != nil || r.String() != want {
			t.Errorf("%q: %v %v, want %s", arg, r, err, want)
		}
	}
	for _, arg := range []string{"", " ", "nowhere", "{}"} {
		if r, err := ResolveRoute(arg, nets, c); err == nil {
			t.Errorf("%q: accepted as %v", arg, r)
		}
	}
	if got := RouteName(guidB, c) + "/" + DisplayName(guidA, "WiFi", c); got != "phone/college (WiFi)" {
		t.Error(got)
	}
}
