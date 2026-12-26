package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNicknameRoundTripAndRules(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetNickname("{aa}", "WiFi", "Intel", "college"); err != nil {
		t.Fatal(err)
	}
	if err := c.SetNickname("{bb}", "Ethernet", "RNDIS", "College"); err == nil {
		t.Fatal("duplicate nickname (case-insensitive) should be rejected")
	}
	if err := c.SetNickname("{bb}", "Ethernet", "RNDIS", "11"); err == nil {
		t.Fatal("numeric nickname should be rejected")
	}
	if err := c.SetNickname("{bb}", "Ethernet", "RNDIS", "phone"); err != nil {
		t.Fatal(err)
	}
	if err := c.Save(p); err != nil {
		t.Fatal(err)
	}
	c2, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c2.Nickname("{AA}") != "college" || c2.Nickname("{bb}") != "phone" {
		t.Fatalf("reload: %+v", c2.Networks)
	}
}

func TestAppPortsAndRules(t *testing.T) {
	c := &Config{Networks: map[string]*Network{}, Apps: map[string]*App{}}
	a, err := c.AddApp("Discord", "Discord.exe", nil)
	if err != nil || a.Port != FirstAppPort || a.Route != "default" {
		t.Fatalf("%+v %v", a, err)
	}
	busy := func(p uint16) bool { return p != FirstAppPort+1 } // 10802 taken by another program
	b, _ := c.AddApp("Firefox", `C:\Program Files\Mozilla Firefox\firefox.exe`, busy)
	if b.Port != FirstAppPort+2 {
		t.Fatalf("second port %d, want %d", b.Port, FirstAppPort+2)
	}
	if _, err := c.AddApp("discord", "other.exe", nil); err == nil {
		t.Fatal("duplicate name accepted")
	}
	if _, err := c.AddApp("Discord 2", "DISCORD.EXE", nil); err == nil {
		t.Fatal("same executable managed twice")
	}
	for _, bad := range []string{`*.exe`, `C:\Games\**\x.exe`, `Games\x.exe`, `C:\a\*.exe`, `splitlink.exe`, `C:\x\ProxiFyre.exe`, `C:/x/y.exe`} {
		if _, err := c.AddApp("bad", bad, nil); err == nil {
			t.Errorf("%s was accepted", bad)
			c.RemoveApp("bad")
		}
	}
	if _, err := c.AddApp("Updater", `C:\Users\*\Chat\app-*\Chat.exe`, nil); err != nil {
		t.Error(err)
	}
	c.RemoveApp("Updater")
	if _, err := c.AddApp("Notes", "notes.txt", nil); err == nil {
		t.Fatal("non-exe accepted")
	}
	// Removing an app frees its port for the next one.
	c.RemoveApp("DISCORD")
	d, _ := c.AddApp("qBittorrent", "qbittorrent.exe", nil)
	if d.Port != FirstAppPort {
		t.Fatalf("freed port not reused: %d", d.Port)
	}
	if got, ok := c.App("QBITTORRENT"); !ok || got != d {
		t.Fatal("lookup by name is not case-insensitive")
	}
	if err := c.SetNickname("{A}", "WiFi", "", "default"); err == nil {
		t.Fatal("route word accepted as a nickname")
	}
}

func TestMatches(t *testing.T) {
	for _, c := range []struct {
		match, path string
		want        bool
	}{
		{"chat.exe", `C:\Apps\Chat.exe`, true},
		{"chat.exe", "CHAT.EXE", true},
		{"chat.exe", `C:\Apps\MyChat.exe`, false},
		{`C:\Apps\Chat.exe`, `c:\apps\chat.exe`, true},
		{`C:\Apps\Chat.exe`, "chat.exe", false}, // the folder is not known
		{`C:\Users\*\Chat\app-*\Chat.exe`, `C:\Users\Me\Chat\app-1.2\Chat.exe`, true},
		{`C:\Users\*\Chat.exe`, `C:\Users\Me\Deep\Chat.exe`, false},
		{`C:\Odd[1]\x.exe`, `C:\Odd[1]\x.exe`, true},
	} {
		if got := Matches(c.match, c.path); got != c.want {
			t.Errorf("Matches(%q, %q) = %v", c.match, c.path, got)
		}
	}
}

func TestNormalizeHandEditedFile(t *testing.T) {
	write := func(body string) *Config {
		p := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		c, err := Load(p)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := write(`{"apps":{"x":{"name":"Browser","match":"b.exe"},"chat":{"match":"c.exe","port":10801}}}`)
	changed, err := c.Normalize(nil)
	if err != nil || !changed {
		t.Fatal(changed, err)
	}
	b, _ := c.App("browser")
	if b == nil || b.Port != 10802 || c.Apps["chat"].Name != "chat" || len(c.Apps) != 2 {
		t.Errorf("after Normalize: %+v", c.Apps)
	}
	if changed, err := c.Normalize(nil); changed || err != nil {
		t.Errorf("a clean file was changed again: %v %v", changed, err)
	}
	for what, body := range map[string]string{
		"same program":   `{"apps":{"a":{"name":"a","match":"x.exe"},"b":{"name":"b","match":"X.EXE"}}}`,
		"name and path":  `{"apps":{"a":{"name":"a","match":"C:\\X\\1\\x.exe"},"b":{"name":"b","match":"X.EXE"}}}`,
		"one in another": `{"apps":{"a":{"name":"a","match":"C:\\X\\*\\x.exe"},"b":{"name":"b","match":"c:\\x\\beta\\x.exe"}}}`,
		"same port":      `{"apps":{"a":{"name":"a","match":"x.exe","port":10801},"b":{"name":"b","match":"y.exe","port":10801}}}`,
		"same name":      `{"apps":{"a":{"name":"a","match":"x.exe"},"b":{"name":"A","match":"y.exe"}}}`,
		"empty app":      `{"apps":{"a":null}}`,
		"no program":     `{"apps":{"a":{"name":"a"}}}`,
		"network name":   `{"networks":{"WiFi":{}}}`,
		"empty network":  `{"networks":{"{AAAAAAAA-0000-0000-0000-000000000001}":null}}`,
		"nickname twice": `{"networks":{"{AAAAAAAA-0000-0000-0000-000000000001}":{"nickname":"x"},"{AAAAAAAA-0000-0000-0000-000000000002}":{"nickname":"X"}}}`,
		"too broad":      `{"apps":{"a":{"name":"a","match":"C:\\Games\\**\\x.exe"}}}`,
		"system port":    `{"apps":{"a":{"name":"a","match":"x.exe","port":80}}}`,
		"bad protected":  `{"protected":{"add":["*.exe"]}}`,
	} {
		if _, err := write(body).Normalize(nil); err == nil {
			t.Errorf("%s: accepted", what)
		}
	}
}

func TestNormalizeDropsStaleFoundAt(t *testing.T) {
	c := &Config{Apps: map[string]*App{
		"a": {Name: "a", Match: "a.exe", Port: 10801, FoundAt: []string{`C:\X\A.exe`, `C:\X\b.exe`, "a.exe", `C:\*\a.exe`}},
		"b": {Name: "b", Match: `C:\X\b.exe`, Port: 10802, FoundAt: []string{`C:\X\b.exe`}},
	}}
	if changed, err := c.Normalize(nil); !changed || err != nil {
		t.Fatal(changed, err)
	}
	if got := c.Apps["a"].FoundAt; len(got) != 1 || got[0] != `C:\X\A.exe` || len(c.Apps["b"].FoundAt) != 0 {
		t.Errorf("%q %q", got, c.Apps["b"].FoundAt)
	}
}

func TestCloneIsIndependent(t *testing.T) {
	c := &Config{Networks: map[string]*Network{"{A}": {Nickname: "n"}}, Apps: map[string]*App{}}
	c.AddApp("Chat", "c.exe", nil)
	c.Protected.Add = []string{"g.exe"}
	d := c.Clone()
	d.Apps["chat"].Route = "block"
	d.Networks["{A}"].Nickname = "other"
	d.Protected.Add[0] = "h.exe"
	if c.Apps["chat"].Route != "default" || c.Networks["{A}"].Nickname != "n" || c.Protected.Add[0] != "g.exe" {
		t.Error("changing the copy changed the original")
	}
}

func TestLoadIsStrict(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	for body, want := range map[string]string{
		"{\n\"apps\": {\n\"a\": {\"nam\": \"x\"}}}": `unknown field "nam"`,
		"{\n\"apps\": {,}}":                         "line 2",
		"{\n\"apps\": {\n":                          "line 2: it ends too early",
		"{} {}":                                     "extra text",
		"":                                          "too early",
	} {
		os.WriteFile(p, []byte(body), 0o644)
		if _, err := Load(p); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", body, err, want)
		}
	}
	os.WriteFile(p, []byte("\xef\xbb\xbf{\"apps\": {}}\r\n"), 0o644)
	if _, err := Load(p); err != nil {
		t.Errorf("a file saved with a BOM: %v", err)
	}
}

// A running engine may be reading the file at the moment it is replaced.
func TestSaveWhileBeingRead(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	c, _ := Load(p)
	if err := c.Save(p); err != nil {
		t.Fatal(err)
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				if _, err := Load(p); err != nil {
					t.Errorf("reading during a save: %v", err)
					return
				}
			}
		}
	}()
	for i := range 100 {
		if err := c.Save(p); err != nil {
			t.Errorf("save %d: %v", i, err)
			break
		}
	}
	close(stop)
	<-done
}

func TestCheckAppRefusesBroadFolders(t *testing.T) {
	for match, ok := range map[string]bool{
		`C:\Users\*\AppData\Local\Chat\app-*\Chat.exe`:            true,
		`C:\Program Files\WindowsApps\Music_*_x64__abc\Music.exe`: true,
		`C:\Program Files\Chat\*\Chat.exe`:                        true,
		"launcher.exe":                                            true,
		`C:\Games\*\Launcher.exe`:                                 false,
		`C:\Program Files\*\Launcher.exe`:                         false,
		`D:\SteamLibrary\steamapps\common\??*\bin\Launcher.exe`:   false,
		`D:\*\Launcher.exe`:                                       false,
		`C:\Users\*\AppData\Local\*\Launcher.exe`:                 false,
	} {
		if err := CheckApp(match); (err == nil) != ok {
			t.Errorf("%s: %v", match, err)
		}
	}
}
