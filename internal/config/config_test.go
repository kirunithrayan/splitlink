package config

import (
	"path/filepath"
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
