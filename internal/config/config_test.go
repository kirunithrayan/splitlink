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

func TestProxyPortAssignment(t *testing.T) {
	c := &Config{Networks: map[string]*Network{}}
	p1, ch := c.ProxyPort("{a}", "WiFi", "", nil)
	if p1 != FirstProxyPort || !ch {
		t.Fatalf("first port %d changed=%v", p1, ch)
	}
	busy := func(p uint16) bool { return p != FirstProxyPort+1 } // 10802 taken by another program
	p2, _ := c.ProxyPort("{B}", "Ethernet", "", busy)
	if p2 != FirstProxyPort+2 {
		t.Fatalf("second port %d, want %d", p2, FirstProxyPort+2)
	}
	again, ch := c.ProxyPort("{A}", "WiFi", "", nil) // GUID case-insensitive, kept
	if again != p1 || ch {
		t.Fatalf("port not kept: %d changed=%v", again, ch)
	}
	if err := c.SetNickname("{A}", "WiFi", "", "college"); err != nil {
		t.Fatal(err)
	}
	if c.Networks["{A}"].ProxyPort != p1 {
		t.Fatal("nickname change lost the port")
	}
}
