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
