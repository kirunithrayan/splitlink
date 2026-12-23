//go:build windows

package protect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func touch(t *testing.T, parts ...string) string {
	t.Helper()
	p := filepath.Join(parts...)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestProgram(t *testing.T) {
	root := filepath.Join(t.TempDir(), "Games")
	l := Shipped()
	// Anti-cheat two folders above the program, as many games ship it.
	game := touch(t, root, "SomeGame", "Binaries", "Win64", "Some.exe")
	touch(t, root, "SomeGame", "EasyAntiCheat", "setup.exe")
	// A neighbour in the same library folder must not be blamed for it.
	other := touch(t, root, "Notes", "Notes.exe")
	touch(t, root, "BattlEye", "BEService.exe")

	if r := l.Program(game); !strings.Contains(r, "Easy Anti-Cheat") {
		t.Errorf("game: %q", r)
	}
	if r := l.Program(other); r != "" {
		t.Errorf("unrelated program flagged: %q", r)
	}
	if r := l.Program("rocketleague.EXE"); r == "" {
		t.Error("name on the list was not recognised without a path")
	}
	if r := l.Program("discord.exe"); r != "" {
		t.Errorf("discord flagged: %q", r)
	}
}

func TestApp(t *testing.T) {
	root := filepath.Join(t.TempDir(), "Games")
	l := Shipped()
	touch(t, root, "Chat", "app-1.2", "Chat.exe")
	touch(t, root, "Shooter", "app-9", "Shooter.exe")
	touch(t, root, "Shooter", "BattlEye", "BEClient_x64.dll")
	for _, c := range []struct {
		match     string
		protected bool
		located   bool
	}{
		{filepath.Join(root, "Chat", "app-*", "Chat.exe"), false, true},
		{filepath.Join(root, "Shooter", "app-*", "Shooter.exe"), true, true},
		{filepath.Join(root, "Gone", "Gone.exe"), false, false},
		{"surely-not-running-anywhere.exe", false, false},
		{`C:\Anywhere\cs2.exe`, true, true},
	} {
		r, located := l.App(c.match)
		if (r != "") != c.protected || located != c.located {
			t.Errorf("%s: reason %q, located %v", c.match, r, located)
		}
	}
	// A running program is found by name alone.
	self, _ := os.Executable()
	if _, located := l.App(filepath.Base(self)); !located {
		t.Error("this running test program was not located by its name")
	}
}
