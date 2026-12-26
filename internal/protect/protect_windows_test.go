//go:build windows

package protect

import (
	"errors"
	"io/fs"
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

func TestUserChanges(t *testing.T) {
	root := filepath.Join(t.TempDir(), "Games")
	mine := touch(t, root, "Mine", "v1", "Mine.exe")
	eac := touch(t, root, "Shooter", "cs2.exe")
	touch(t, root, "Shooter", "EasyAntiCheat", "setup.exe")
	l := Shipped().With(
		[]string{"solo.exe", filepath.Join(root, "Mine", "*", "Mine.exe")},
		[]string{"CS2.exe", "Overwatch.exe"})

	if l.Program("solo.exe") == "" || l.Program(`C:\Any\Solo.EXE`) == "" {
		t.Error("a name the user protected is not protected")
	}
	if l.Program(mine) == "" {
		t.Error("a path the user protected is not protected")
	}
	if r, _ := l.App("mine.exe"); r != "" {
		t.Errorf("another program with that file name is protected: %q", r)
	}
	if r, _ := l.App(filepath.Join(root, "Mine", "*", "Mine.exe")); r == "" {
		t.Error("a rule written like the protected entry is accepted")
	}
	if r := l.Program("overwatch.exe"); r != "" {
		t.Errorf("a name the user took off is still listed: %q", r)
	}
	// Taking a name off never hides an anti-cheat that is really there.
	if r := l.Program(eac); !strings.Contains(r, "Easy Anti-Cheat") {
		t.Errorf("game with anti-cheat files, taken off the list: %q", r)
	}
	if Shipped().Program("cs2.exe") == "" {
		t.Error("the shipped list itself was changed")
	}

	self, _ := os.Executable()
	if got := (&List{}).With([]string{self}, nil).Running(); len(got) != 1 {
		t.Errorf("Running() = %q, want this test program", got)
	}
	if got := (&List{}).With([]string{filepath.Join(root, filepath.Base(self))}, nil).Running(); len(got) != 0 {
		t.Errorf("Running() = %q for a program in another folder", got)
	}
}

func TestCheckFindsPrograms(t *testing.T) {
	l := Shipped()
	v := l.Check("curl.exe", nil) // comes with Windows and is on the PATH
	if v.Reason != "" || len(v.Programs) == 0 || !strings.EqualFold(filepath.Base(v.Programs[0]), "curl.exe") {
		t.Errorf("curl.exe: %+v", v)
	}
	if v := l.Check("slt-nowhere.exe", nil); v.Reason != "" || v.Located() || len(v.Programs) != 0 {
		t.Errorf("a program that is nowhere: %+v", v)
	}
	root := t.TempDir()
	tool, game := touch(t, root, "Tool", "both.exe"), touch(t, root, "Shooter", "both.exe")
	touch(t, root, "Shooter", "EasyAntiCheat", "setup.exe")
	if v := l.Check("both.exe", []string{tool, game, filepath.Join(root, "gone", "both.exe")}); v.Reason != "" || len(v.Programs) != 1 || v.Programs[0] != tool {
		t.Errorf("a game and a tool with one name: %+v", v)
	}
	if v := l.Check("both.exe", []string{game}); v.Reason == "" || len(v.Programs) != 0 {
		t.Errorf("only the game: %+v", v)
	}
	for match, ok := range map[string]bool{
		tool: true, filepath.Join(root, "To*", "both.exe"): true,
		game: false, filepath.Join(root, "*", "both.exe"): false, // one of them is a game
	} {
		if v := l.Check(match, nil); (v.Reason == "") != ok || (len(v.Programs) == 1) != ok {
			t.Errorf("%s: %+v", match, v)
		}
	}
	if v := l.Check(filepath.Join(root, "None*", "both.exe"), nil); v.Reason != "" || len(v.Programs) != 0 {
		t.Errorf("a pattern that finds nothing yet: %+v", v)
	}
}

// A rule may cover every version of an app. If the user protected one
// version, an update must not take the protection away.
func TestProtectedInAnyVersion(t *testing.T) {
	root := filepath.Join(t.TempDir(), "Games")
	was, now := touch(t, root, "Mine", "app-1.0.1", "Mine.exe"), touch(t, root, "Mine", "app-1.0.2", "Mine.exe")
	l := Shipped().With([]string{was}, nil)
	for _, p := range []string{was, now, filepath.Join(root, "Mine", "app-*", "Mine.exe")} {
		if l.Program(p) == "" {
			t.Errorf("%s is not protected", p)
		}
	}
	if v := l.Check(filepath.Join(root, "Mine", "app-*", "Mine.exe"), nil); v.Reason == "" || len(v.Programs) != 0 {
		t.Errorf("a rule for every version: %+v", v)
	}
	if r := l.Program(touch(t, root, "Mine", "tools-1.0.1", "Mine.exe")); r != "" {
		t.Errorf("another program is protected: %q", r)
	}
}

func TestOnDisk(t *testing.T) {
	root := t.TempDir()
	p := touch(t, root, "Chat [x]", "App-2.0.1", "chat.exe")
	os.MkdirAll(filepath.Join(root, "Chat [x]", "app-3.0", "folder.exe"), 0o755)
	for match, want := range map[string]bool{
		p:                  true,
		strings.ToUpper(p): true,
		filepath.Join(root, "Chat [x]", "app-*", "Chat.exe"):   true, // Windows ignores case, so a rule does, too
		filepath.Join(root, "*", "app-?.0.1", "Chat.exe"):      true,
		filepath.Join(root, "Chat [x]", "app-*", "other.exe"):  false,
		filepath.Join(root, "Chat [x]", "app-*", "folder.exe"): false,
		filepath.Join(root, "Gone", "app-*", "Chat.exe"):       false,
		filepath.Join(root, "Gone", "chat.exe"):                false,
	} {
		if got, err := OnDisk(match); err != nil || (len(got) == 1 && strings.EqualFold(got[0], p)) != want {
			t.Errorf("%s: %q %v, want it to be found: %v", match, got, err, want)
		}
	}
	for drive := 'D'; drive <= 'Z'; drive++ {
		if _, err := os.Stat(string(drive) + `:\`); errors.Is(err, fs.ErrNotExist) {
			if _, err := OnDisk(string(drive) + `:\Chat\chat.exe`); err == nil {
				t.Error("a drive that is not connected counts as an app that is gone")
			}
			break
		}
	}
}
