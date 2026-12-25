//go:build windows && admin

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"

	"splitlink/internal/config"
)

// TestAdminRules changes the rules of a running engine the way a user does,
// from another window and in the file, while a call goes on. It checks that
// a changed rule moves only its own app, measures what adding an app does
// to the others, and that protected programs are really left alone.
func TestAdminRules(t *testing.T) {
	b := newBed(t)
	startControl(t, b.def, b.other)
	def, other := b.def, b.other
	run := func(args ...string) string {
		t.Helper()
		out, code := runSplitlink(t, b.exe, b.home, args...)
		if code != 0 {
			t.Fatalf("splitlink %v: exit %d\n%s", args, code, out)
		}
		return out
	}
	run("app", "add", "call", b.callExe, "--route", other.GUID)
	p := startSplitlinkIn(t, b.exe, b.home, false, true, "engine", "--redirect")
	t.Cleanup(func() {
		p.cmd.Process.Kill()
		runSplitlink(t, b.exe, b.home, "restore")
		if t.Failed() {
			t.Logf("engine output:\n%s", p.out.String())
		}
	})
	p.waitFor(t, "redirecting 1 app(s)", 40*time.Second)
	began := time.Now()
	call := startApp(t, b.callExe, "call")
	call.await(t, began, other.ip, 10*time.Second)
	undisturbed := func(what string, since time.Time) {
		t.Helper()
		if m := call.summary(since); len(m) != 1 || m[other.ip] == 0 {
			t.Errorf("%s: the call was disturbed: %v", what, m)
		}
	}
	// restarted reports what a redirector restart did to the call.
	restarted := func(what string, at time.Time) {
		t.Helper()
		p.waitFor(t, "the redirector restarted", 30*time.Second)
		ready := time.Now()
		call.await(t, ready, other.ip, 15*time.Second)
		time.Sleep(700 * time.Millisecond)
		m := call.summary(at)
		t.Logf("%s: running again %d ms after the command; the call's longest silence was %d ms, answers meanwhile: %v (%s is the default network)",
			what, ready.Sub(at).Milliseconds(), call.silence(at).Milliseconds(), m, def.ip)
		if m[def.ip] > 0 {
			t.Errorf("%s: while the redirector restarted, the call got %d answers over the default network", what, m[def.ip])
		}
		undisturbed(what+", afterwards", ready.Add(500*time.Millisecond))
	}

	// 1. Add an app from another window.
	if got := ask(t, b.webExe, "who"); got != both(def) {
		t.Fatalf("before it is added the app shows %q, want %q", got, both(def))
	}
	at := time.Now()
	run("app", "add", "web", b.webExe, "--route", other.GUID)
	restarted("app added", at)
	if got := ask(t, b.webExe, "who"); got != both(other) {
		t.Fatalf("the added app shows %q, want %q", got, both(other))
	}

	// 2. Change its rule there: only this app moves.
	at = time.Now()
	web := startApp(t, b.webExe, "web")
	web.await(t, at, other.ip+" new", 10*time.Second)
	at = time.Now()
	run("app", "route", "web", def.GUID)
	first := web.await(t, at, def.ip+" new", 10*time.Second)
	t.Logf("rule changed from another window: the app was on %s %d ms after the command started", def.Alias, first.at.Sub(at).Milliseconds())
	undisturbed("rule changed", at)

	// 3. Edit the file by hand: a typo changes nothing, a network's name works.
	file := filepath.Join(b.home, "config.json")
	good, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	at = time.Now()
	os.WriteFile(file, []byte(strings.Replace(string(good), `"route"`, `"rout"`, 1)), 0o644)
	p.waitFor(t, "the rules did not change", 10*time.Second)
	time.Sleep(500 * time.Millisecond)
	undisturbed("typo in the file", at)
	if m := web.summary(at); len(m) != 1 || m[def.ip+" same"] == 0 {
		t.Errorf("a typo in the file disturbed the other app: %v", m)
	}
	os.WriteFile(file, good, 0o644)
	c, err := config.Load(file)
	if err != nil {
		t.Fatal(err)
	}
	c.Apps["web"].Route = other.Alias
	at = time.Now()
	if err := c.Save(file); err != nil {
		t.Fatal(err)
	}
	first = web.await(t, at, other.ip+" new", 10*time.Second)
	t.Logf("route written into the file as %q: the app was on it after %d ms", other.Alias, first.at.Sub(at).Milliseconds())
	undisturbed("rule edited in the file", at)
	run("rules", "export", filepath.Join(b.home, "out.json"))

	// 4. Protect a managed app: it goes to the default network at once.
	at = time.Now()
	run("protect", "add", filepath.Base(b.webExe))
	p.waitFor(t, "PROTECTED: web is not redirected", 10*time.Second)
	restarted("app protected", at)
	if got := ask(t, b.webExe, "who"); got != both(def) {
		t.Errorf("the protected app shows %q, want the default network %q", got, both(def))
	}
	web.stop()
	fmt.Fprintf(p.in, "switch web %s\n", other.GUID)
	p.waitFor(t, "error: web is protected", 5*time.Second)

	// 5. A "game" added by name only, before its folder is known.
	game := filepath.Join(t.TempDir(), "SomeGame", "sltest-game.exe")
	if err := os.MkdirAll(filepath.Join(filepath.Dir(game), "EasyAntiCheat"), 0o755); err != nil {
		t.Fatal(err)
	}
	prog, err := os.ReadFile(b.freeExe)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(game, prog, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, code := runSplitlink(t, b.exe, b.home, "app", "add", "game", game); code == 0 || !strings.Contains(out, "Easy Anti-Cheat") {
		t.Errorf("a game with an anti-cheat was accepted by its path (exit %d): %s", code, out)
	}
	at = time.Now()
	if out := run("app", "add", "game", filepath.Base(game), "--route", other.GUID); !strings.Contains(out, "was not found on disk or running") {
		t.Errorf("adding a program that was not found says:\n%s", out)
	}
	p.waitFor(t, "game was not found yet", 10*time.Second)
	at2 := time.Now()
	playing := startApp(t, game, "call")
	p.waitFor(t, "PROTECTED: game is not redirected", 15*time.Second)
	found := time.Now()
	time.Sleep(3 * time.Second)
	m := playing.summary(at2)
	t.Logf("anti-cheat noticed %d ms after the game started; what the game saw all the time: %v", found.Sub(at2).Milliseconds(), m)
	if len(m) != 1 || m[def.ip] == 0 {
		t.Errorf("the game was not left alone: %v, want only %s", m, def.ip)
	}
	undisturbed("a game was added and started", at)

	// An ordinary program added by name joins once it has been seen.
	tool := filepath.Join(t.TempDir(), "Tool", "sltest-tool.exe")
	os.MkdirAll(filepath.Dir(tool), 0o755)
	if err := os.WriteFile(tool, prog, 0o755); err != nil {
		t.Fatal(err)
	}
	run("app", "add", "tool", filepath.Base(tool), "--route", other.GUID)
	p.waitFor(t, "tool was not found yet", 10*time.Second)
	at = time.Now()
	working := startApp(t, tool, "web")
	restarted("program found by name", at)
	working.stop()
	if got := ask(t, tool, "who"); got != both(other) {
		t.Errorf("the program found by name shows %q, want %q", got, both(other))
	}
	run("app", "remove", "tool")
	restarted("app removed", time.Now())

	// 6. No app left: the redirector stops, the engine stays. Then import.
	call.stop()
	run("app", "remove", "call")
	p.waitFor(t, "no app is redirected now", 15*time.Second)
	if st := redirectorState(t); st != svc.Stopped {
		t.Errorf("the redirector service is in state %d with nothing to redirect", st)
	}
	if got := ask(t, b.callExe, "who"); got != both(def) {
		t.Errorf("a removed app shows %q, want %q", got, both(def))
	}
	out := run("rules", "import", filepath.Join(b.home, "out.json"))
	if !strings.Contains(out, "Added: call") || !strings.Contains(out, "NOT imported: web is protected") {
		t.Errorf("import said:\n%s", out)
	}
	p.waitFor(t, "the redirector restarted", 30*time.Second)
	if got := ask(t, b.callExe, "who"); got != both(other) {
		t.Errorf("the imported app shows %q, want %q", got, both(other))
	}
	playing.stop()

	// 7. Stop.
	fmt.Fprintln(p.in, "quit")
	if code := p.wait(t, 40*time.Second); code != 0 {
		t.Errorf("engine exit code %d", code)
	}
	cfg := filepath.Join(os.Getenv("ProgramFiles"), "ProxiFyre", "app-config.json")
	if _, err := os.Stat(cfg); !os.IsNotExist(err) || redirectorState(t) != svc.Stopped {
		t.Errorf("something was left behind: configuration %v, service state %d", err, redirectorState(t))
	}
	if got := ask(t, b.callExe, "who"); got != both(def) {
		t.Errorf("after quitting the app shows %q, want %q", got, both(def))
	}
	t.Logf("engine output:\n%s", p.out.String())
}
