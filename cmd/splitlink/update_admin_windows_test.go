//go:build windows && admin

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"

	"splitlink/internal/config"
)

// TestAdminUpdate updates managed apps the way their makers do: each new
// version comes in a folder of its own. With the real redirector the new version
// has to follow the app's rule from its first connection, a blocked app has to
// stay offline, and one that comes with an anti-cheat has to be left alone
// before it starts. The updates themselves must disturb nobody.
func TestAdminUpdate(t *testing.T) {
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
	prog, err := os.ReadFile(b.freeExe)
	if err != nil {
		t.Fatal(err)
	}
	top := t.TempDir()
	install := func(folder, name string) string {
		t.Helper()
		exe := filepath.Join(top, folder, name)
		os.MkdirAll(filepath.Dir(exe), 0o755)
		if err := os.WriteFile(exe, prog, 0o755); err != nil {
			t.Fatal(err)
		}
		return exe
	}

	// Three ways to name a version's folder. The brackets mean nothing to the
	// redirector, but would to other programs that know wildcards.
	version := func(n int) (store, tool, off string) {
		return install(fmt.Sprintf(`WindowsApps\SlTest.Store_1.0.%d.0_x64__abc123def4567`, n), "sltest-store.exe"),
			install(fmt.Sprintf(`Program Files (x86)\Sl [Test]\app-1.0.%d`, n), "sltest-tool.exe"),
			install(fmt.Sprintf(`Off\2.4.%d`, n), "sltest-off.exe")
	}
	store, tool, off := version(1)
	run("app", "add", "call", b.callExe, "--route", other.GUID)
	for _, a := range [][3]string{{"store", store, other.GUID}, {"tool", tool, other.GUID}, {"off", off, "block"}} {
		if out := run("app", "add", a[0], a[1], "--route", a[2]); !strings.Contains(out, "covers every version") {
			t.Errorf("adding %s does not say that the rule covers every version:\n%s", a[0], out)
		}
	}

	p := startSplitlinkIn(t, b.exe, b.home, false, true, "engine", "--redirect")
	t.Cleanup(func() {
		p.cmd.Process.Kill()
		runSplitlink(t, b.exe, b.home, "restore")
		if t.Failed() {
			t.Logf("engine output:\n%s", p.out.String())
		}
	})
	p.waitFor(t, "redirecting 4 app(s)", 40*time.Second)
	call := startApp(t, b.callExe, "call")
	call.await(t, time.Now(), other.ip, 10*time.Second)
	time.Sleep(700 * time.Millisecond)

	// atOnce starts all programs at the same moment. The blocked one makes a
	// call and asks as well; it must get no answer at all.
	atOnce := func(what, store, tool, off string) {
		t.Helper()
		began := time.Now()
		silent := startApp(t, off, "call")
		var wg sync.WaitGroup
		for _, a := range []struct{ name, exe, want string }{{"the Store app", store, both(other)}, {"the tool", tool, both(other)}} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if got := ask(t, a.exe, "who"); got != a.want {
					t.Errorf("%s: %s shows %q, want %q (%s)", what, a.name, got, a.want, other.Alias)
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got := askOnce(t, off, "who"); !strings.HasPrefix(got, "tcp error") || !strings.HasSuffix(got, "udp error no answer") {
				t.Errorf("%s: the blocked app shows %q", what, got)
			}
		}()
		wg.Wait()
		silent.stop()
		for text, n := range silent.summary(began) {
			if !strings.HasPrefix(text, "error") {
				t.Errorf("%s: the blocked app got %d answers from %s", what, n, text)
			}
		}
	}
	atOnce("before an update", store, tool, off)

	// 1. Updates, started the moment they are there. The firewall looks for new
	// versions every two seconds; the pauses let them fall anywhere in between.
	at := time.Now()
	for n := 2; n <= 5; n++ {
		time.Sleep(time.Duration(n) * 370 * time.Millisecond)
		copied := time.Now()
		store, tool, off := version(n)
		t.Logf("version %d started %d ms after its first file was written", n, time.Since(copied).Milliseconds())
		atOnce(fmt.Sprintf("version %d", n), store, tool, off)
	}
	if m := call.summary(at); len(m) != 1 || m[other.ip] == 0 {
		t.Errorf("the updates disturbed another app: %v", m)
	}
	if strings.Contains(p.out.String(), "the redirector restarted") {
		t.Error("an update restarted the redirector")
	}

	// 2. An update brings an anti-cheat. Nothing has started it yet.
	at = time.Now()
	if err := os.MkdirAll(filepath.Join(top, `Program Files (x86)\Sl [Test]\app-2.0.0`, "EasyAntiCheat"), 0o755); err != nil {
		t.Fatal(err)
	}
	tool = install(`Program Files (x86)\Sl [Test]\app-2.0.0`, "sltest-tool.exe")
	p.waitFor(t, "PROTECTED: tool is not redirected", 10*time.Second)
	t.Logf("the anti-cheat was noticed %d ms after the files were written, before the program ran", time.Since(at).Milliseconds())
	p.waitFor(t, "the redirector restarted", 30*time.Second)
	if got := ask(t, tool, "who"); got != both(def) {
		t.Errorf("the version with an anti-cheat shows %q, want the default network %q", got, both(def))
	}

	// 3. The app moves where its rule does not reach. Added again under its
	// name, it keeps its port and its rule works at once.
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(100 * time.Millisecond) { // a virus scanner may still read it
		if err := os.RemoveAll(filepath.Join(top, "WindowsApps")); err == nil {
			break
		} else if time.Now().After(end) {
			t.Fatal(err)
		}
	}
	moved := install("Moved", "sltest-store.exe")
	if got := ask(t, moved, "who"); got != both(def) {
		t.Errorf("a program that no rule covers shows %q, want the default network %q", got, both(def))
	}
	file := filepath.Join(b.home, "config.json")
	before, err := config.Load(file)
	if err != nil {
		t.Fatal(err)
	}
	run("app", "add", "store", moved, "--route", other.GUID)
	p.waitFor(t, "the redirector restarted", 30*time.Second)
	if got := ask(t, moved, "who"); got != both(other) {
		t.Errorf("added again, it shows %q, want %q", got, both(other))
	}
	after, err := config.Load(file)
	if err != nil {
		t.Fatal(err)
	}
	if a, was := after.Apps["store"], before.Apps["store"]; a.Port != was.Port || a.Match != moved || len(after.Apps) != len(before.Apps) {
		t.Errorf("the rule was %+v, is %+v", *was, *a)
	}

	// 4. Stop.
	call.stop()
	fmt.Fprintln(p.in, "quit")
	if code := p.wait(t, 40*time.Second); code != 0 {
		t.Errorf("engine exit code %d", code)
	}
	if st := redirectorState(t); st != svc.Stopped {
		t.Errorf("the redirector service is in state %d after quitting", st)
	}
	t.Logf("engine output:\n%s", p.out.String())
}
