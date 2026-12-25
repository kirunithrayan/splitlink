//go:build windows && admin

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"splitlink/internal/api"
	"splitlink/internal/brand"
	"splitlink/internal/netmgr"
	"splitlink/internal/protect"
	"splitlink/internal/service"
	"splitlink/internal/setup"
	"splitlink/internal/winpolicy"
)

// mingled reports whether Windows shows this process a private copy of
// AppData, as it does to programs that a packaged app started.
func mingled(local string) bool {
	probe := filepath.Join(local, "SplitLinkTestProbe")
	f, err := os.Create(probe)
	if err != nil {
		return true
	}
	defer os.Remove(probe)
	defer f.Close()
	var name [1024]uint16
	n, err := windows.GetFinalPathNameByHandle(windows.Handle(f.Fd()), &name[0], uint32(len(name)), 0)
	return err != nil || strings.Contains(windows.UTF16ToString(name[:n]), `\Packages\`)
}

// TestAdminSetup installs bin\SplitLink-Setup.exe under a name of its own,
// opens the app, installs over it, and removes it with the command Windows
// has for that. Nothing may stay behind. Build with tools/build first.
func TestAdminSetup(t *testing.T) {
	if !netmgr.IsElevated() {
		t.Skip("needs an elevated (administrator) process")
	}
	i := testInstance
	if service.Main.Running() != 0 || i.Installed() {
		t.Skip("stop the installed SplitLink service first")
	}
	file, err := filepath.Abs(filepath.Join("..", "..", "bin", "SplitLink-Setup.exe"))
	if err != nil {
		t.Fatal(err)
	}
	// Alone in a folder, as after a download: next to splitlink.exe setup
	// takes over the rules it finds there.
	alone := filepath.Join(t.TempDir(), "SplitLink-Setup.exe")
	if b, err := os.ReadFile(file); err != nil {
		t.Fatalf("build it first with: go run ./tools/build (%v)", err)
	} else if err := os.WriteFile(alone, b, 0o755); err != nil {
		t.Fatal(err)
	}
	sid, _, err := service.SessionUser()
	if err != nil {
		t.Fatal(err)
	}
	before, routes, _ := takeSnap(t)
	run := func(program string, args ...string) (string, int) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		out, err := exec.CommandContext(ctx, program, args...).CombinedOutput()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return string(out), ee.ExitCode()
		}
		if err != nil {
			t.Fatal(err)
		}
		return string(out), 0
	}
	key := `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\` + i.Name
	entry := func(name string) string {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, key, registry.QUERY_VALUE)
		if err != nil {
			return ""
		}
		defer k.Close()
		v, _, _ := k.GetStringValue(name)
		return v
	}
	programs, err := windows.KnownFolderPath(windows.FOLDERID_CommonPrograms, 0)
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(programs, i.Name+".lnk")
	app := filepath.Join(i.ProgramDir(), setup.App)
	windowsOf := func() (pids []uint32) {
		all, err := protect.Processes(func(n string) bool { return strings.EqualFold(n, setup.App) })
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range all {
			if strings.EqualFold(p.Path, app) {
				pids = append(pids, p.PID)
			}
		}
		return pids
	}
	awaitApp := func(not uint32) uint32 {
		t.Helper()
		for range 100 {
			if p := windowsOf(); len(p) == 1 && p[0] != not {
				return p[0]
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("the app did not open: %v, before %d", windowsOf(), not)
		return 0
	}
	// What the app and Windows keep for the person who uses it.
	local, _ := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	roaming, _ := windows.KnownFolderPath(windows.FOLDERID_RoamingAppData, 0)
	mine := func() (left []string) {
		for _, p := range []string{`Software\Classes\AppUserModelId\` + i.Name, `Software\` + i.Name, `Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\` + i.Name} {
			if k, err := registry.OpenKey(registry.USERS, sid+`\`+p, registry.QUERY_VALUE); err == nil {
				k.Close()
				left = append(left, p)
			}
		}
		if k, err := registry.OpenKey(registry.USERS, sid+`\Software\Classes\CLSID`, registry.ENUMERATE_SUB_KEYS); err == nil {
			ids, _ := k.ReadSubKeyNames(-1)
			for _, id := range ids {
				if s, err := registry.OpenKey(k, id+`\LocalServer32`, registry.QUERY_VALUE); err == nil {
					if v, _, _ := s.GetStringValue(""); strings.Contains(strings.ToLower(v), strings.ToLower(app)) {
						left = append(left, "CLSID "+id)
					}
					s.Close()
				}
			}
			k.Close()
		}
		for _, p := range []string{filepath.Join(local, i.Name), filepath.Join(roaming, i.Name)} {
			if _, err := os.Stat(p); err == nil {
				left = append(left, p)
			}
		}
		icons, _ := filepath.Glob(filepath.Join(local, "Temp", i.Name+"{*}.png"))
		return append(left, icons...)
	}
	if strings.Contains(roaming+local, `\Packages\`) || mingled(local) {
		t.Skip("start this through explorer.exe: the program that started it gives it a private AppData")
	}
	if l := mine(); len(l) > 0 {
		t.Fatalf("left by an earlier test: %v", l)
	}
	t.Cleanup(func() {
		if t.Failed() {
			log, _ := os.ReadFile(i.LogFile())
			t.Logf("service log:\n%s", log)
		}
		if i.Installed() {
			if err := setup.Uninstall(i, true, t.Logf); err != nil {
				t.Errorf("clean-up: %v", err)
			}
		}
		if err := os.RemoveAll(i.DataDir()); err != nil {
			t.Error(err)
		}
	})

	// Windows' policy as on a PC that never had SplitLink. The time without
	// SplitLink's value is a few seconds in all.
	policy, err := winpolicy.ReadMinimize()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := winpolicy.RestoreMinimize(policy); err != nil {
			t.Error(err)
		}
		if now, err := winpolicy.ReadMinimize(); err != nil || now != policy {
			t.Errorf("the policy is %+v after the test, was %+v (%v)", now, policy, err)
		}
	})

	// 1. A folder of somebody else's is in the way: nothing is installed,
	// and the folder keeps what is in it.
	if err := os.RemoveAll(i.DataDir()); err != nil { // from an earlier test
		t.Fatal(err)
	}
	theirs := filepath.Join(i.DataDir(), "state", "theirs.txt")
	if out, code := asUser(t, `mkdir "`+filepath.Dir(theirs)+`" && echo x> "`+theirs+`"`); code != 0 {
		t.Fatalf("a normal user cannot make the folder: %s", out)
	}
	out, code := run(alone, "--quiet", "--instance", i.Name)
	if _, err := os.Stat(theirs); err != nil || code != 1 || i.Installed() || entry("DisplayName") != "" {
		t.Errorf("setup with a foreign folder: exit %d, installed %v, their file: %v\n%s", code, i.Installed(), err, out)
	}
	for _, p := range []string{i.ProgramDir(), link} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("the failed setup left %s", p)
		}
	}
	if err := os.RemoveAll(i.DataDir()); err != nil { // made by this test
		t.Fatal(err)
	}

	// 2. A first installation.
	if err := winpolicy.RestoreMinimize(winpolicy.MinimizeState{}); err != nil {
		t.Fatal(err)
	}
	at := time.Now()
	out, code = run(alone, "--quiet", "--keep-both", "--instance", i.Name)
	if code != 0 {
		t.Fatalf("setup: exit %d\n%s", code, out)
	}
	t.Logf("installed in %d ms:\n%s", time.Since(at).Milliseconds(), out)
	if now, _ := winpolicy.ReadMinimize(); !now.ValueExists || now.Value != winpolicy.AllowSimultaneous {
		t.Errorf("--keep-both left the policy at %+v", now)
	}
	if i.Running() == 0 || setup.Installed(i) != brand.Version || entry("InstallLocation") != i.ProgramDir() {
		t.Errorf("service %d, version %q, folder %q", i.Running(), setup.Installed(i), entry("InstallLocation"))
	}
	for _, p := range []string{link, app, i.Exe(), filepath.Join(i.ProgramDir(), setup.Remover), filepath.Join(i.ProgramDir(), setup.Licences)} {
		if _, err := os.Stat(p); err != nil {
			t.Error(err)
		}
	}
	if len(windowsOf()) != 0 {
		t.Error("a quiet setup opened the app")
	}
	if out, code := run(i.Exe(), "--instance", i.Name, "service", "uninstall"); code == 0 || !strings.Contains(out, setup.Remover) || !i.Installed() {
		t.Errorf("`service uninstall` took half of it away: %s", out)
	}

	// 3. The app runs with the user's own rights, from the Start menu too.
	if err := setup.OpenApp(i, true); err != nil {
		t.Fatal(err)
	}
	pid := awaitApp(0)
	if h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid); err != nil {
		t.Error(err)
	} else {
		var token windows.Token
		if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &token); err != nil {
			t.Error(err)
		} else {
			if token.IsElevated() {
				t.Error("the app runs with administrator rights")
			}
			token.Close()
		}
		windows.CloseHandle(h)
	}
	for end := time.Now().Add(15 * time.Second); len(mine()) < 3 && time.Now().Before(end); {
		time.Sleep(200 * time.Millisecond)
	}
	t.Logf("the app made: %v", mine())

	// 4. Settings of the user's, and a changed default network.
	ask := func(q api.Request) *api.Response {
		t.Helper()
		r, err := i.Call(context.Background(), q)
		if err != nil {
			t.Fatalf("%s: %v", q.Cmd, err)
		}
		return r
	}
	defIdx, _, _ := netmgr.BestRoute(netmgr.CheckTargetV4.Addr())
	other, otherName := "", ""
	for _, n := range ask(api.Request{Cmd: api.CmdStatus}).Status.Networks {
		if n.Connected && !n.Default && other == "" {
			other, otherName = n.GUID, n.Name
		}
	}
	// chosen waits until the other network is the default one again: the
	// service puts it back while it starts.
	chosen := func(what string) {
		t.Helper()
		if other == "" {
			return
		}
		at := time.Now()
		for {
			idx, _, _ := netmgr.BestRoute(netmgr.CheckTargetV4.Addr())
			d := ask(api.Request{Cmd: api.CmdStatus}).Status.Default
			if d.Chosen == otherName && d.IPv4 == otherName && idx != defIdx {
				t.Logf("%s: %s is the default network, %d ms later", what, otherName, time.Since(at).Milliseconds())
				return
			}
			if time.Since(at) > 10*time.Second {
				t.Errorf("%s: the default network is %+v, want %s", what, d, otherName)
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	if other == "" {
		t.Log("only one network is connected, so the default is not changed in this run")
	} else {
		ask(api.Request{Cmd: api.CmdSetDefault, Network: other})
		chosen("chosen by the user")
	}

	// 5. An update: the app closes and comes back, the choice stays.
	old := i.Running()
	at = time.Now()
	if out, code = run(alone, "--quiet", "--instance", i.Name); code != 0 || i.Running() == 0 || i.Running() == old {
		t.Fatalf("update: exit %d, process %d, before %d\n%s", code, i.Running(), old, out)
	}
	pid = awaitApp(pid)
	t.Logf("updated in %d ms, with the app back:\n%s", time.Since(at).Milliseconds(), out)
	chosen("after the update")

	// 6. Uninstall as Windows does, first keeping the rules.
	remove := func(more ...string) string {
		t.Helper()
		words, err := windows.DecomposeCommandLine(entry("QuietUninstallString"))
		if err != nil || len(words) < 2 {
			t.Fatalf("Windows' command is %q: %v", entry("QuietUninstallString"), err)
		}
		at := time.Now()
		out, code := run(words[0], append(words[1:], more...)...)
		if code != 0 {
			t.Fatalf("uninstall: exit %d\n%s", code, out)
		}
		t.Logf("removed in %d ms:\n%s", time.Since(at).Milliseconds(), out)
		if len(windowsOf()) != 0 || i.Installed() || entry("DisplayName") != "" {
			t.Errorf("after uninstalling: app %v, service %v, entry %q", windowsOf(), i.Installed(), entry("DisplayName"))
		}
		for _, p := range []string{i.ProgramDir(), link, i.StateDir(), filepath.Dir(i.LogFile())} {
			if _, err := os.Stat(p); !os.IsNotExist(err) {
				t.Errorf("%s was left behind (%v)", p, err)
			}
		}
		assertSameAsBefore(t, "after uninstalling", before, routes)
		return out
	}
	settings := filepath.Join(roaming, i.Name)
	_, hadSettings := os.Stat(settings)
	remove()
	for _, l := range mine() {
		if l != settings {
			t.Errorf("%s was left behind", l)
		}
	}
	if _, err := os.Stat(settings); hadSettings == nil && err != nil {
		t.Errorf("the app's settings are gone: %v", err)
	}
	if _, err := os.Stat(i.RulesFile()); other != "" && err != nil {
		t.Errorf("the rules are gone: %v", err)
	}
	if now, err := winpolicy.ReadMinimize(); err != nil || now.ValueExists {
		t.Errorf("the policy is %+v after uninstalling (%v)", now, err)
	}
	if err := winpolicy.RestoreMinimize(policy); err != nil {
		t.Fatal(err)
	}

	// 7. Again, with everything deleted. The rules come back first.
	if out, code = run(alone, "--quiet", "--instance", i.Name); code != 0 {
		t.Fatalf("second setup: exit %d\n%s", code, out)
	}
	chosen("installed again with the kept rules")
	remove("--delete-rules")
	for _, l := range append(mine(), i.DataDir()) {
		if _, err := os.Stat(l); err == nil || !strings.Contains(l, `:\`) {
			t.Errorf("%s was left behind", l)
		}
	}
}
