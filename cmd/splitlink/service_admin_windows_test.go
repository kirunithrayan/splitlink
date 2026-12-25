//go:build windows && admin

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"splitlink/internal/api"
	"splitlink/internal/config"
	"splitlink/internal/netmgr"
	"splitlink/internal/pipe"
	"splitlink/internal/service"
	"splitlink/internal/winpolicy"
)

// asUser runs a command line in cmd.exe without administrator rights, as
// the desktop of the signed-in user does.
func asUser(t *testing.T, line string) (string, int) {
	t.Helper()
	var shell uint32
	hwnd, _, _ := windows.NewLazySystemDLL("user32.dll").NewProc("GetShellWindow").Call()
	if _, err := windows.GetWindowThreadProcessId(windows.HWND(hwnd), &shell); err != nil || shell == 0 {
		t.Fatalf("no desktop to take a normal user's rights from: %v", err)
	}
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, shell)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(p)
	var from, token windows.Token
	if err := windows.OpenProcessToken(p, windows.TOKEN_DUPLICATE, &from); err != nil {
		t.Fatal(err)
	}
	defer from.Close()
	const rights = windows.TOKEN_QUERY | windows.TOKEN_ASSIGN_PRIMARY | windows.TOKEN_DUPLICATE | windows.TOKEN_ADJUST_DEFAULT | windows.TOKEN_ADJUST_SESSIONID
	if err := windows.DuplicateTokenEx(from, rights, nil, windows.SecurityImpersonation, windows.TokenPrimary, &token); err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	if token.IsElevated() {
		t.Fatal("the desktop itself runs with administrator rights, so this proves nothing")
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "out.txt")
	var env []uint16
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(kv), "SPLITLINK_") {
			env = append(env, windows.StringToUTF16(kv)...)
		}
	}
	env = append(append(env, windows.StringToUTF16("SPLITLINK_INSTANCE="+testInstance.Name)...), 0)
	cmd := windows.StringToUTF16(fmt.Sprintf(`cmd.exe /d /s /c "(%s) > "%s" 2>&1"`, line, out))
	si := windows.StartupInfo{Flags: windows.STARTF_USESHOWWINDOW}
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	ok, _, err := windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateProcessWithTokenW").Call(uintptr(token), 0, 0,
		uintptr(unsafe.Pointer(&cmd[0])), windows.CREATE_UNICODE_ENVIRONMENT|windows.CREATE_NO_WINDOW, uintptr(unsafe.Pointer(&env[0])),
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(dir))), uintptr(unsafe.Pointer(&si)), uintptr(unsafe.Pointer(&pi)))
	if ok == 0 {
		t.Fatalf("starting %s as a normal user: %v", line, err)
	}
	defer windows.CloseHandle(pi.Process)
	windows.CloseHandle(pi.Thread)
	if s, _ := windows.WaitForSingleObject(pi.Process, 60000); s != windows.WAIT_OBJECT_0 {
		windows.TerminateProcess(pi.Process, 1)
		t.Fatalf("%s did not end within a minute", line)
	}
	var code uint32
	windows.GetExitCodeProcess(pi.Process, &code)
	b, _ := os.ReadFile(out)
	return string(b), int(code)
}

var testInstance = service.Instance{Name: "SplitLinkTest"}

// TestAdminService installs the service under a name of its own and uses it
// as a person without administrator rights would: rules, live switches, the
// default network, stopping and starting. It kills the redirector and the
// service while a call goes on, and checks that nothing goes over the wrong
// network and that uninstalling leaves nothing behind.
func TestAdminService(t *testing.T) {
	b := newBed(t)
	if service.Main.Running() != 0 {
		t.Skip("stop the installed SplitLink service first")
	}
	startControl(t, b.def, b.other)
	def, other := b.def, b.other
	before, routes, _ := takeSnap(t)
	i := testInstance
	admin := func(args ...string) (string, int) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, b.exe, args...)
		for _, kv := range os.Environ() {
			if !strings.HasPrefix(strings.ToUpper(kv), "SPLITLINK_") {
				cmd.Env = append(cmd.Env, kv)
			}
		}
		cmd.Env = append(cmd.Env, "SPLITLINK_INSTANCE="+i.Name)
		out, err := cmd.CombinedOutput()
		var ee *exec.ExitError
		if err != nil && !errors.As(err, &ee) {
			t.Fatal(err)
		}
		return string(out), cmd.ProcessState.ExitCode()
	}
	tryUser := func(args ...string) (string, int) {
		t.Helper()
		line := syscall.EscapeArg(b.exe)
		for _, a := range args {
			line += " " + syscall.EscapeArg(a)
		}
		return asUser(t, line)
	}
	user := func(args ...string) string {
		t.Helper()
		out, code := tryUser(args...)
		if code != 0 {
			t.Fatalf("splitlink %v: exit %d\n%s", args, code, out)
		}
		return out
	}
	t.Cleanup(func() {
		if t.Failed() {
			log, _ := os.ReadFile(i.LogFile())
			t.Logf("service log:\n%s", log)
		}
		if out, code := admin("service", "uninstall", "--delete-rules"); code != 0 {
			t.Errorf("clean-up: %s", out)
		}
	})
	who := func(what, exe string, n network) {
		t.Helper()
		if got := ask(t, exe, "who"); got != both(n) {
			t.Errorf("%s: shows %q, want %q (%s)", what, got, both(n), n.Alias)
		}
	}

	// 1. Install, with a rule from before.
	home := filepath.Join(filepath.Dir(b.exe), "data")
	if out, code := runSplitlink(t, b.exe, home, "app", "add", "call", b.callExe, "--route", other.GUID); code != 0 {
		t.Fatal(out)
	}
	// A record of `setup` whose original value is today's: undoing it when
	// uninstalling then really runs, without changing this PC.
	policy, err := winpolicy.ReadMinimize()
	if err != nil {
		t.Fatal(err)
	}
	if err := (&winpolicy.Changes{WCMMinimizeConnections: &winpolicy.Record{Original: policy, SavedAt: time.Now()}}).Save(home); err != nil {
		t.Fatal(err)
	}
	if out, code := tryUser("service", "install"); code == 0 || i.Installed() {
		t.Fatalf("a normal user could install the service: %s", out)
	}
	at := time.Now()
	out, code := admin("service", "install")
	if code != 0 {
		t.Fatalf("install: %s", out)
	}
	t.Logf("installed and running after %d ms:\n%s", time.Since(at).Milliseconds(), out)
	call := startApp(t, b.callExe, "call")
	first := call.await(t, at, other.ip, 20*time.Second)
	t.Logf("the call is on %s %d ms after the installation began", other.Alias, first.at.Sub(at).Milliseconds())
	time.Sleep(700 * time.Millisecond)
	steady := time.Now()
	who("managed app", b.callExe, other)
	who("app without a rule", b.freeExe, def)
	out = user("status")
	if !strings.Contains(out, "call") || strings.Contains(out, "NOT ROUTING") {
		t.Errorf("status as a normal user:\n%s", out)
	}
	t.Logf("status as a normal user:\n%s", out)
	undisturbed := func(what string, since time.Time) {
		t.Helper()
		if m := call.summary(since); len(m) != 1 || m[other.ip] == 0 {
			t.Errorf("%s: the call was disturbed: %v", what, m)
		}
	}
	// notElsewhere is the promise that matters most.
	notElsewhere := func(what string, since time.Time, allowed int) {
		t.Helper()
		call.await(t, time.Now(), other.ip, 20*time.Second)
		m := call.summary(since)
		t.Logf("%s: the call's longest silence was %d ms, what it saw: %v", what, call.silence(since).Milliseconds(), m)
		if m[def.ip] > allowed {
			t.Errorf("%s: %d answers came over the default network", what, m[def.ip])
		}
	}

	// 2. What a normal user may and may not do.
	if out, code := tryUser("service", "stop"); code == 0 || i.Running() == 0 {
		t.Errorf("a normal user could stop the service: %s", out)
	}
	for what, line := range map[string]string{
		"replace the program":           fmt.Sprintf(`copy /y "%s" "%s"`, b.freeExe, i.Exe()),
		"write to the program's folder": fmt.Sprintf(`echo x> "%s\x.dll"`, i.ProgramDir()),
		"write to the state folder":     fmt.Sprintf(`echo x> "%s\session.json"`, i.StateDir()),
		"add a file next to the rules":  fmt.Sprintf(`echo x> "%s\x.json"`, filepath.Dir(i.RulesFile())),
		"delete the rules file":         fmt.Sprintf(`del "%s" & if not exist "%s" (exit 0) else (exit 1)`, i.RulesFile(), i.RulesFile()),
		"delete the log":                fmt.Sprintf(`del "%s" & if not exist "%s" (exit 0) else (exit 1)`, i.LogFile(), i.LogFile()),
	} {
		if out, code := asUser(t, line); code == 0 {
			t.Errorf("a normal user can %s: %s", what, out)
		}
	}
	undisturbed("looking around", steady)

	// 3. Add an app, as a normal user.
	at = time.Now()
	out = user("app", "add", "web", b.webExe, "--route", other.GUID)
	t.Logf("app add took %d ms: %s", time.Since(at).Milliseconds(), out)
	notElsewhere("app added", at, 0)
	who("added app", b.webExe, other)

	// 4. Live switch: only this app moves.
	web := startApp(t, b.webExe, "web")
	web.await(t, at, other.ip+" new", 10*time.Second)
	at = time.Now()
	out = user("switch", "web", "default")
	first = web.await(t, at, def.ip+" new", 10*time.Second)
	t.Logf("switched after %d ms, with starting the command: %s", first.at.Sub(at).Milliseconds(), out)
	undisturbed("switch", at)

	// 5. A hand-edited rules file, saved without administrator rights.
	c, err := config.Load(i.RulesFile())
	if err != nil {
		t.Fatal(err)
	}
	c.Apps["web"].Route = other.Alias
	mine := filepath.Join(t.TempDir(), "mine.json")
	if err := c.Save(mine); err != nil {
		t.Fatal(err)
	}
	at = time.Now()
	if out, code := asUser(t, fmt.Sprintf(`type "%s"> "%s"`, mine, i.RulesFile())); code != 0 {
		t.Errorf("the user cannot save the rules file: %s", out)
	}
	web.await(t, at, other.ip+" new", 10*time.Second)
	undisturbed("rules file edited", at)
	web.stop()

	// 6. The redirector dies.
	at = time.Now()
	if out, err := exec.Command("taskkill", "/F", "/IM", "ProxiFyre.exe").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	time.Sleep(300 * time.Millisecond)
	notElsewhere("redirector killed", at, 5)

	// 7. The default network, chosen by a normal user.
	otherIdx, defIdx := other.IfIndex, def.IfIndex
	at = time.Now()
	t.Log(user("default", "set", other.GUID))
	if idx, _, _ := netmgr.BestRoute(netmgr.CheckTargetV4.Addr()); idx != otherIdx {
		t.Errorf("the default route uses interface %d, want %d", idx, otherIdx)
	}
	who("app without a rule, default changed", b.freeExe, other)
	undisturbed("default network changed", at)

	// 8. The service is killed. Windows starts it again and it cleans up.
	pid := i.Running()
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		t.Fatal(err)
	}
	user("app", "route", "call", other.GUID, "--on-down", "block")
	user("default", "set", def.GUID)
	at = time.Now()
	if err := windows.TerminateProcess(h, 1); err != nil {
		t.Fatal(err)
	}
	windows.CloseHandle(h)
	for i.Running() == 0 || i.Running() == pid {
		if time.Since(at) > 30*time.Second {
			t.Fatal("Windows did not start the service again")
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("service killed: running again after %d ms", time.Since(at).Milliseconds())
	// The call can be back for a moment before that, through the redirector
	// that the killed service left running and the new one restarts.
	for routed := false; !routed; time.Sleep(50 * time.Millisecond) {
		r, err := i.Call(context.Background(), api.Request{Cmd: api.CmdStatus})
		if routed = err == nil && !r.Status.Held; routed {
			for _, a := range r.Status.Apps {
				routed = routed && a.Now != ""
			}
		}
		if !routed && time.Since(at) > 40*time.Second {
			t.Fatalf("the service does not route again: %+v, %v", r, err)
		}
	}
	t.Logf("service killed: routing again after %d ms", time.Since(at).Milliseconds())
	notElsewhere("service killed", at, 0)
	who("managed app after the crash", b.callExe, other)
	if out := user("status"); !strings.Contains(out, "chosen by you: "+def.Alias) {
		t.Errorf("the chosen default network was forgotten:\n%s", out)
	}
	if out := user("log"); !strings.Contains(out, "did not stop properly") {
		t.Errorf("the log does not mention the crash:\n%s", out)
	}

	// 9. Stop and start routing.
	t.Log(user("stop"))
	if idx, _, _ := netmgr.BestRoute(netmgr.CheckTargetV4.Addr()); idx != defIdx {
		t.Errorf("after stop the default route uses interface %d, want %d", idx, defIdx)
	}
	assertSameAsBefore(t, "after splitlink stop", before, routes)
	if st := redirectorState(t); st != svc.Stopped {
		t.Errorf("after stop the redirector is in state %d", st)
	}
	who("managed app, routing stopped", b.callExe, def)
	at = time.Now()
	t.Log(user("start"))
	call.await(t, at, other.ip, 20*time.Second)
	who("managed app, started again", b.callExe, other)

	// Installing again updates the program and keeps the rules.
	old, saved := i.Running(), user("rules", "export", filepath.Join(t.TempDir(), "saved.json"))
	at = time.Now()
	if out, code := admin("service", "install"); code != 0 || i.Running() == 0 || i.Running() == old {
		t.Fatalf("installing over it: exit %d, process %d, before %d\n%s", code, i.Running(), old, out)
	}
	call.await(t, time.Now(), other.ip, 20*time.Second)
	t.Logf("updated: the call is back on %s %d ms after the command", other.Alias, time.Since(at).Milliseconds())
	if now, _ := config.Load(i.RulesFile()); now == nil || len(now.Apps) != 2 || !strings.Contains(saved, "Wrote 2 rule(s)") {
		t.Errorf("the update lost rules: %+v, before: %s", now, saved)
	}
	if out := user("status"); !strings.Contains(out, "chosen by you: "+def.Alias) {
		t.Errorf("the update forgot the default network:\n%s", out)
	}

	// 10. Only this user can use the pipe, and the service knows no other
	// commands.
	if _, err := i.Call(context.Background(), api.Request{Cmd: "run"}); err == nil {
		t.Error("an unknown command was carried out")
	}
	if b, err := pipe.Call(context.Background(), i.Name, i.Running(), []byte(`{"cmd":"run","app":"calc.exe"}`), api.MaxLine); err != nil || !strings.Contains(string(b), api.CodeBadRequest) {
		t.Errorf("an unknown command got %s, %v", b, err)
	}

	// 11. Uninstall: everything is back and only the rules stay.
	call.stop()
	log, _ := os.ReadFile(i.LogFile())
	t.Logf("service log:\n%s", log)
	at = time.Now()
	out, code = admin("service", "uninstall")
	t.Logf("uninstall took %d ms: %s", time.Since(at).Milliseconds(), out)
	if code != 0 || i.Installed() {
		t.Fatalf("uninstall: exit %d", code)
	}
	assertSameAsBefore(t, "after uninstalling", before, routes)
	if now, err := winpolicy.ReadMinimize(); err != nil || now != policy || !strings.Contains(out, "Undid what `splitlink setup` changed") {
		t.Errorf("setup was not undone: the policy is %+v, was %+v (%v)", now, policy, err)
	}
	for _, p := range []string{i.ProgramDir(), i.StateDir(), filepath.Dir(i.LogFile()), filepath.Join(i.DataDir(), winpolicy.ChangesFile), filepath.Join(os.Getenv("ProgramFiles"), "ProxiFyre", "app-config.json")} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s was left behind (%v)", p, err)
		}
	}
	if _, err := os.Stat(i.RulesFile()); err != nil {
		t.Errorf("the rules are gone: %v", err)
	}
	if st := redirectorState(t); st != svc.Stopped {
		t.Errorf("the redirector is in state %d", st)
	}
	who("managed app, uninstalled", b.callExe, def)
	if out, code := admin("service", "uninstall", "--delete-rules"); code != 0 {
		t.Error(out)
	}
	if _, err := os.Stat(i.DataDir()); !os.IsNotExist(err) {
		t.Errorf("%s was left behind (%v)", i.DataDir(), err)
	}
}
