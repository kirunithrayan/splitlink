//go:build windows && admin

// Elevated integration tests for Phase 1. They change real interface
// metrics and restore them. Run from an administrator terminal:
//
//	go test -tags admin -count=1 -v ./cmd/splitlink/
package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"splitlink/internal/netmgr"
)

type settingsSnap map[string]netmgr.Setting // "GUID/IPv4" -> setting

func takeSnap(t *testing.T) (settingsSnap, []netmgr.RouteKey, *netmgr.Snapshot) {
	t.Helper()
	s, err := netmgr.ReadFull()
	if err != nil {
		t.Fatal(err)
	}
	out := settingsSnap{}
	for _, it := range s.Ifaces {
		for _, f := range netmgr.Families {
			if fs := it.Fam(f); fs.Present {
				out[it.GUID+"/"+f.String()] = fs.Setting
			}
		}
	}
	return out, s.Defaults, s
}

func assertSameAsBefore(t *testing.T, label string, before settingsSnap, routesBefore []netmgr.RouteKey) {
	t.Helper()
	after, routesAfter, _ := takeSnap(t)
	for k, want := range before {
		got, ok := after[k]
		if !ok {
			t.Logf("%s: %s no longer present (adapter gone?)", label, k)
			continue
		}
		if !got.Same(want) || got.Auto != want.Auto {
			t.Errorf("%s: %s is %v, was %v before the test", label, k, got, want)
		}
	}
	gone, added := netmgr.DiffRoutes(routesBefore, routesAfter)
	for _, r := range gone {
		t.Errorf("%s: default route gone: %v", label, r)
	}
	for _, r := range added {
		t.Errorf("%s: default route added: %v", label, r)
	}
	// The snapshot comparison is only as good as the reader, so confirm the
	// reader against Windows' own view.
	assertReaderMatchesWindows(t, label)
	if !t.Failed() {
		t.Logf("%s: every interface setting and default route matches the snapshot", label)
	}
}

type proc struct {
	in    io.WriteCloser
	cmd   *exec.Cmd
	lines chan string
	out   strings.Builder
	done  chan error
}

func startSplitlink(t *testing.T, exe, home string, newGroup bool, args ...string) *proc {
	t.Helper()
	return startSplitlinkIn(t, exe, home, newGroup, false, args...)
}

// startSplitlinkIn optionally connects a pipe to the process's input, for
// typed commands.
func startSplitlinkIn(t *testing.T, exe, home string, newGroup, input bool, args ...string) *proc {
	t.Helper()
	cmd := exec.Command(exe, args...)
	var in io.WriteCloser
	if input {
		var err error
		if in, err = cmd.StdinPipe(); err != nil {
			t.Fatal(err)
		}
	}
	cmd.Env = append(os.Environ(), "SPLITLINK_HOME="+home)
	if newGroup {
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP}
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p := &proc{in: in, cmd: cmd, lines: make(chan string, 8192), done: make(chan error, 1)}
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			p.out.WriteString(sc.Text() + "\n")
			p.lines <- sc.Text()
		}
		close(p.lines)
		p.done <- cmd.Wait()
	}()
	return p
}

// said reports whether the program has printed substr since the last line that
// somebody waited for.
func (p *proc) said(substr string) (yes bool) {
	for len(p.lines) > 0 {
		yes = strings.Contains(<-p.lines, substr) || yes
	}
	return yes
}

func (p *proc) waitFor(t *testing.T, substr string, d time.Duration) {
	t.Helper()
	deadline := time.After(d)
	for {
		select {
		case l, ok := <-p.lines:
			if !ok {
				t.Fatalf("process exited before printing %q:\n%s", substr, p.out.String())
			}
			if strings.Contains(l, substr) {
				return
			}
		case <-deadline:
			t.Fatalf("timed out waiting for %q:\n%s", substr, p.out.String())
		}
	}
}

func (p *proc) wait(t *testing.T, d time.Duration) int {
	t.Helper()
	go func() {
		for range p.lines {
		}
	}()
	select {
	case err := <-p.done:
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode()
		}
		if err != nil {
			t.Fatal(err)
		}
		return 0
	case <-time.After(d):
		p.cmd.Process.Kill()
		t.Fatalf("process did not exit in %s:\n%s", d, p.out.String())
		return -1
	}
}

func runSplitlink(t *testing.T, exe, home string, args ...string) (string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Env = append(os.Environ(), "SPLITLINK_HOME="+home)
	b, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return string(b), code
}

// assertDefaultIs checks, while a session runs, that Windows' best route
// for an IPv4 destination uses the target and that the target holds the
// manual metric.
func assertDefaultIs(t *testing.T, label, guid string, ifIndex uint32) {
	t.Helper()
	idx, src, ok := netmgr.BestRoute(netmgr.CheckTargetV4.Addr())
	if !ok || idx != ifIndex {
		t.Errorf("%s: best IPv4 route uses if %d (ok=%v), want %d", label, idx, ok, ifIndex)
	} else {
		t.Logf("%s: best IPv4 route -> if %d, source %s", label, idx, src)
	}
	s, err := netmgr.Read()
	if err != nil {
		t.Fatal(err)
	}
	it, _ := s.Find(guid)
	if it == nil || it.V4.Setting.Auto || it.V4.Setting.Metric != 1 {
		t.Errorf("%s: target IPv4 setting is %+v, want manual metric 1", label, it)
	}
}

func persistentStoreLine(ifIndex uint32) string {
	out, err := exec.Command("powershell", "-NoProfile", "-Command",
		fmt.Sprintf("Get-NetIPInterface -InterfaceIndex %d -PolicyStore PersistentStore -ErrorAction SilentlyContinue | ForEach-Object { $m = if ($_.InterfaceMetric) { $_.InterfaceMetric } else { 'nothing stored' }; '{0}: metric {1}, ignoreDefaultRoutes {2}' -f $_.AddressFamily,$m,$_.IgnoreDefaultRoutes }", ifIndex)).CombinedOutput()
	if err != nil {
		return "query failed: " + err.Error()
	}
	return strings.Join(strings.Fields(strings.ReplaceAll(string(out), "\r\n", " | ")), " ")
}

// assertReaderMatchesWindows compares SplitLink's reading of each
// interface's "ignore default routes" flag with Get-NetIPInterface.
func assertReaderMatchesWindows(t *testing.T, label string) {
	t.Helper()
	out, err := exec.Command("powershell", "-NoProfile", "-Command",
		"Get-NetIPInterface -PolicyStore ActiveStore | ForEach-Object { '{0}|{1}|{2}' -f $_.ifIndex,$_.AddressFamily,$_.IgnoreDefaultRoutes }").Output()
	if err != nil {
		t.Fatalf("Get-NetIPInterface: %v", err)
	}
	win := map[string]bool{}
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		p := strings.Split(strings.TrimSpace(l), "|")
		if len(p) == 3 {
			win[p[0]+"|"+p[1]] = p[2] == "Enabled"
		}
	}
	_, _, s := takeSnap(t)
	checked := 0
	for _, it := range s.Ifaces {
		for _, f := range netmgr.Families {
			fs := it.Fam(f)
			want, ok := win[fmt.Sprintf("%d|%s", it.IfIndex, f)]
			if !fs.Present || !ok {
				continue
			}
			checked++
			if fs.Setting.DisableDefaultRoutes != want {
				t.Errorf("%s: %s %s: SplitLink reads ignoreDefaultRoutes=%v, Windows says %v", label, it.Alias, f, fs.Setting.DisableDefaultRoutes, want)
			}
		}
	}
	t.Logf("%s: reader agrees with Get-NetIPInterface on %d interface families", label, checked)
}

// assertIPv6Path checks where (or whether) an app's new IPv6 connection
// goes while a session runs.
func assertIPv6Path(t *testing.T, label string, tg *netmgr.Iface) {
	t.Helper()
	idx, src, ok := netmgr.BestRoute(netmgr.CheckTargetV6.Addr())
	_, _, s := takeSnap(t)
	checks := netmgr.CheckConnections(context.Background(), s)
	var v6 netmgr.ConnCheck
	for _, c := range checks {
		if c.Family == netmgr.V6 {
			v6 = c
		}
	}
	if tg.V6.HasDefault {
		if !ok || idx != tg.IfIndex || !v6.OK || v6.GUID != tg.GUID {
			t.Errorf("%s: IPv6 should use %s: best route if %d ok=%v; connection %+v", label, tg.Alias, idx, ok, v6)
		} else {
			t.Logf("%s: IPv6 uses %s (source %s)", label, tg.Alias, src)
		}
		return
	}
	if ok || v6.OK {
		t.Errorf("%s: %s has no IPv6, so IPv6 must have no route, but best route if %d ok=%v; connection %+v", label, tg.Alias, idx, ok, v6)
	} else {
		t.Logf("%s: IPv6 has no route (%s): apps fall back to IPv4 on %s", label, v6.Err, tg.Alias)
	}
}

func assertCleanOutput(t *testing.T, out string) {
	t.Helper()
	for _, bad := range []string{"WARNING", "re-applied", "ERROR", "NOT RESTORED"} {
		if strings.Contains(out, bad) {
			t.Errorf("output contains %q", bad)
		}
	}
}

func TestAdminDefaultSwitching(t *testing.T) {
	if !netmgr.IsElevated() {
		t.Skip("needs an elevated (administrator) process")
	}
	tmp := t.TempDir()
	exe := filepath.Join(tmp, "splitlink.exe")
	if out, err := exec.Command("go", "build", "-o", exe, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	home := filepath.Join(tmp, "home")

	before, routesBefore, snap := takeSnap(t)
	var targets []*netmgr.Iface
	for i := range snap.Ifaces {
		it := &snap.Ifaces[i]
		if it.Up && (it.V4.HasDefault || it.V6.HasDefault) {
			targets = append(targets, it)
		}
	}
	if len(targets) == 0 {
		t.Skip("no connected network with a default route")
	}
	for _, it := range targets {
		t.Logf("network under test: %s (%s) ifIndex %d  IPv4 %v  IPv6 %v", it.Alias, it.GUID, it.IfIndex, it.V4.Setting, it.V6.Setting)
	}
	t.Logf("before, persistent store for each: ")
	for _, it := range targets {
		t.Logf("  %s: %s", it.Alias, persistentStoreLine(it.IfIndex))
	}

	for _, tg := range targets {
		tg := tg
		t.Run("for/"+tg.Alias, func(t *testing.T) {
			p := startSplitlink(t, exe, home, false, "default", "set", tg.GUID, "--for", "8s")
			p.waitFor(t, "Default network is now", 30*time.Second)
			assertDefaultIs(t, "during --for", tg.GUID, tg.IfIndex)
			assertIPv6Path(t, "during --for", tg)
			assertReaderMatchesWindows(t, "during --for")
			for _, other := range targets {
				t.Logf("persistent store while active, %s: %s", other.Alias, persistentStoreLine(other.IfIndex))
			}
			code := p.wait(t, 40*time.Second)
			t.Logf("output:\n%s", p.out.String())
			if code != 0 || !strings.Contains(p.out.String(), "verified: every saved setting matches") {
				t.Fatalf("exit %d, restore not verified", code)
			}
			assertCleanOutput(t, p.out.String())
			assertReaderMatchesWindows(t, "after --for")
			assertSameAsBefore(t, "after --for", before, routesBefore)
		})

		t.Run("ctrl-break/"+tg.Alias, func(t *testing.T) {
			p := startSplitlink(t, exe, home, true, "default", "set", tg.GUID)
			p.waitFor(t, "Press Ctrl+C", 30*time.Second)
			assertDefaultIs(t, "during ctrl-break run", tg.GUID, tg.IfIndex)
			if err := windows.GenerateConsoleCtrlEvent(windows.CTRL_BREAK_EVENT, uint32(p.cmd.Process.Pid)); err != nil {
				t.Fatalf("GenerateConsoleCtrlEvent: %v", err)
			}
			code := p.wait(t, 30*time.Second)
			t.Logf("output:\n%s", p.out.String())
			if code != 0 || !strings.Contains(p.out.String(), "Received interrupt") {
				t.Fatalf("exit %d; expected a clean interrupt and restore", code)
			}
			assertCleanOutput(t, p.out.String())
			assertSameAsBefore(t, "after Ctrl+Break", before, routesBefore)
		})

		t.Run("crash-then-restore/"+tg.Alias, func(t *testing.T) {
			p := startSplitlink(t, exe, home, false, "default", "set", tg.GUID)
			p.waitFor(t, "Press Ctrl+C", 30*time.Second)
			if err := p.cmd.Process.Kill(); err != nil { // TerminateProcess: no cleanup runs
				t.Fatal(err)
			}
			p.wait(t, 10*time.Second)

			mid, _, _ := takeSnap(t)
			changed := 0
			for k, v := range before {
				if m, ok := mid[k]; ok && !m.Same(v) {
					changed++
				}
			}
			t.Logf("after the kill, %d interface setting(s) still differ from the original (this is what recovery must fix)", changed)
			if s, _ := netmgr.ReadSession(filepath.Join(home, "state")); s == nil {
				t.Fatal("session file missing after crash")
			}
			out, _ := runSplitlink(t, exe, home, "status")
			if !strings.Contains(out, "did not stop cleanly") {
				t.Errorf("status should report the crashed session:\n%s", out)
			}
			out, code := runSplitlink(t, exe, home, "restore")
			t.Logf("restore output:\n%s", out)
			if code != 0 {
				t.Fatalf("restore exit %d", code)
			}
			assertSameAsBefore(t, "after crash + restore", before, routesBefore)
		})
	}

	// Move the default between every pair of networks during one session,
	// then restore: the end state must equal the original exactly.
	if len(targets) >= 2 {
		t.Run("retarget", func(t *testing.T) {
			a, b := targets[0], targets[1]
			p := startSplitlinkIn(t, exe, home, true, true, "default", "set", a.GUID)
			p.waitFor(t, "Press Ctrl+C", 30*time.Second)
			assertDefaultIs(t, "first default", a.GUID, a.IfIndex)
			for i, tg := range []*netmgr.Iface{b, a, b} {
				fmt.Fprintf(p.in, "set %s\n", tg.GUID)
				p.waitFor(t, "Default network is now", 30*time.Second)
				assertDefaultIs(t, fmt.Sprintf("after move %d to %s", i+1, tg.Alias), tg.GUID, tg.IfIndex)
				assertIPv6Path(t, fmt.Sprintf("after move %d", i+1), tg)
				assertReaderMatchesWindows(t, fmt.Sprintf("after move %d", i+1))
			}
			fmt.Fprintln(p.in, "set NoSuchNetwork")
			p.waitFor(t, "no network called", 10*time.Second)
			assertDefaultIs(t, "after a bad set (kept)", b.GUID, b.IfIndex)
			fmt.Fprintln(p.in, "stop")
			code := p.wait(t, 40*time.Second)
			t.Logf("output:\n%s", p.out.String())
			if code != 0 || !strings.Contains(p.out.String(), "verified: every saved setting matches") {
				t.Fatalf("exit %d, restore not verified", code)
			}
			assertCleanOutput(t, p.out.String())
			assertSameAsBefore(t, "after retarget + stop", before, routesBefore)
		})
	}

	t.Run("second-instance-refused", func(t *testing.T) {
		tg := targets[0]
		p := startSplitlink(t, exe, home, true, "default", "set", tg.GUID)
		p.waitFor(t, "Press Ctrl+C", 30*time.Second)
		out, code := runSplitlink(t, exe, home, "default", "set", tg.GUID, "--for", "2s")
		if code == 0 || !strings.Contains(out, "another SplitLink process is running") {
			t.Errorf("second instance: exit %d\n%s", code, out)
		}
		windows.GenerateConsoleCtrlEvent(windows.CTRL_BREAK_EVENT, uint32(p.cmd.Process.Pid))
		if c := p.wait(t, 30*time.Second); c != 0 {
			t.Errorf("first instance exit %d:\n%s", c, p.out.String())
		}
		assertSameAsBefore(t, "after second-instance test", before, routesBefore)
	})

	t.Logf("after, persistent store for each:")
	for _, it := range targets {
		t.Logf("  %s: %s", it.Alias, persistentStoreLine(it.IfIndex))
	}
}
