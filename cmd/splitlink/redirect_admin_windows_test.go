//go:build windows && admin

package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"splitlink/internal/engine"
	"splitlink/internal/ifbind"
	"splitlink/internal/netinfo"
	"splitlink/internal/netmgr"
	"splitlink/internal/protect"
	"splitlink/internal/redirect"
)

type said struct {
	at   time.Time
	text string
}

// testApp is a running copy of testdata/client.
type testApp struct {
	in  io.Closer
	cmd *exec.Cmd
	mu  sync.Mutex
	log []said
}

func startApp(t *testing.T, exe string, args ...string) *testApp {
	t.Helper()
	a := &testApp{cmd: exec.Command(exe, args...)}
	in, _ := a.cmd.StdinPipe()
	out, _ := a.cmd.StdoutPipe()
	a.in = in
	if err := a.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			ns, text, _ := strings.Cut(sc.Text(), " ")
			n, _ := strconv.ParseInt(ns, 10, 64)
			a.mu.Lock()
			a.log = append(a.log, said{time.Unix(0, n), text})
			a.mu.Unlock()
		}
	}()
	t.Cleanup(a.stop)
	return a
}

func (a *testApp) stop() {
	a.in.Close()
	a.cmd.Wait()
}

func (a *testApp) since(t time.Time) []said {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i, s := range a.log {
		if s.at.After(t) {
			return append([]said(nil), a.log[i:]...)
		}
	}
	return nil
}

// await waits for a line after start that begins with prefix.
func (a *testApp) await(t *testing.T, start time.Time, prefix string, d time.Duration) said {
	t.Helper()
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		for _, s := range a.since(start) {
			if strings.HasPrefix(s.text, prefix) {
				return s
			}
		}
	}
	got := a.since(start)
	if len(got) > 8 {
		got = got[len(got)-8:]
	}
	t.Fatalf("no line starting with %q within %s; last: %v", prefix, d, got)
	return said{}
}

// summary counts the distinct lines after start.
func (a *testApp) summary(start time.Time) map[string]int {
	m := map[string]int{}
	for _, s := range a.since(start) {
		m[s.text]++
	}
	return m
}

// silence is the longest time without a good answer after start.
func (a *testApp) silence(start time.Time) time.Duration {
	last, longest := start, time.Duration(0)
	for _, s := range a.since(start) {
		if strings.HasPrefix(s.text, "error") {
			continue
		}
		longest = max(longest, s.at.Sub(last))
		last = s.at
	}
	return longest
}

// ask runs the client and returns its lines without the times. The phone's
// network sometimes stalls for seconds, so a request that got no answer at
// all is made once more; an answer over the wrong network never is. Over UDP
// that needs a proof: the network must not have answered the test itself either.
func ask(t *testing.T, exe string, args ...string) string {
	t.Helper()
	got := askOnce(t, exe, args...)
	if strings.Contains(got, "Client.Timeout exceeded") {
		t.Logf("%s %v got no answer, asking again: %s", filepath.Base(exe), args, got)
		got = askOnce(t, exe, args...)
	}
	for range 3 {
		why, silent := direct.silent(got)
		if why != "" {
			t.Logf("%s shows %q; %s", filepath.Base(exe), got, why)
		}
		if !silent {
			break
		}
		got = askOnce(t, exe, args...)
	}
	return got
}

func askOnce(t *testing.T, exe string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, exe, args...).Output()
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		_, text, _ := strings.Cut(strings.TrimSpace(l), " ")
		lines = append(lines, text)
	}
	return strings.Join(lines, ", ")
}

var procHandleCount = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessHandleCount")

func handleCount(t *testing.T, pid int) int {
	t.Helper()
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	var n uint32
	if ok, _, err := procHandleCount.Call(uintptr(h), uintptr(unsafe.Pointer(&n))); ok == 0 {
		t.Fatal(err)
	}
	return int(n)
}

func redirectorState(t *testing.T) svc.State {
	t.Helper()
	m, err := mgr.Connect()
	if err != nil {
		t.Fatal(err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(redirect.ServiceName)
	if err != nil {
		t.Skip("ProxiFyre is not installed")
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		t.Fatal(err)
	}
	return st.State
}

// network is a connected network and the public address it shows.
type network struct {
	netinfo.Adapter
	ip string
}

// both is what the client's "who" prints on a network.
func both(n network) string { return "tcp " + n.ip + ", udp " + n.ip }

// bed is what the redirect tests share: the programs and the networks.
type bed struct {
	exe, home                string
	callExe, webExe, freeExe string
	def, other               network // the default network and another one
}

func newBed(t *testing.T) bed {
	t.Helper()
	if !netmgr.IsElevated() {
		t.Skip("needs an elevated (administrator) process")
	}
	if g := protect.Shipped().Running(); len(g) > 0 {
		t.Skipf("close these first: %v", g)
	}
	if st := redirectorState(t); st != svc.Stopped {
		t.Fatalf("ProxiFyre's service is in state %d before the test, want stopped", st)
	}
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	build := func(name, pkg string) string {
		out := filepath.Join(tmp, name)
		if b, err := exec.Command("go", "build", "-o", out, pkg).CombinedOutput(); err != nil {
			t.Fatalf("build: %v\n%s", err, b)
		}
		return out
	}
	exe := build("splitlink.exe", ".")
	callExe := build("sltest-call.exe", "./testdata/client")
	webExe := build("sltest-web.exe", "./testdata/client")
	freeExe := build("sltest-free.exe", "./testdata/client")
	def, other := twoNetworks(t)
	return bed{exe, home, callExe, webExe, freeExe, def, other}
}

// twoNetworks returns the default network and the other one, with the public
// address each of them shows.
func twoNetworks(t *testing.T) (def, other network) {
	t.Helper()
	adapters, err := netinfo.List()
	if err != nil {
		t.Fatal(err)
	}
	defIdx, _, _ := netmgr.BestRoute(netmgr.CheckTargetV4.Addr())
	for _, a := range adapters {
		src, ok := a.SourceIPv4()
		if !a.Up || !a.HasInternetGateway() || !ok {
			continue
		}
		d := ifbind.DialerFor("tcp4", src, a.IfIndex)
		tr, err := engine.GetTrace(context.Background(), func(ctx context.Context, hp string) (net.Conn, error) { return d.DialContext(ctx, "tcp4", hp) }, engine.TraceURL)
		if err != nil {
			t.Fatalf("%s: %v", a.Alias, err)
		}
		n := network{a, tr.PublicIP.String()}
		t.Logf("network %s: public address %s", a.Alias, n.ip)
		if a.IfIndex == defIdx {
			def = n
		} else {
			other = n
		}
	}
	if def.ip == "" || other.ip == "" || def.ip == other.ip {
		t.Skip("needs two connected networks with different public addresses")
	}
	return def, other
}

// state says what the engine and the redirector's driver are doing, for a test
// that failed: bytes sent but none received point at the network.
func (b bed) state(p *proc) string {
	fmt.Fprintln(p.in, "status")
	time.Sleep(500 * time.Millisecond)
	covered, err := redirect.Networks()
	return fmt.Sprintf("the redirector covers %s: %v, %s: %v (%v); engine output:\n%s",
		b.def.Alias, covered[b.def.LUID], b.other.Alias, covered[b.other.LUID], err, p.out.String())
}

// TestAdminFirstAnswers starts the redirector again and again. As soon as it is
// ready, two managed apps and one without a rule ask once, at the same moment:
// every one of these first questions has to be answered over the right network.
func TestAdminFirstAnswers(t *testing.T) {
	b := newBed(t)
	startControl(t, b.def, b.other)
	for name, path := range map[string]string{"call": b.callExe, "web": b.webExe} {
		if out, code := runSplitlink(t, b.exe, b.home, "app", "add", name, path, "--route", b.other.GUID); code != 0 {
			t.Fatal(out)
		}
	}
	t.Cleanup(func() { runSplitlink(t, b.exe, b.home, "restore") })
	const rounds = 10
	var slowest time.Duration
	for round := range rounds {
		began := time.Now()
		p := startSplitlinkIn(t, b.exe, b.home, false, true, "engine", "--redirect")
		t.Cleanup(func() { p.cmd.Process.Kill() })
		p.waitFor(t, "redirecting 2 app(s)", 40*time.Second)
		ready := time.Now()
		var wg sync.WaitGroup
		var mu sync.Mutex
		var took []string
		wrong := false
		for _, c := range []struct {
			what, exe string
			want      network
		}{{"managed app 1", b.callExe, b.other}, {"managed app 2", b.webExe, b.other}, {"unlisted app", b.freeExe, b.def}} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				got := askOnce(t, c.exe, "who")
				d := time.Since(ready)
				why, silent := direct.silent(got)
				mu.Lock()
				defer mu.Unlock()
				took = append(took, fmt.Sprintf("%s %d ms", c.what, d.Milliseconds()))
				switch {
				case got == both(c.want):
					slowest = max(slowest, d)
				case silent:
					t.Logf("round %d: %s shows %q, but %s", round+1, c.what, got, why)
				default:
					wrong = true
					t.Errorf("round %d: %s shows %q, want %q (%s); %s", round+1, c.what, got, both(c.want), c.want.Alias, why)
				}
			}()
		}
		wg.Wait()
		t.Logf("round %d: ready after %d ms; answers: %s", round+1, ready.Sub(began).Milliseconds(), strings.Join(took, ", "))
		if wrong {
			t.Log(b.state(p))
		}
		fmt.Fprintln(p.in, "quit")
		if code := p.wait(t, 40*time.Second); code != 0 {
			t.Fatalf("engine exit code %d:\n%s", code, p.out.String())
		}
	}
	t.Logf("slowest right answer %d ms after the redirector was ready", slowest.Milliseconds())
}

// TestAdminRedirect runs the real program with ProxiFyre and ordinary apps
// that know nothing about it, on every pair of connected networks' worth
// of routes: which network each app uses, live switches, blocking, the
// redirector dying, and the clean-up.
func TestAdminRedirect(t *testing.T) {
	b := newBed(t)
	startControl(t, b.def, b.other)
	exe, home, callExe, webExe, freeExe, def, other := b.exe, b.home, b.callExe, b.webExe, b.freeExe, b.def, b.other
	for name, path := range map[string]string{"call": callExe, "web": webExe} {
		if out, code := runSplitlink(t, exe, home, "app", "add", name, path, "--route", other.GUID); code != 0 {
			t.Fatal(out)
		}
	}
	if got := ask(t, callExe, "who"); got != both(def) {
		t.Fatalf("before redirecting the app shows %q, want the default network %q", got, both(def))
	}

	began := time.Now()
	p := startSplitlinkIn(t, exe, home, false, true, "engine", "--redirect")
	t.Cleanup(func() { // also when the test ends early
		p.cmd.Process.Kill()
		runSplitlink(t, exe, home, "restore")
	})
	p.waitFor(t, "redirecting 2 app(s)", 40*time.Second)
	t.Logf("engine and redirector ready after %d ms", time.Since(began).Milliseconds())
	cmd := func(f string, a ...any) time.Time {
		at := time.Now()
		fmt.Fprintf(p.in, f+"\n", a...)
		return at
	}

	// 1. Each app on its network, TCP and UDP, at the same time.
	var wg sync.WaitGroup
	for _, c := range []struct {
		what, exe string
		want      network
	}{{"managed app 1", callExe, other}, {"managed app 2", webExe, other}, {"unlisted app", freeExe, def}} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got := ask(t, c.exe, "who")
			if got != both(c.want) {
				t.Errorf("%s shows %q, want %q (%s)", c.what, got, both(c.want), c.want.Alias)
				return
			}
			t.Logf("%s is on %s: %s", c.what, c.want.Alias, got)
		}()
	}
	wg.Wait()
	if t.Failed() {
		t.Fatal(b.state(p))
	}

	// 2. Adapter counters agree.
	const size = 5_000_000
	read := func(a netinfo.Adapter) uint64 {
		c, err := netinfo.ReadCounters(a.LUID)
		if err != nil {
			t.Fatal(err)
		}
		return c.InOctets
	}
	d0, o0 := read(def.Adapter), read(other.Adapter)
	at := time.Now()
	got := ask(t, webExe, "get", strconv.Itoa(size)) // the name also has IPv6 addresses
	took := time.Since(at)
	time.Sleep(1500 * time.Millisecond) // WiFi counters update late
	d1, o1 := read(def.Adapter)-d0, read(other.Adapter)-o0
	t.Logf("download by the managed app: %s in %.1f s; %s received %d bytes, %s received %d bytes", got, took.Seconds(), other.Alias, o1, def.Alias, d1)
	if !strings.HasPrefix(got, fmt.Sprintf("got %d ", size)) || o1 < size*9/10 {
		t.Errorf("the download did not go through %s", other.Alias)
	}

	// 3. Switch a call back and forth while the other app stays connected.
	call, web := startApp(t, callExe, "call"), startApp(t, webExe, "web")
	call.await(t, began, other.ip, 10*time.Second)
	web.await(t, began, other.ip+" new", 10*time.Second)
	steady := time.Now()
	for _, n := range []network{def, other, def, other} {
		time.Sleep(2 * time.Second)
		at := cmd("switch call %s", n.GUID)
		first := call.await(t, at, n.ip, 15*time.Second)
		time.Sleep(time.Second)
		late := 0
		for _, s := range call.since(first.at) {
			if s.text != n.ip {
				late++
			}
		}
		t.Logf("call -> %s: first reply over it after %d ms, longest silence %d ms, lines from elsewhere afterwards: %d",
			n.Alias, first.at.Sub(at).Milliseconds(), call.silence(at).Milliseconds(), late)
		if late > 0 {
			t.Errorf("after the call moved to %s it still saw %v", n.Alias, call.summary(first.at))
		}
	}
	if m := web.summary(steady); len(m) != 1 || m[other.ip+" same"] == 0 {
		t.Errorf("the other app was disturbed by the switches: %v", m)
	} else {
		t.Logf("the other app kept one connection through all four switches (%v)", m)
	}

	// 4. Switch the web app: it must reconnect by itself on the new network.
	steady = time.Now()
	for _, n := range []network{def, other} {
		at := cmd("switch web %s", n.GUID)
		first := web.await(t, at, n.ip+" new", 15*time.Second)
		t.Logf("web -> %s: reconnected after %d ms; lines since: %v", n.Alias, first.at.Sub(at).Milliseconds(), web.summary(at))
		time.Sleep(500 * time.Millisecond)
	}
	if m := call.summary(steady); len(m) != 1 || m[other.ip] == 0 {
		t.Errorf("the call was disturbed by the web app's switches: %v", m)
	}

	// Quick switches of both apps leave nothing behind. The first round
	// lets the program start the threads it needs. Later it may add a few
	// more, at 8 handles each (measured over 1,100 switches); one leaked
	// socket per switch would add 100 or more.
	var handles []int
	for range 2 {
		for i := range 50 {
			cmd("switch call,web %s", []network{def, other}[i%2].GUID)
			time.Sleep(60 * time.Millisecond)
		}
		at = time.Now()
		call.await(t, at, other.ip, 15*time.Second)
		web.await(t, at, other.ip, 15*time.Second)
		time.Sleep(time.Second)
		handles = append(handles, handleCount(t, p.cmd.Process.Pid))
	}
	t.Logf("handles held by the engine after 50 and 100 switches of both apps: %v; call %v, web %v", handles, call.summary(at), web.summary(at))
	if handles[1] > handles[0]+40 {
		t.Errorf("the engine's handles keep growing: %v", handles)
	}
	if m := call.summary(at); len(m) != 1 {
		t.Errorf("the call is not steady after the switches: %v", m)
	}
	cmd("status")

	// 5. Block: nothing gets out, on any network, and the user hears of it.
	p.said("")
	at = cmd("switch web block")
	web.await(t, at, "error", 15*time.Second)
	cmd("switch call block")
	again := startApp(t, webExe, "again", knockUDP)
	time.Sleep(time.Second)
	blocked := time.Now()
	time.Sleep(3 * time.Second)
	if !p.said("web tried to go online and was blocked by its rule") {
		t.Error("nobody heard that the blocked app tried to go online")
	}
	again.stop()
	for name, a := range map[string]*testApp{"call": call, "web": web, "again": again} {
		for text, n := range a.summary(blocked) {
			if !strings.HasPrefix(text, "error") {
				t.Errorf("%s got %d answers while blocked: %s", name, n, text)
			}
		}
	}
	t.Logf("while blocked: call %v, web %d errors", call.summary(blocked), len(web.since(blocked)))
	at = cmd("switch call %s", other.GUID)
	cmd("switch web %s", other.GUID)
	t.Logf("unblocked: call answers after %d ms, web after %d ms",
		call.await(t, at, other.ip, 20*time.Second).at.Sub(at).Milliseconds(),
		web.await(t, at, other.ip, 20*time.Second).at.Sub(at).Milliseconds())

	// 6. The redirector dies.
	at = time.Now()
	if b, err := exec.Command("taskkill", "/F", "/IM", "ProxiFyre.exe").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	p.waitFor(t, "the redirector stopped by itself", 10*time.Second)
	noticed := time.Since(at)
	p.waitFor(t, "the redirector runs again", 40*time.Second)
	back := time.Now()
	call.await(t, back, other.ip, 20*time.Second)
	t.Logf("redirector killed: noticed after %d ms, running again after %d ms; the call saw %v meanwhile",
		noticed.Milliseconds(), back.Sub(at).Milliseconds(), call.summary(at))
	if n := call.summary(at)[def.ip]; n > 5 { // 5 are 0.1 s; it is blocked as soon as this is noticed
		t.Errorf("the call got %d answers over the default network", n)
	}
	time.Sleep(time.Second)
	if got := ask(t, webExe, "who"); got != both(other) {
		t.Errorf("after the restart the app shows %q, want %q", got, both(other))
	}

	// 7. Stop: everything is put back and the apps use the default again.
	cmd("quit")
	if code := p.wait(t, 40*time.Second); code != 0 {
		t.Errorf("engine exit code %d", code)
	}
	t.Logf("engine output:\n%s", p.out.String())
	if st := redirectorState(t); st != svc.Stopped {
		t.Errorf("the redirector service is in state %d after quitting", st)
	}
	cfg := filepath.Join(os.Getenv("ProgramFiles"), "ProxiFyre", "app-config.json")
	if _, err := os.Stat(cfg); !os.IsNotExist(err) {
		t.Errorf("%s was left behind (%v)", cfg, err)
	}
	if got := ask(t, callExe, "who"); got != both(def) {
		t.Errorf("after quitting the app shows %q, want the default network %q", got, both(def))
	}

	// 8. SplitLink itself crashes: its apps are cut off, not moved to
	// another network, and restore puts everything back.
	p = startSplitlinkIn(t, exe, home, false, true, "engine", "--redirect")
	p.waitFor(t, "redirecting 2 app(s)", 40*time.Second)
	p.cmd.Process.Kill()
	p.wait(t, 10*time.Second)
	if got := ask(t, callExe, "who"); strings.Contains(got, def.ip) || strings.Contains(got, other.ip) {
		t.Errorf("after a crash the app still got out: %q", got)
	} else {
		t.Logf("after a crash the app has no internet: %s", got)
	}
	if got := ask(t, freeExe, "who"); got != both(def) {
		t.Errorf("after a crash the unlisted app shows %q", got)
	}
	if out, _ := runSplitlink(t, exe, home, "status"); !strings.Contains(out, "did not stop cleanly") {
		t.Errorf("status does not mention the crash:\n%s", out)
	}
	out, code := runSplitlink(t, exe, home, "restore")
	t.Logf("restore (exit %d): %s", code, strings.TrimSpace(out))
	if _, err := os.Stat(cfg); code != 0 || !os.IsNotExist(err) || redirectorState(t) != svc.Stopped {
		t.Errorf("restore did not clean up (configuration file: %v)", err)
	}
	if got := ask(t, callExe, "who"); got != both(def) {
		t.Errorf("after restore the app shows %q, want the default network %q", got, both(def))
	}
}
