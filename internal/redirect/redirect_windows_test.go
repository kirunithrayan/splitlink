//go:build windows

package redirect

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

func TestBuildConfig(t *testing.T) {
	b, err := BuildConfig([]App{
		{Name: "Chat", Programs: []string{`C:\Users\*\Chat\app-*\Chat.exe`}, Port: 10801},
		{Name: "Browser", Programs: []string{`C:\B\browser.exe`, `D:\B\browser.exe`}, Port: 10802},
	}, []string{"cod.exe", `C:\SplitLink\splitlink.exe`}, "Error")
	if err != nil {
		t.Fatal(err)
	}
	var c pfConfig
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Proxies) != 2 || c.Proxies[0].Endpoint != "127.0.0.1:10801" || c.Proxies[1].Endpoint != "127.0.0.1:10802" ||
		len(c.Proxies[1].AppNames) != 2 || c.Proxies[0].AppNames[0] != `C:\Users\*\Chat\app-*\Chat.exe` {
		t.Errorf("rules: %+v", c.Proxies)
	}
	if len(c.Excludes) != 2 || c.Excludes[0] != `**\cod.exe` || c.Excludes[1] != `C:\SplitLink\splitlink.exe` {
		t.Errorf("excludes: %q", c.Excludes)
	}
	if strings.Contains(string(b), "includeChildren") {
		t.Error("child processes must never be redirected along with a managed app")
	}
	for _, bad := range [][]App{nil, {{Name: "x", Port: 1}}, {{Name: "x", Programs: []string{""}, Port: 1}}, {{Name: "x", Programs: []string{"x.exe"}, Port: 1}}, {{Name: "x", Programs: []string{`C:\x.exe`}}}} {
		if _, err := BuildConfig(bad, nil, "Error"); err == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
}

// fakeService stands in for ProxiFyre's service.
type fakeService struct {
	mu       sync.Mutex
	state    svc.State
	failWith error // Start leaves the service stopped
	starts   int
	onStart  func()
	pid      uint32
	shutdown bool // Windows shuts down: no orders,
	mute     bool // and no answers either, as measured
}

func (f *fakeService) Start() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts++
	if f.failWith != nil {
		return f.failWith
	}
	if f.onStart != nil {
		f.onStart()
	}
	f.state = svc.Running
	return nil
}
func (f *fakeService) Stop() error {
	if f.shutdown {
		return windows.ERROR_SHUTDOWN_IN_PROGRESS
	}
	f.set(svc.Stopped)
	return nil
}
func (f *fakeService) State() (svc.State, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.mute {
		return 0, windows.ERROR_SHUTDOWN_IN_PROGRESS
	}
	return f.state, nil
}
func (f *fakeService) PID() uint32  { f.mu.Lock(); defer f.mu.Unlock(); return f.pid }
func (f *fakeService) Close() error { return nil }
func (f *fakeService) set(s svc.State) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.state = s
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "(none)"
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestStartAndCloseRestore(t *testing.T) {
	for _, original := range []string{"(none)", `{"mine": true}`} {
		dir := t.TempDir()
		cfg := filepath.Join(dir, "app-config.json")
		if original != "(none)" {
			os.WriteFile(cfg, []byte(original), 0o644)
		}
		f := &fakeService{state: svc.Stopped}
		f.onStart = func() {
			if got := read(t, cfg); got != "ours" {
				t.Errorf("the service started with configuration %q", got)
			}
		}
		r, recovered, err := openWith(filepath.Join(dir, "state"), f, cfg)
		if err != nil || recovered {
			t.Fatal(recovered, err)
		}
		if err := r.Start(context.Background(), []byte("ours")); err != nil {
			t.Fatal(err)
		}
		if err := r.Close(); err != nil {
			t.Fatal(err)
		}
		if st, _ := f.State(); st != svc.Stopped {
			t.Error("the service still runs after Close")
		}
		if got := read(t, cfg); got != original {
			t.Errorf("configuration after Close is %q, was %q", got, original)
		}
		if Leftover(filepath.Join(dir, "state")) {
			t.Error("a state file was left behind")
		}
	}
}

// Windows ends ProxiFyre itself when it shuts down, and services can neither
// be stopped nor asked about any more. That must not count as a crash at the next
// start.
func TestCloseWhileWindowsShutsDown(t *testing.T) {
	for _, mute := range []bool{true, false} {
		closeAtShutdown(t, mute)
	}
}

func closeAtShutdown(t *testing.T, mute bool) {
	dir := t.TempDir()
	cfg, state := filepath.Join(dir, "app-config.json"), filepath.Join(dir, "state")
	os.WriteFile(cfg, []byte("theirs"), 0o644)
	f := &fakeService{state: svc.Stopped}
	r, _, err := openWith(state, f, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Start(context.Background(), []byte("ours")); err != nil {
		t.Fatal(err)
	}
	f.shutdown, f.mute = true, mute
	begin := time.Now()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(begin); d > time.Second {
		t.Errorf("took %v; Windows gives services little time then", d)
	}
	if got := read(t, cfg); got != "theirs" {
		t.Errorf("configuration after a shutdown is %q", got)
	}
	f = &fakeService{state: svc.Stopped} // the PC was started again
	r, recovered, err := openWith(state, f, cfg)
	if err != nil || recovered {
		t.Errorf("the next start sees a crash: %v %v", recovered, err)
	}
	r.Close()
}

func TestRecoverAfterCrash(t *testing.T) {
	dir := t.TempDir()
	cfg, state := filepath.Join(dir, "app-config.json"), filepath.Join(dir, "state")
	os.WriteFile(cfg, []byte("theirs"), 0o644)
	f := &fakeService{state: svc.Stopped}
	r, _, err := openWith(state, f, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Start(context.Background(), []byte("ours")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := openWith(state, f, cfg); err == nil {
		t.Fatal("a second SplitLink took over a running one")
	}
	r.lock.Release() // the process dies: Windows drops its lock, nothing else happens
	if !Leftover(state) {
		t.Fatal("the crash is not noticed")
	}
	r2, recovered, err := openWith(state, f, cfg)
	if err != nil || !recovered {
		t.Fatal(recovered, err)
	}
	defer r2.Close()
	if st, _ := f.State(); st != svc.Stopped || read(t, cfg) != "theirs" {
		t.Errorf("after recovery: service state %v, configuration %q", st, read(t, cfg))
	}
}

func TestStartFailures(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "app-config.json")
	os.WriteFile(cfg, []byte("theirs"), 0o644)
	f := &fakeService{state: svc.Running}
	r, _, err := openWith(filepath.Join(dir, "state"), f, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := r.Start(context.Background(), []byte("ours")); !errors.Is(err, ErrInUse) {
		t.Errorf("a service that was already running: %v", err)
	}
	if st, _ := f.State(); st != svc.Running || read(t, cfg) != "theirs" {
		t.Error("someone else's running ProxiFyre was touched")
	}
	f.set(svc.Stopped)
	f.failWith = errors.New("no driver")
	if err := r.Start(context.Background(), []byte("ours")); err == nil || !strings.Contains(err.Error(), "no driver") {
		t.Errorf("start error: %v", err)
	}
	if read(t, cfg) != "theirs" {
		t.Error("a failed start left our configuration behind")
	}
}

func TestWatchReportsAndRestarts(t *testing.T) {
	dir := t.TempDir()
	f := &fakeService{state: svc.Stopped}
	r, _, err := openWith(dir, f, filepath.Join(dir, "app-config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Start(context.Background(), []byte("ours")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	events := make(chan string, 4)
	done := make(chan struct{})
	go func() {
		r.Watch(ctx, 5*time.Millisecond, func() { events <- "lost" }, func(time.Duration) { events <- "back" })
		close(done)
	}()
	f.set(svc.Stopped) // it crashes
	for _, want := range []string{"lost", "back"} {
		select {
		case got := <-events:
			if got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no %q event", want)
		}
	}
	cancel()
	<-done
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if f.starts != 2 {
		t.Errorf("the service was started %d times, want 2", f.starts)
	}
}

// Windows still calls the service running for a moment after its process
// has died. That moment must not be waited for.
func TestDeadProcessIsNoticedAtOnce(t *testing.T) {
	dir := t.TempDir()
	f := &fakeService{state: svc.Stopped}
	r, _, err := openWith(dir, f, filepath.Join(dir, "app-config.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	died := make(chan struct{})
	real := waitExit
	waitExit = func(_ context.Context, pid uint32) <-chan struct{} {
		if pid == 7 {
			return died
		}
		return nil
	}
	defer func() { waitExit = real }()
	f.pid = 7
	if err := r.Start(context.Background(), []byte("ours")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var lost, back atomic.Int32
	done := make(chan struct{})
	go func() {
		r.Watch(ctx, time.Hour, func() { lost.Add(1) }, func(time.Duration) { back.Add(1) })
		close(done)
	}()
	close(died)
	eventually(t, "loss reported although the service still counts as running", func() bool { return lost.Load() == 1 })
	f.mu.Lock()
	f.state, f.pid = svc.Stopped, 0
	f.onStart = func() { f.pid = 8 }
	f.mu.Unlock()
	eventually(t, "restarted", func() bool { return back.Load() == 1 })
	cancel()
	<-done
	if lost.Load() != 1 || f.starts != 2 {
		t.Errorf("lost %d times, started %d times", lost.Load(), f.starts)
	}
}

// eventually waits for something Watch does in the background.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("never happened: %s", what)
		}
	}
}

func TestReload(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "app-config.json")
	os.WriteFile(cfg, []byte("theirs"), 0o644)
	var ran []string
	f := &fakeService{state: svc.Stopped}
	f.onStart = func() { ran = append(ran, read(t, cfg)) }
	runs := func() string { f.mu.Lock(); defer f.mu.Unlock(); return strings.Join(ran, " ") }
	r, _, err := openWith(filepath.Join(dir, "state"), f, cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := r.Reload(ctx, []byte("x")); err == nil {
		t.Error("Reload before Start was accepted")
	}
	if err := r.Start(ctx, nil); err != nil {
		t.Fatal(err)
	}
	var lost atomic.Int32
	done := make(chan struct{})
	go func() {
		r.Watch(ctx, time.Millisecond, func() { lost.Add(1) }, func(time.Duration) {})
		close(done)
	}()
	time.Sleep(20 * time.Millisecond)
	if st, _ := f.State(); st != svc.Stopped || runs() != "" || lost.Load() != 0 {
		t.Fatalf("with nothing to redirect: state %v, runs %q, lost %d", st, runs(), lost.Load())
	}
	for _, c := range []string{"one", "two"} {
		if err := r.Reload(ctx, []byte(c)); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(20 * time.Millisecond)
	if runs() != "one two" || lost.Load() != 0 {
		t.Errorf("ran %q, reported lost %d times", runs(), lost.Load())
	}

	// A start that fails is retried with the new configuration only.
	f.mu.Lock()
	f.failWith = errors.New("busy")
	f.mu.Unlock()
	if err := r.Reload(ctx, []byte("three")); err == nil {
		t.Error("a failed start was not reported")
	}
	eventually(t, "loss reported", func() bool { return lost.Load() == 1 })
	f.mu.Lock()
	f.failWith = nil
	f.mu.Unlock()
	eventually(t, "started again", func() bool { return runs() == "one two three" })

	if err := r.Reload(ctx, nil); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if st, _ := f.State(); st != svc.Stopped || lost.Load() != 1 {
		t.Errorf("stopped on purpose: state %v, lost %d", st, lost.Load())
	}
	cancel()
	<-done
	if err := r.Close(); err != nil || read(t, cfg) != "theirs" {
		t.Errorf("Close: %v, configuration %q", err, read(t, cfg))
	}
}
