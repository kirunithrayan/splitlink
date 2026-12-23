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
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"
)

func TestBuildConfig(t *testing.T) {
	b, err := BuildConfig([]App{
		{Name: "Chat", Match: `C:\Users\*\Chat\app-*\Chat.exe`, Port: 10801},
		{Name: "Browser", Match: "browser.exe", Port: 10802},
	}, []string{"cod.exe", `C:\SplitLink\splitlink.exe`}, "Error")
	if err != nil {
		t.Fatal(err)
	}
	var c pfConfig
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Proxies) != 2 || c.Proxies[0].Endpoint != "127.0.0.1:10801" || c.Proxies[1].Endpoint != "127.0.0.1:10802" ||
		c.Proxies[0].AppNames[0] != `C:\Users\*\Chat\app-*\Chat.exe` {
		t.Errorf("rules: %+v", c.Proxies)
	}
	if len(c.Excludes) != 2 || c.Excludes[0] != `**\cod.exe` || c.Excludes[1] != `C:\SplitLink\splitlink.exe` {
		t.Errorf("excludes: %q", c.Excludes)
	}
	if strings.Contains(string(b), "includeChildren") {
		t.Error("child processes must never be redirected along with a managed app")
	}
	for _, bad := range [][]App{nil, {{Name: "x", Match: " ", Port: 1}}, {{Name: "x", Match: "x.exe"}}} {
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
func (f *fakeService) Stop() error { f.set(svc.Stopped); return nil }
func (f *fakeService) State() (svc.State, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.state, nil
}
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
