//go:build windows

package pipe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

const maxLine = 1 << 20

func newName() string {
	return fmt.Sprintf("SplitLinkTest-%d-%d", os.Getpid(), time.Now().UnixNano())
}

func serve(t *testing.T, handle func(ctx context.Context, line []byte) []byte) (name string, stop func()) {
	t.Helper()
	name = newName()
	l, err := ListenAsUser(name)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- l.Serve(ctx, maxLine, handle) }()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Error("Serve:", err)
				}
			case <-time.After(5 * time.Second):
				t.Error("Serve did not end")
			}
		})
	}
	t.Cleanup(stop)
	return name, stop
}

func me(t *testing.T) string {
	t.Helper()
	sid, err := CurrentUser()
	if err != nil {
		t.Fatal(err)
	}
	return sid
}

func upper(_ context.Context, line []byte) []byte { return bytes.ToUpper(line) }

func TestCalls(t *testing.T) {
	name, stop := serve(t, upper)
	ctx := context.Background()
	pid := uint32(os.Getpid())
	if b, err := Call(ctx, name, pid, []byte("hello"), maxLine); err != nil || string(b) != "HELLO" {
		t.Fatalf("%q %v", b, err)
	}
	// More clients at once than there are instances, with long lines.
	var wg sync.WaitGroup
	for i := range 3 * maxClients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			q := strings.Repeat("x", 100000) + fmt.Sprint(i)
			b, err := Call(ctx, name, pid, []byte(q), maxLine)
			if err != nil || string(b) != strings.ToUpper(q) {
				t.Errorf("client %d: %d bytes, %v", i, len(b), err)
			}
		}()
	}
	wg.Wait()
	if _, err := Call(ctx, name, pid, bytes.Repeat([]byte("x"), maxLine+10), maxLine); err == nil {
		t.Error("a line that is too long was answered")
	}
	if _, err := Call(ctx, name, pid+1, []byte("secret"), maxLine); !errors.Is(err, ErrImpostor) {
		t.Errorf("another process on the pipe: %v", err)
	}
	stop()
	if _, err := Call(ctx, name, pid, []byte("hello"), maxLine); !errors.Is(err, ErrNotRunning) {
		t.Errorf("after the end: %v", err)
	}
}

// The pipe is made for the Windows account named here (the guest account),
// so this program, which runs as someone else, must be refused.
func TestOtherAccountsAreRefused(t *testing.T) {
	name := newName()
	l, err := Listen(name, "S-1-5-32-546")
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(l.first)
	if _, err := Call(context.Background(), name, 0, []byte("hello"), maxLine); !errors.Is(err, ErrDenied) {
		t.Errorf("got %v, want ErrDenied", err)
	}
	if _, err := Listen("SplitLinkTest-x", "Everyone"); err == nil {
		t.Error("a name instead of a SID was accepted")
	}
}

// The account the pipe is for may use it, but not listen on it: a program
// must not be able to answer in place of the service.
func TestNobodyElseCanListen(t *testing.T) {
	name := newName()
	l, err := Listen(name, me(t))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(l.first)
	if l, err := Listen(name, me(t)); err == nil {
		windows.CloseHandle(l.first)
		t.Error("a second listener was accepted")
	}
	p, _ := windows.UTF16PtrFromString(Path(name))
	h, err := windows.CreateNamedPipe(p, windows.PIPE_ACCESS_DUPLEX, 0, 255, 0, 0, 0, nil)
	if err == nil {
		windows.CloseHandle(h)
		t.Error("another program could add an instance to the pipe")
	} else if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Errorf("adding an instance: %v", err)
	}
	h, err = windows.CreateFile(p, clientAccess, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Error("the account the pipe is for cannot open it:", err)
	}
	windows.CloseHandle(h)
}

// A client that says nothing must not keep the others waiting, and a
// waiting answer must not keep the service from stopping.
func TestSlowClientsAndStop(t *testing.T) {
	waiting := make(chan struct{})
	name, stop := serve(t, func(ctx context.Context, line []byte) []byte {
		if string(line) == "wait" {
			close(waiting)
			<-ctx.Done()
		}
		return line
	})
	p, _ := windows.UTF16PtrFromString(Path(name))
	for range 5 {
		var h windows.Handle
		var err error
		for range 100 {
			if h, err = windows.CreateFile(p, clientAccess, 0, nil, windows.OPEN_EXISTING, 0, 0); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(h)
	}
	began := time.Now()
	if _, err := Call(context.Background(), name, 0, []byte("x"), maxLine); err != nil || time.Since(began) > time.Second {
		t.Errorf("next to silent clients: %v after %s", err, time.Since(began))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	answer := make(chan error, 1)
	go func() { _, err := Call(ctx, name, 0, []byte("wait"), maxLine); answer <- err }()
	<-waiting
	if err := <-answer; !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("giving up: %v", err)
	}
	began = time.Now()
	stop()
	if d := time.Since(began); d > 3*time.Second {
		t.Errorf("stopping took %s", d)
	}
}
