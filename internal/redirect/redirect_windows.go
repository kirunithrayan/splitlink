//go:build windows

package redirect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"splitlink/internal/netmgr"
)

// ServiceName is the service ProxiFyre's installer creates.
const ServiceName = "ProxiFyreService"

// DownloadPage is where the user gets ProxiFyre and its driver.
const DownloadPage = "https://github.com/wiresock/proxifyre/releases"

var (
	// ErrNotInstalled means ProxiFyre's service does not exist.
	ErrNotInstalled = errors.New("ProxiFyre is not installed (" + DownloadPage + ")")
	// ErrInUse means ProxiFyre is running with settings that are not ours.
	ErrInUse = errors.New("ProxiFyre is already running with settings SplitLink did not make; stop its service first")
	// ErrNotReloaded means a Reload did not get as far as starting the
	// service with the new configuration. Watch does not repeat it.
	ErrNotReloaded = errors.New("the redirector still has to be restarted")
)

// service is the part of a Windows service the redirector needs (tests
// replace it).
type service interface {
	Start() error
	Stop() error
	State() (svc.State, error)
	// PID is the service's process, or 0 if it has none.
	PID() uint32
	Close() error
}

type winService struct{ s *mgr.Service }

func (w winService) Start() error { return w.s.Start() }
func (w winService) Stop() error  { _, err := w.s.Control(svc.Stop); return err }
func (w winService) State() (svc.State, error) {
	st, err := w.s.Query()
	return st.State, err
}
func (w winService) PID() uint32 {
	st, err := w.s.Query()
	if err != nil {
		return 0
	}
	return st.ProcessId
}
func (w winService) Close() error { return w.s.Close() }

// waitExit returns a channel that is closed when a process ends, or nil if
// it cannot be watched. Windows reports a dead service late and only when
// asked, and until SplitLink knows, managed apps use the default network.
var waitExit = func(ctx context.Context, pid uint32) <-chan struct{} {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return nil
	}
	done := make(chan struct{})
	go func() {
		defer windows.CloseHandle(h)
		for ctx.Err() == nil {
			if s, err := windows.WaitForSingleObject(h, 500); s == windows.WAIT_OBJECT_0 || err != nil {
				close(done)
				return
			}
		}
	}()
	return done
}

// open returns ProxiFyre's service and its configuration file's path.
func open() (service, string, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, "", err
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil, "", ErrNotInstalled
	}
	if err != nil {
		return nil, "", err
	}
	c, err := s.Config()
	if err != nil {
		s.Close()
		return nil, "", err
	}
	args, err := windows.DecomposeCommandLine(c.BinaryPathName)
	if err != nil || len(args) == 0 {
		s.Close()
		return nil, "", fmt.Errorf("cannot read the service's program from %q: %v", c.BinaryPathName, err)
	}
	return winService{s}, filepath.Join(filepath.Dir(args[0]), "app-config.json"), nil
}

// saved is the state file: what to put back. It is written before anything
// changes, so a crash can be cleaned up on the next start.
type saved struct {
	Started    time.Time `json:"started"`
	PID        int       `json:"pid"`
	ConfigPath string    `json:"configPath"`
	// Original is the configuration that was there before; nil if none.
	Original []byte `json:"original"`
	Existed  bool   `json:"existed"`
}

// Redirector runs ProxiFyre for as long as SplitLink needs it.
type Redirector struct {
	// Logf receives what happens to the service.
	Logf func(format string, args ...any)

	dir    string
	lock   *netmgr.Lock
	svc    service
	config string

	mu     sync.Mutex // held while the service is started, stopped or checked
	active bool
	idle   bool // stopped on purpose: Watch leaves it alone
}

// Open takes control of ProxiFyre. dir holds the state file. If an earlier
// SplitLink ended without cleaning up, that is done first and recovered is
// true. Needs administrator rights.
func Open(dir string) (r *Redirector, recovered bool, err error) {
	s, cfg, err := open()
	if err != nil {
		return nil, false, err
	}
	return openWith(dir, s, cfg)
}

func openWith(dir string, s service, cfg string) (*Redirector, bool, error) {
	lock, err := netmgr.AcquireLock(dir)
	if err != nil {
		s.Close()
		return nil, false, err
	}
	r := &Redirector{Logf: func(string, ...any) {}, dir: dir, lock: lock, svc: s, config: cfg}
	_, err = os.Stat(r.statePath())
	if errors.Is(err, fs.ErrNotExist) {
		return r, false, nil
	}
	if err == nil {
		err = r.restore()
	}
	if err != nil {
		r.release()
		return nil, false, fmt.Errorf("cleaning up after an earlier session: %w", err)
	}
	return r, true, nil
}

func (r *Redirector) statePath() string { return filepath.Join(r.dir, "redirector.json") }

func (r *Redirector) release() {
	r.svc.Close()
	r.lock.Release()
}

// Start writes ProxiFyre's configuration and starts its service. The apps'
// ports must already be open. A nil config takes control without starting
// it: there is nothing to redirect yet. On an error everything is put back.
func (r *Redirector) Start(ctx context.Context, config []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	st, err := r.svc.State()
	if err != nil {
		return err
	}
	if st != svc.Stopped {
		return ErrInUse
	}
	sv := saved{Started: time.Now(), PID: os.Getpid(), ConfigPath: r.config}
	switch b, err := os.ReadFile(r.config); {
	case err == nil:
		sv.Original, sv.Existed = b, true
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	b, err := json.MarshalIndent(sv, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFile(r.statePath(), b); err != nil {
		return err
	}
	if config != nil {
		err = writeFile(r.config, config)
		if err == nil {
			err = r.run(ctx)
		}
		if err != nil {
			return errors.Join(err, r.restore())
		}
	}
	r.active, r.idle = true, config == nil
	return nil
}

// Reload restarts ProxiFyre with a new configuration, which it reads only
// when it starts; nil stops it. Until it runs again the managed apps are
// not redirected. The old configuration is never used again, even if this
// fails, because it may name a program that is protected now.
func (r *Redirector) Reload(ctx context.Context, config []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.active {
		return errors.New("the redirector was not started")
	}
	r.idle = true
	if err := r.stop(); err != nil {
		return fmt.Errorf("%w: %w", ErrNotReloaded, err)
	}
	if config == nil {
		return nil
	}
	if err := writeFile(r.config, config); err != nil {
		return fmt.Errorf("%w: %w", ErrNotReloaded, err)
	}
	r.idle = false // from here Watch keeps trying if it does not start
	return r.run(ctx)
}

// run starts the service and waits until it says it is running.
func (r *Redirector) run(ctx context.Context) error {
	if err := r.svc.Start(); err != nil {
		return fmt.Errorf("starting %s: %w", ServiceName, err)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for {
		st, err := r.svc.State()
		switch {
		case err != nil:
			return err
		case st == svc.Running:
			return nil
		case st == svc.Stopped:
			return fmt.Errorf("%s stopped while starting; see %s", ServiceName,
				filepath.Join(filepath.Dir(r.config), "logs", "logfile.txt"))
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s did not start: %w", ServiceName, ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// Watch checks the service until ctx ends. If it stops by itself the
// managed apps are no longer redirected: they use the default network
// directly, whatever their rules say. lost is called at once, then Watch
// tries to start the service again and calls back when it runs.
func (r *Redirector) Watch(ctx context.Context, every time.Duration, lost func(), back func(gap time.Duration)) {
	t := time.NewTicker(every)
	defer t.Stop()
	var since time.Time
	var watched uint32 // the process exited belongs to
	var exited <-chan struct{}
	for {
		if pid := r.svc.PID(); pid != 0 && pid != watched {
			watched, exited = pid, waitExit(ctx, pid)
		}
		dead := uint32(0)
		select {
		case <-ctx.Done():
			return
		case <-exited:
			dead, exited = watched, nil
		case <-t.C:
		}
		r.check(ctx, dead, &since, lost, back)
	}
}

// check is one look of Watch. dead is a process of the service that has
// just ended, or 0. since is when the service was found stopped.
func (r *Redirector) check(ctx context.Context, dead uint32, since *time.Time, lost func(), back func(gap time.Duration)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.idle {
		*since = time.Time{}
		return
	}
	st, err := r.svc.State()
	if dead != 0 && err == nil && st == svc.Running && r.svc.PID() == dead {
		// Windows has not noticed yet.
		if since.IsZero() {
			*since = time.Now()
			lost()
		}
		for try := 0; try < 100 && ctx.Err() == nil && err == nil && st == svc.Running && r.svc.PID() == dead; try++ {
			time.Sleep(10 * time.Millisecond)
			st, err = r.svc.State()
		}
	}
	if err != nil || st == svc.StartPending {
		return
	}
	if st == svc.Running {
		if !since.IsZero() { // something else started it meanwhile
			back(time.Since(*since))
		}
		*since = time.Time{}
		return
	}
	if since.IsZero() {
		*since = time.Now()
		lost()
	}
	if st != svc.Stopped {
		return
	}
	if err := r.run(ctx); err != nil {
		if ctx.Err() == nil {
			r.Logf("restarting the redirector failed: %v", err)
		}
		return
	}
	back(time.Since(*since))
	*since = time.Time{}
}

// Close stops the service, puts ProxiFyre's own configuration back and
// gives up control. Managed apps use the default network directly after
// this. Call it before closing the apps' ports.
func (r *Redirector) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.release()
	if !r.active {
		return nil
	}
	r.active = false
	return r.restore()
}

// restore stops the service and puts back what the state file holds. The
// state file is removed only when all of it worked.
func (r *Redirector) restore() error {
	b, err := os.ReadFile(r.statePath())
	if err != nil {
		return err
	}
	var sv saved
	if err := json.Unmarshal(b, &sv); err != nil {
		return fmt.Errorf("%s: %w", r.statePath(), err)
	}
	if err := r.stop(); err != nil {
		return err
	}
	if sv.Existed {
		err = writeFile(sv.ConfigPath, sv.Original)
	} else if err = os.Remove(sv.ConfigPath); errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	if err != nil {
		return err
	}
	return os.Remove(r.statePath())
}

func (r *Redirector) stop() error {
	deadline := time.Now().Add(30 * time.Second)
	for asked := false; ; {
		st, err := r.svc.State()
		if err == nil && st == svc.Stopped {
			return nil
		}
		if err == nil && !asked && st == svc.Running {
			asked, err = true, r.svc.Stop()
		}
		switch {
		case errors.Is(err, windows.ERROR_SHUTDOWN_IN_PROGRESS):
			// Windows shuts down: it does not even say any more whether a
			// service runs, and ends it by itself. ProxiFyre is done with its
			// configuration, which it reads only at start.
			return nil
		case err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE):
			return fmt.Errorf("stopping %s: %w", ServiceName, err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s did not stop within 30 s", ServiceName)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Leftover reports whether an earlier session did not clean up, without
// needing administrator rights.
func Leftover(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, "redirector.json"))
	return err == nil && !netmgr.LockBusy(dir)
}

// writeFile replaces path in one step, so a crash cannot leave half a file.
func writeFile(path string, b []byte) error {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, b) {
		return nil
	}
	tmp := path + ".splitlink-tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}
