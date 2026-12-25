//go:build windows

package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"splitlink/internal/api"
	"splitlink/internal/netmgr"
	"splitlink/internal/pipe"
	"splitlink/internal/redirect"
	"splitlink/internal/winpolicy"
)

// Instance is one installation: its name is that of the service, the pipe
// and the folders. Tests use one of their own.
type Instance struct{ Name string }

// Main is the installation everyone uses.
var Main = Instance{"SplitLink"}

var validName = regexp.MustCompile(`^SplitLink[A-Za-z0-9]{0,20}$`)

// NewInstance checks a name.
func NewInstance(name string) (Instance, error) {
	if !validName.MatchString(name) {
		return Instance{}, fmt.Errorf("%q is not a SplitLink installation's name", name)
	}
	return Instance{name}, nil
}

// folder asks Windows, not the environment, which any program of the user
// can change.
func folder(id *windows.KNOWNFOLDERID, fallback string) string {
	if p, err := windows.KnownFolderPath(id, 0); err == nil {
		return p
	}
	return fallback
}

// ProgramDir holds the service's program. Only administrators can change
// it: whoever could replace the program would have the service's rights.
func (i Instance) ProgramDir() string {
	return filepath.Join(folder(windows.FOLDERID_ProgramFiles, `C:\Program Files`), i.Name)
}

// Exe is the service's program.
func (i Instance) Exe() string { return filepath.Join(i.ProgramDir(), "splitlink.exe") }

// DataDir holds the rules, the log and what to restore after a crash.
func (i Instance) DataDir() string {
	return filepath.Join(folder(windows.FOLDERID_ProgramData, `C:\ProgramData`), i.Name)
}

func (i Instance) rulesDir() string { return filepath.Join(i.DataDir(), "rules") }

// RulesFile is the file the user may edit.
func (i Instance) RulesFile() string { return filepath.Join(i.rulesDir(), "config.json") }

// StateDir holds what to put back. Only the service writes there.
func (i Instance) StateDir() string { return filepath.Join(i.DataDir(), "state") }

// LogFile says what the service did.
func (i Instance) LogFile() string { return filepath.Join(i.DataDir(), "logs", "service.log") }

// query opens the service with only the rights every user has.
func (i Instance) query() (windows.SERVICE_STATUS_PROCESS, error) {
	var st windows.SERVICE_STATUS_PROCESS
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return st, err
	}
	defer windows.CloseServiceHandle(m)
	name, err := windows.UTF16PtrFromString(i.Name)
	if err != nil {
		return st, err
	}
	s, err := windows.OpenService(m, name, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return st, err
	}
	defer windows.CloseServiceHandle(s)
	var n uint32
	err = windows.QueryServiceStatusEx(s, windows.SC_STATUS_PROCESS_INFO, (*byte)(unsafe.Pointer(&st)), uint32(unsafe.Sizeof(st)), &n)
	return st, err
}

// Installed reports whether the service exists. Any user may ask.
func (i Instance) Installed() bool {
	_, err := i.query()
	return err == nil
}

// Running returns the service's process, or 0.
func (i Instance) Running() uint32 {
	st, err := i.query()
	if err != nil || st.CurrentState != windows.SERVICE_RUNNING {
		return 0
	}
	return st.ProcessId
}

// Call asks the service to carry out one command. A refusal is an
// *api.Error; the answer may then still say more.
func (i Instance) Call(ctx context.Context, q api.Request) (*api.Response, error) {
	if err := q.Validate(); err != nil {
		return nil, &api.Error{Code: api.CodeBadRequest, Text: err.Error()}
	}
	pid := i.Running()
	if pid == 0 {
		return nil, pipe.ErrNotRunning
	}
	return call(ctx, i.Name, pid, q)
}

func call(ctx context.Context, name string, pid uint32, q api.Request) (*api.Response, error) {
	line, err := json.Marshal(q)
	if err != nil {
		return nil, err
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
	}
	b, err := pipe.Call(ctx, name, pid, line, api.MaxLine)
	if err != nil {
		return nil, err
	}
	var out api.Response
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("the service's answer makes no sense: %w", err)
	}
	if out.Error != nil {
		return &out, out.Error
	}
	return &out, nil
}

// handler is the service as Windows sees it.
type handler struct {
	core *Core
	pipe string
	user string
}

// RunService runs the service's process. Windows starts it.
func (i Instance) RunService(user, version string) error {
	if ok, err := svc.IsWindowsService(); err != nil || !ok {
		return errors.New("only Windows starts this; use: splitlink service start")
	}
	h := &handler{core: NewCore(i.RulesFile(), i.StateDir(), i.LogFile(), version), pipe: i.Name, user: user}
	return svc.Run(i.Name, h)
}

func (h *handler) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending, WaitHint: 20000}
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	up, done := make(chan struct{}), make(chan error, 1)
	served := make(chan struct{})
	go func() {
		done <- h.core.Run(ctx, func() error {
			l, err := pipe.Listen(h.pipe, h.user)
			if err != nil {
				return err
			}
			go func() { defer close(served); h.serve(ctx, l) }()
			close(up)
			return nil
		})
	}()
	const accepts = svc.AcceptStop | svc.AcceptShutdown
	for {
		select {
		case <-up:
			up = nil
			status <- svc.Status{State: svc.Running, Accepts: accepts}
		case r := <-requests:
			switch r.Cmd {
			case svc.Interrogate:
				status <- r.CurrentStatus
			case svc.Stop:
				status <- svc.Status{State: svc.StopPending, WaitHint: 60000}
				cancel(nil)
			case svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: 60000}
				cancel(ErrShutdown)
			}
		case err := <-done:
			cancel(nil)
			if up == nil {
				<-served
			}
			if err != nil {
				return true, 1 // the log says why; Windows starts the service again
			}
			return false, 0
		}
	}
}

// serve answers the app until ctx ends. Routing goes on whatever happens
// to the pipe.
func (h *handler) serve(ctx context.Context, l *pipe.Listener) {
	for {
		err := l.Serve(ctx, api.MaxLine, h.core.Answer)
		for ctx.Err() == nil && err != nil {
			h.core.log.logf("error: the app cannot connect for the moment: %v", err)
			select {
			case <-ctx.Done():
			case <-time.After(5 * time.Second):
				l, err = pipe.Listen(h.pipe, h.user)
			}
		}
		if ctx.Err() != nil {
			return
		}
	}
}

// ---- installing ----

// SessionUser is the account signed in to this window's desktop. It can
// differ from the one an administrator prompt ran this program as.
func SessionUser() (sid, name string, err error) {
	var session uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &session); err != nil {
		return "", "", err
	}
	get := windows.NewLazySystemDLL("wtsapi32.dll").NewProc("WTSQuerySessionInformationW")
	text := func(class uintptr) (string, error) {
		var p *uint16
		var n uint32
		if ok, _, err := get.Call(0, uintptr(session), class, uintptr(unsafe.Pointer(&p)), uintptr(unsafe.Pointer(&n))); ok == 0 {
			return "", err
		}
		defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(p)))
		return windows.UTF16PtrToString(p), nil
	}
	const userName, domainName = 5, 7
	user, err := text(userName)
	if err != nil {
		return "", "", err
	}
	domain, err := text(domainName)
	if err != nil {
		return "", "", err
	}
	if user == "" {
		return "", "", errors.New("nobody is signed in to this desktop")
	}
	full := domain + `\` + user
	s, _, _, err := windows.LookupSID("", full)
	if err != nil {
		return "", "", fmt.Errorf("looking up %s: %w", full, err)
	}
	return s.String(), full, nil
}

// secureDir makes a folder that has exactly the given rights. A folder
// that is there already is only used if administrators own it: anyone can
// make folders in ProgramData, and one with a link inside would lead the
// service elsewhere.
func secureDir(path, dacl string) error {
	sd, err := windows.SecurityDescriptorFromString("O:BAG:BA" + dacl)
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	err = windows.CreateDirectory(p, &sa)
	if err == nil {
		return nil
	}
	if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return fmt.Errorf("creating %s: %w", path, err)
	}
	if ok, err := ours(path); err != nil {
		return err
	} else if !ok {
		return fmt.Errorf("%s is there already, and SplitLink did not make it. Look at what it is, move it away and try again", path)
	}
	list, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, list, nil)
}

// ours reports whether a path is a real folder that administrators own.
func ours(path string) (bool, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false, err
	}
	attr, err := windows.GetFileAttributes(p)
	if err != nil {
		return false, err
	}
	have, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false, err
	}
	owner, _, err := have.Owner()
	if err != nil {
		return false, err
	}
	trusted := owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) || owner.IsWellKnown(windows.WinLocalSystemSid)
	return trusted && attr&windows.FILE_ATTRIBUTE_DIRECTORY != 0 && attr&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0, nil
}

func (i Instance) makeFolders(user string) error {
	const admins = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	const read, readWrite = 0x1200a9, 0x12019f
	for _, d := range []struct{ path, dacl string }{
		{i.ProgramDir(), admins + "(A;OICI;0x1200a9;;;BU)"},
		{i.DataDir(), admins + fmt.Sprintf("(A;OICI;0x%x;;;%s)", read, user)},
		// The user may change the files in this folder, but not add, delete
		// or replace any, so none can be swapped for a link.
		{i.rulesDir(), admins + fmt.Sprintf("(A;;0x%x;;;%s)(A;OIIO;0x%x;;;%s)", read, user, readWrite, user)},
		{i.StateDir(), admins + fmt.Sprintf("(A;OICI;0x%x;;;%s)", read, user)},
	} {
		if err := secureDir(d.path, d.dacl); err != nil {
			return err
		}
	}
	return nil
}

// Setup is what Install needs to know.
type Setup struct {
	User string // SID of the account that may use the service
	// Files are the program's files. Without splitlink.exe among them, the
	// one that is there is used.
	Files []File
	// Rules are the rules to start with if the service has none ("" for
	// none).
	Rules string
	// Changes is the record of system-wide settings SplitLink changed
	// before ("" or missing for none); undoing them needs it.
	Changes string
	// KeepBoth also lets Windows keep several networks connected, like
	// `splitlink setup`. Uninstalling undoes it.
	KeepBoth bool
	Logf     func(format string, args ...any)
}

// File is one of the program's files.
type File struct {
	Name string
	Data []byte
}

// Self is the running program as a file to install, or nothing if it is
// the installed one.
func (i Instance) Self() ([]File, error) {
	exe, err := os.Executable()
	if err != nil || strings.EqualFold(exe, i.Exe()) {
		return nil, err
	}
	b, err := os.ReadFile(exe)
	return []File{{filepath.Base(i.Exe()), b}}, err
}

// Install copies the program and creates and starts the service. If it is
// installed already its program is replaced; the rules stay. Needs
// administrator rights.
func (i Instance) Install(s Setup) error {
	if _, err := windows.StringToSid(s.User); err != nil {
		return fmt.Errorf("%q is not a Windows account's SID: %w", s.User, err)
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	old, err := m.OpenService(i.Name)
	if err == nil {
		s.Logf("Stopping the installed service first.")
		err = stopService(old)
		old.Close()
	} else if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		old, err = nil, nil
	}
	if err != nil {
		return err
	}
	if err := i.makeFolders(s.User); err != nil {
		return err
	}
	for _, f := range s.Files {
		if f.Name != filepath.Base(f.Name) {
			return fmt.Errorf("%q is not a file name", f.Name)
		}
		if err := replaceFile(filepath.Join(i.ProgramDir(), f.Name), f.Data); err != nil {
			return err
		}
	}
	if len(s.Files) > 0 {
		s.Logf("Copied the program to %s", i.ProgramDir())
	}
	if _, err := os.Stat(i.RulesFile()); os.IsNotExist(err) && s.Rules != "" {
		if _, err := os.Stat(s.Rules); err == nil {
			if err := copyFile(s.Rules, i.RulesFile()); err != nil {
				return err
			}
			s.Logf("Copied your rules from %s to %s", s.Rules, i.RulesFile())
		}
	}
	changes := filepath.Join(i.DataDir(), filepath.Base(s.Changes))
	if _, err := os.Stat(changes); os.IsNotExist(err) && s.Changes != "" {
		if _, err := os.Stat(s.Changes); err == nil {
			if err := copyFile(s.Changes, changes); err != nil {
				return err
			}
		}
	}
	if s.KeepBoth {
		if changed, err := winpolicy.Apply(i.DataDir()); err != nil {
			return err
		} else if changed {
			s.Logf("Windows keeps several networks connected at once now.")
		}
	}
	args := []string{"service", "run", "--user", s.User}
	if i != Main {
		args = append(args, "--instance", i.Name)
	}
	cfg := mgr.Config{StartType: mgr.StartAutomatic, ErrorControl: mgr.ErrorNormal, DisplayName: i.Name,
		Description:  "Sends the apps you choose through the networks you choose, and puts everything back when it stops.",
		Dependencies: []string{"BFE", "nsi"}}
	if old != nil { // made again, so that every setting is this version's
		if err := i.deleteService(m); err != nil {
			return err
		}
	}
	sv, err := m.CreateService(i.Name, i.Exe(), cfg, args...)
	if err != nil {
		return fmt.Errorf("creating the service: %w", err)
	}
	defer sv.Close()
	// After a crash the service cleans up when it starts, so it must.
	err = sv.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 500 * time.Millisecond},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: time.Minute},
	}, 24*60*60)
	if err == nil {
		err = sv.SetRecoveryActionsOnNonCrashFailures(true)
	}
	if err != nil {
		return fmt.Errorf("setting what Windows does after a crash: %w", err)
	}
	return i.startService(sv)
}

func copyFile(from, to string) error {
	b, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	return replaceFile(to, b)
}

// replaceFile writes a file, whole or not at all.
func replaceFile(to string, data []byte) error {
	tmp := to + ".new"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	_, err = out.Write(data)
	err = errors.Join(err, out.Sync(), out.Close())
	for try := 0; err == nil; try++ {
		if err = os.Rename(tmp, to); err == nil {
			return nil
		}
		if try < 50 { // a program that has just ended is still locked for a moment
			err = nil
			time.Sleep(100 * time.Millisecond)
		}
	}
	os.Remove(tmp)
	return fmt.Errorf("writing %s: %w", to, err)
}

func waitFor(s *mgr.Service, want svc.State, d time.Duration) error {
	for end := time.Now().Add(d); ; time.Sleep(100 * time.Millisecond) {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == want {
			return nil
		}
		if want == svc.Running && st.State == svc.Stopped {
			return fmt.Errorf("the service stopped while starting (code %d)", max(st.Win32ExitCode, st.ServiceSpecificExitCode))
		}
		if time.Now().After(end) {
			return fmt.Errorf("the service did not get there within %s", d)
		}
	}
}

func stopService(s *mgr.Service) error {
	if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return fmt.Errorf("stopping the service: %w", err)
	}
	return waitFor(s, svc.Stopped, 90*time.Second)
}

func (i Instance) startService(s *mgr.Service) error {
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf("starting the service: %w", err)
	}
	if err := waitFor(s, svc.Running, 40*time.Second); err != nil {
		return fmt.Errorf("%w; see %s", err, i.LogFile())
	}
	return nil
}

// Control starts or stops the service. Stopping puts everything back.
// Needs administrator rights.
func (i Instance) Control(start bool) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(i.Name)
	if err != nil {
		return err
	}
	defer s.Close()
	if start {
		return i.startService(s)
	}
	return stopService(s)
}

func (i Instance) deleteService(m *mgr.Mgr) error {
	s, err := m.OpenService(i.Name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return err
	}
	err = s.Delete()
	s.Close()
	if err != nil {
		return fmt.Errorf("removing the service: %w", err)
	}
	for range 100 { // Windows waits until nobody looks at it any more
		if !i.Installed() {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("Windows still lists the service; close Services and Task Manager and try again")
}

// Uninstall stops the service, which puts everything back, and removes it
// and its files. The change made by `splitlink setup` is undone too. The
// rules stay unless rulesToo. Needs administrator rights.
func (i Instance) Uninstall(rulesToo bool, logf func(format string, args ...any)) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(i.Name)
	if err == nil {
		err = stopService(s)
		s.Close()
	} else if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		err = nil
	}
	if err != nil {
		return err
	}
	data, err := ours(i.DataDir())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if data { // a folder someone else made there is left alone
		if err := i.Recover(logf); err != nil {
			return fmt.Errorf("putting your settings back failed, so nothing was removed: %w", err)
		}
		if now, done, err := winpolicy.Undo(i.DataDir()); err != nil {
			return fmt.Errorf("undoing what `setup` changed failed, so nothing was removed: %w", err)
		} else if done {
			logf("Undid what `splitlink setup` changed. Windows' policy for several connections is %s.", now.Describe())
		}
	}
	if err := i.deleteService(m); err != nil {
		return err
	}
	logf("Stopped and removed the service.")
	var errs []error
	remove := func(path string) {
		var err error
		for range 30 { // the program that has just ended is still locked for a moment
			if err = os.RemoveAll(path); err == nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		errs = append(errs, err)
	}
	if data && rulesToo {
		remove(i.DataDir())
	} else if data {
		remove(i.StateDir())
		remove(filepath.Dir(i.LogFile()))
		if _, err := os.Stat(i.RulesFile()); err == nil {
			logf("Your rules are still in %s", i.RulesFile())
		} else {
			remove(i.DataDir())
		}
	}
	if self, _ := os.Executable(); strings.EqualFold(self, i.Exe()) {
		logf("Delete %s yourself: this program cannot delete itself while it runs.", i.ProgramDir())
	} else {
		remove(i.ProgramDir())
	}
	return errors.Join(errs...)
}

// Recover puts back what a service that was killed left behind. It does
// nothing while the service runs, and nothing if there is nothing to do.
func (i Instance) Recover(logf func(format string, args ...any)) error {
	dir := filepath.Join(i.StateDir(), "redirector")
	if redirect.Leftover(dir) {
		r, _, err := redirect.Open(dir)
		if err != nil {
			return err
		}
		if err := r.Close(); err != nil {
			return err
		}
		logf("Stopped the redirector and put its settings back.")
	}
	if left, err := netmgr.ReadSession(i.StateDir()); err != nil || left == nil {
		return err
	}
	n, rep, err := netmgr.Open(i.StateDir(), nil)
	if err != nil {
		return err
	}
	defer n.Close()
	if rep != nil {
		for _, l := range rep.Describe() {
			logf("%s", l)
		}
		if !rep.Complete && len(rep.Missing) == 0 {
			return errors.New("some network settings could not be put back")
		}
	}
	return nil
}
