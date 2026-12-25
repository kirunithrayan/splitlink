//go:build windows

// Package setup installs and removes SplitLink: the app and the service,
// the Start menu entry and the entry in Windows' list of apps. Installing
// and removing need administrator rights.
package setup

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"splitlink/internal/brand"
	"splitlink/internal/protect"
	"splitlink/internal/service"
	"splitlink/internal/winpolicy"
)

// Files next to splitlink.exe in the program's folder.
const (
	App      = "splitlink-app.exe"
	Remover  = "uninstall.exe"
	Licences = "licences.txt"
)

// Home is SplitLink's page.
const Home = "https://github.com/kirunithrayan/splitlink"

const uninstallKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\`

// Options is what Install needs to know.
type Options struct {
	User  string         // SID of the account that may use SplitLink
	Files []service.File // the program
	// Data is the folder a SplitLink that was used without setup kept its
	// rules in ("" or missing for none).
	Data     string
	KeepBoth bool // see service.Setup
	Logf     func(format string, args ...any)
}

func appPath(i service.Instance) string { return filepath.Join(i.ProgramDir(), App) }

// args names the installation, if it is not the usual one.
func args(i service.Instance) string {
	if i == service.Main {
		return ""
	}
	return "--instance " + i.Name
}

// Installed returns the version setup installed before, or "".
func Installed(i service.Instance) string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, uninstallKey+i.Name, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, _ := k.GetStringValue("DisplayVersion")
	return v
}

// Install installs SplitLink or replaces an older version, and keeps the
// rules. If a first installation fails, what it did is undone. wasOpen
// says whether the app was open and had to be closed.
func Install(i service.Instance, o Options) (wasOpen bool, err error) {
	before := i.Installed()
	if wasOpen, err = CloseApp(i); err != nil {
		return wasOpen, err
	}
	s := service.Setup{User: o.User, Files: o.Files, KeepBoth: o.KeepBoth, Logf: o.Logf}
	if o.Data != "" {
		s.Rules, s.Changes = filepath.Join(o.Data, "config.json"), filepath.Join(o.Data, winpolicy.ChangesFile)
	}
	if err = i.Install(s); err == nil {
		o.Logf("The service runs.")
		if err = addShortcut(i); err == nil {
			err = register(i, o.Files)
		}
	}
	if err != nil && !before {
		o.Logf("That did not work, so what was done is undone.")
		if e := Uninstall(i, false, o.Logf); e != nil {
			err = errors.Join(err, fmt.Errorf("undoing it: %w", e))
		}
	}
	return wasOpen, err
}

func shortcut(i service.Instance) (string, error) {
	dir, err := windows.KnownFolderPath(windows.FOLDERID_CommonPrograms, 0)
	return filepath.Join(dir, i.Name+".lnk"), err
}

func addShortcut(i service.Instance) error {
	at, err := shortcut(i)
	if err != nil {
		return err
	}
	if err := writeShortcut(at, appPath(i), args(i), "Choose the network of every app"); err != nil {
		return fmt.Errorf("adding SplitLink to the Start menu: %w", err)
	}
	return nil
}

// register lists SplitLink among Windows' installed apps.
func register(i service.Instance, files []service.File) error {
	size := 0
	for _, f := range files {
		size += len(f.Data)
	}
	remove := `"` + filepath.Join(i.ProgramDir(), Remover) + `" ` + args(i)
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, uninstallKey+i.Name, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	var errs []error
	for name, v := range map[string]string{
		"DisplayName": i.Name, "DisplayVersion": brand.Version, "Publisher": "SplitLink", "URLInfoAbout": Home,
		"DisplayIcon": appPath(i), "InstallLocation": i.ProgramDir(), "InstallDate": time.Now().Format("20060102"),
		"UninstallString": strings.TrimSpace(remove), "QuietUninstallString": strings.TrimSpace(remove) + " --quiet",
	} {
		errs = append(errs, k.SetStringValue(name, v))
	}
	for name, v := range map[string]uint32{"EstimatedSize": uint32(size >> 10), "NoModify": 1, "NoRepair": 1} {
		errs = append(errs, k.SetDWordValue(name, v))
	}
	return errors.Join(errs...)
}

// running lists the app's processes.
func running(i service.Instance) []protect.Process {
	all, _ := protect.Processes(func(name string) bool { return strings.EqualFold(name, App) })
	var out []protect.Process
	for _, p := range all {
		if strings.EqualFold(p.Path, appPath(i)) {
			out = append(out, p)
		}
	}
	return out
}

// CloseApp ends the app, and says whether it was open. Routing goes on: it
// is the service's work.
func CloseApp(i service.Instance) (wasOpen bool, err error) {
	if len(running(i)) == 0 {
		return false, nil
	}
	gone := func(d time.Duration) bool {
		for end := time.Now().Add(d); ; time.Sleep(100 * time.Millisecond) {
			if len(running(i)) == 0 {
				return true
			}
			if time.Now().After(end) {
				return false
			}
		}
	}
	if AsUser(appPath(i), strings.TrimSpace("--quit "+args(i))) == nil && gone(6*time.Second) {
		return true, nil
	}
	for _, p := range running(i) {
		if h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, p.PID); err == nil {
			windows.TerminateProcess(h, 0)
			windows.CloseHandle(h)
		}
	}
	if !gone(5 * time.Second) {
		return true, errors.New("SplitLink's window could not be closed. Quit it from its icon next to the clock and try again")
	}
	return true, nil
}

// OpenApp opens the app with the user's own rights.
func OpenApp(i service.Instance, onlyTray bool) error {
	a := args(i)
	if onlyTray {
		a += " --tray"
	}
	return AsUser(appPath(i), strings.TrimSpace(a))
}

// Uninstall removes SplitLink and everything it added, after the service
// has put the network settings back. The rules and the app's settings stay
// unless rulesToo. If the settings cannot be put back, nothing is removed.
func Uninstall(i service.Instance, rulesToo bool, logf func(format string, args ...any)) error {
	if _, err := CloseApp(i); err != nil {
		return err
	}
	back, err := stepAside(i)
	if err != nil {
		return err
	}
	err = i.Uninstall(rulesToo, logf)
	if err != nil && i.Installed() {
		back()
		return err
	}
	errs := []error{err}
	if at, err := shortcut(i); err != nil {
		errs = append(errs, err)
	} else if err := os.Remove(at); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	if err := registry.DeleteKey(registry.LOCAL_MACHINE, uninstallKey+i.Name); err != nil && !errors.Is(err, registry.ErrNotExist) {
		errs = append(errs, err)
	}
	if err := forgetUser(i, rulesToo); err != nil {
		errs = append(errs, fmt.Errorf("removing the app's own settings: %w", err))
	}
	return errors.Join(errs...)
}

// stepAside moves this program out of the program's folder if it runs from
// there, because Windows does not delete a running program. It is deleted
// at the next restart. back undoes the move.
func stepAside(i service.Instance) (back func(), err error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	win, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		return nil, err
	}
	if err := os.Chdir(win); err != nil { // the folder must not be in use either
		return nil, err
	}
	if !strings.EqualFold(filepath.Dir(self), i.ProgramDir()) {
		return func() {}, nil
	}
	to := filepath.Join(win, "Temp", fmt.Sprintf("%s-uninstall-%d.exe", i.Name, os.Getpid()))
	if err := os.Rename(self, to); err != nil {
		return nil, fmt.Errorf("moving the uninstaller out of the way: %w", err)
	}
	p, err := windows.UTF16PtrFromString(to)
	if err == nil {
		err = windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
	}
	if err != nil {
		os.Rename(to, self)
		return nil, err
	}
	return func() { os.Rename(to, self) }, nil
}
