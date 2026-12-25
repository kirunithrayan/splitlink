//go:build windows

package setup

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"splitlink/internal/service"
)

// desktopUser returns the rights the desktop runs with: those of the person
// who sits there, without administrator rights. Setup itself may run as
// another account.
func desktopUser() (windows.Token, error) {
	var pid uint32
	hwnd, _, _ := windows.NewLazySystemDLL("user32.dll").NewProc("GetShellWindow").Call()
	if _, err := windows.GetWindowThreadProcessId(windows.HWND(hwnd), &pid); err != nil || pid == 0 {
		return 0, errors.New("Windows' desktop is not running")
	}
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(p)
	var t windows.Token
	err = windows.OpenProcessToken(p, windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY, &t)
	return t, err
}

// AsUser starts a program with the rights of the person at the desktop.
func AsUser(program, args string) error {
	from, err := desktopUser()
	if err != nil {
		return err
	}
	defer from.Close()
	var token windows.Token
	const rights = windows.TOKEN_QUERY | windows.TOKEN_ASSIGN_PRIMARY | windows.TOKEN_DUPLICATE | windows.TOKEN_ADJUST_DEFAULT | windows.TOKEN_ADJUST_SESSIONID
	if err := windows.DuplicateTokenEx(from, rights, nil, windows.SecurityImpersonation, windows.TokenPrimary, &token); err != nil {
		return err
	}
	defer token.Close()
	var env *uint16
	if err := windows.CreateEnvironmentBlock(&env, token, false); err != nil {
		return err
	}
	defer windows.DestroyEnvironmentBlock(env)
	line, err := windows.UTF16FromString(strings.TrimSpace(`"` + program + `" ` + args))
	if err != nil {
		return err
	}
	exe, err := windows.UTF16PtrFromString(program)
	if err != nil {
		return err
	}
	dir, err := windows.UTF16PtrFromString(filepath.Dir(program))
	if err != nil {
		return err
	}
	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	ok, _, err := windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateProcessWithTokenW").Call(uintptr(token), 0,
		uintptr(unsafe.Pointer(exe)), uintptr(unsafe.Pointer(&line[0])), windows.CREATE_UNICODE_ENVIRONMENT,
		uintptr(unsafe.Pointer(env)), uintptr(unsafe.Pointer(dir)), uintptr(unsafe.Pointer(&si)), uintptr(unsafe.Pointer(&pi)))
	if ok == 0 {
		return fmt.Errorf("starting %s: %w", program, err)
	}
	windows.CloseHandle(pi.Thread)
	return windows.CloseHandle(pi.Process)
}

// OpenPage opens a web page in the user's browser.
func OpenPage(url string) error {
	if !strings.HasPrefix(url, "https://") || strings.ContainsAny(url, "\" ") {
		return fmt.Errorf("%q is not a web page", url)
	}
	win, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		return err
	}
	return AsUser(filepath.Join(win, "explorer.exe"), `"`+url+`"`)
}

// forgetUser removes what the app and Windows keep about SplitLink for the
// person at the desktop. It works with that person's rights, so a link in
// one of the folders cannot lead it anywhere they could not go themselves.
func forgetUser(i service.Instance, settingsToo bool) error {
	t, err := desktopUser()
	if err != nil {
		return err
	}
	defer t.Close()
	who, err := t.GetTokenUser()
	if err != nil {
		return err
	}
	local, err := t.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil {
		return err
	}
	roaming, err := t.KnownFolderPath(windows.FOLDERID_RoamingAppData, 0)
	if err != nil {
		return err
	}
	var as windows.Token
	if err := windows.DuplicateTokenEx(t, windows.TOKEN_QUERY|windows.TOKEN_IMPERSONATE, nil, windows.SecurityImpersonation, windows.TokenImpersonation, &as); err != nil {
		return err
	}
	defer as.Close()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.SetThreadToken(nil, as); err != nil {
		return err
	}
	defer windows.RevertToSelf()

	hive, err := registry.OpenKey(registry.USERS, who.User.Sid.String(), registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return err
	}
	defer hive.Close()
	errs := []error{forgetKeys(hive, i.Name, appPath(i))}
	folders := []string{filepath.Join(local, i.Name)}
	if settingsToo {
		folders = append(folders, filepath.Join(roaming, i.Name))
	}
	icons, _ := filepath.Glob(filepath.Join(local, "Temp", i.Name+"{*}.png"))
	for _, f := range append(folders, icons...) {
		var err error
		for range 50 { // the window's processes need a moment to end
			if err = os.RemoveAll(f); err == nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// forgetKeys removes the registry entries of the app called name in a
// user's hive: starting with Windows and notifications.
func forgetKeys(hive registry.Key, name, app string) error {
	var errs []error
	const run = `Software\Microsoft\Windows\CurrentVersion\`
	for _, key := range []string{run + "Run", run + `Explorer\StartupApproved\Run`} {
		k, err := registry.OpenKey(hive, key, registry.SET_VALUE)
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if err == nil {
			err = k.DeleteValue(name)
			k.Close()
		}
		if !errors.Is(err, registry.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	const classes = `Software\Classes\CLSID`
	if k, err := registry.OpenKey(hive, classes, registry.ENUMERATE_SUB_KEYS); err == nil {
		ids, _ := k.ReadSubKeyNames(-1)
		k.Close()
		for _, id := range ids {
			s, err := registry.OpenKey(hive, classes+`\`+id+`\LocalServer32`, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			v, _, _ := s.GetStringValue("")
			s.Close()
			if strings.Contains(strings.ToLower(v), strings.ToLower(app)) {
				errs = append(errs, deleteTree(hive, classes+`\`+id))
			}
		}
	}
	for _, key := range []string{`Software\Classes\AppUserModelId\` + name, `Software\` + name, run + `Notifications\Settings\` + name} {
		errs = append(errs, deleteTree(hive, key))
	}
	return errors.Join(errs...)
}

// deleteTree deletes a key and all below it. A missing one is fine.
func deleteTree(root registry.Key, path string) error {
	k, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	subs, err := k.ReadSubKeyNames(-1)
	k.Close()
	if err != nil {
		return err
	}
	for _, s := range subs {
		if err := deleteTree(root, path+`\`+s); err != nil {
			return err
		}
	}
	return registry.DeleteKey(root, path)
}
