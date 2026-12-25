//go:build windows

package desktop

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"

	"splitlink/internal/service"
)

// The only things the app runs with administrator rights. Each is a
// command of splitlink.exe, and Windows asks the user first.
var elevated = map[string]string{
	"install": "service install",
	"start":   "service start",
	"restore": "restore",
}

// ErrDeclined means that the user said no to Windows' question.
var ErrDeclined = errors.New("Windows was not given permission, so nothing was changed")

var shellExecuteEx = windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")

type shellExecuteInfo struct {
	size         uint32
	mask         uint32
	hwnd         windows.HWND
	verb         *uint16
	file         *uint16
	params       *uint16
	dir          *uint16
	show         int32
	instApp      windows.Handle
	idList       uintptr
	class        *uint16
	keyClass     windows.Handle
	hotKey       uint32
	iconOrScreen windows.Handle
	process      windows.Handle
}

// Tool finds splitlink.exe: the installed one, or the one next to the app.
func Tool(installed string) (string, error) {
	if _, err := os.Stat(installed); err == nil {
		return installed, nil
	}
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	near := filepath.Join(filepath.Dir(self), "splitlink.exe")
	if _, err := os.Stat(near); err != nil {
		return "", fmt.Errorf("splitlink.exe is missing. It belongs next to the app, in %s", filepath.Dir(near))
	}
	return near, nil
}

// Elevate runs one of the commands above for an installation and waits for
// it. Windows shows its question over the window hwnd.
func Elevate(hwnd uintptr, tool string, inst service.Instance, what string) error {
	args, ok := elevated[what]
	if !ok {
		return fmt.Errorf("there is no %q", what)
	}
	if inst != service.Main { // tests; NewInstance checked the name
		args = "--instance " + inst.Name + " " + args
	}
	runtime.LockOSThread() // the shell uses COM
	defer runtime.UnlockOSThread()
	if err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED); err == nil {
		defer windows.CoUninitialize()
	}
	str := func(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }
	const (
		noCloseProcess = 0x40
		noAsync        = 0x100
	)
	in := shellExecuteInfo{mask: noCloseProcess | noAsync, hwnd: windows.HWND(hwnd), verb: str("runas"), file: str(tool), params: str(args),
		dir: str(filepath.Dir(tool)), show: windows.SW_HIDE}
	in.size = uint32(unsafe.Sizeof(in))
	if ok, _, err := shellExecuteEx.Call(uintptr(unsafe.Pointer(&in))); ok == 0 {
		if errors.Is(err, windows.ERROR_CANCELLED) {
			return ErrDeclined
		}
		return err
	}
	if in.process == 0 {
		return nil
	}
	defer windows.CloseHandle(in.process)
	windows.WaitForSingleObject(in.process, windows.INFINITE)
	var code uint32
	if err := windows.GetExitCodeProcess(in.process, &code); err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("it did not work. To see why, run this in an administrator's terminal: & \"%s\" %s", tool, args)
	}
	return nil
}
