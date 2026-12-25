//go:build windows

package setup

import (
	"fmt"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	shellLink   = windows.GUID{Data1: 0x00021401, Data4: [8]byte{0xC0, 0, 0, 0, 0, 0, 0, 0x46}}
	iShellLink  = windows.GUID{Data1: 0x000214F9, Data4: [8]byte{0xC0, 0, 0, 0, 0, 0, 0, 0x46}}
	iPersist    = windows.GUID{Data1: 0x0000010B, Data4: [8]byte{0xC0, 0, 0, 0, 0, 0, 0, 0x46}}
	createInst  = windows.NewLazySystemDLL("ole32.dll").NewProc("CoCreateInstance")
	inProcess   = uintptr(1)
	queryMethod = 0
	freeMethod  = 2
)

// object is a COM object: its first field points to its methods.
type object struct{ methods *[32]uintptr }

// call passes pointers on as numbers. The directive keeps what they point at
// alive and in one place meanwhile.
//
//go:uintptrescapes
func (o *object) call(method int, args ...uintptr) error {
	r, _, _ := syscall.SyscallN(o.methods[method], append([]uintptr{uintptr(unsafe.Pointer(o))}, args...)...)
	if int32(r) < 0 {
		return syscall.Errno(uint32(r))
	}
	return nil
}

// writeShortcut makes a .lnk file.
func writeShortcut(at, program, args, about string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED); err == nil {
		defer windows.CoUninitialize()
	}
	var link, file *object
	r, _, _ := createInst.Call(uintptr(unsafe.Pointer(&shellLink)), 0, inProcess, uintptr(unsafe.Pointer(&iShellLink)), uintptr(unsafe.Pointer(&link)))
	if int32(r) < 0 || link == nil {
		return fmt.Errorf("Windows cannot make shortcuts: %w", syscall.Errno(uint32(r)))
	}
	defer link.call(freeMethod)
	const setAbout, setFolder, setArgs, setPath = 7, 9, 11, 20 // IShellLinkW
	for _, s := range []struct {
		method int
		text   string
	}{{setPath, program}, {setArgs, args}, {setFolder, filepath.Dir(program)}, {setAbout, about}} {
		p, err := windows.UTF16PtrFromString(s.text)
		if err != nil {
			return err
		}
		if err := link.call(s.method, uintptr(unsafe.Pointer(p))); err != nil {
			return err
		}
	}
	if err := link.call(queryMethod, uintptr(unsafe.Pointer(&iPersist)), uintptr(unsafe.Pointer(&file))); err != nil {
		return err
	}
	defer file.call(freeMethod)
	p, err := windows.UTF16PtrFromString(at)
	if err != nil {
		return err
	}
	const save = 6 // IPersistFile
	return file.call(save, uintptr(unsafe.Pointer(p)), 1)
}
