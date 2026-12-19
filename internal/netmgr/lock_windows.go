//go:build windows

package netmgr

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// Lock is an exclusive lock on the state directory, held for the life of a
// SplitLink process that may change network settings. Windows releases it
// when the process exits for any reason, including a crash, so:
//   - lock taken + session file present  => the previous process crashed
//   - lock busy                          => another SplitLink is running
type Lock struct{ h windows.Handle }

// ErrLocked means another SplitLink process holds the lock.
var ErrLocked = errors.New("another SplitLink process is running (state directory is locked)")

// AcquireLock opens dir\lock with no sharing allowed.
func AcquireLock(dir string) (*Lock, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	p, err := windows.UTF16PtrFromString(filepath.Join(dir, "lock"))
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil,
		windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		if errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			return nil, ErrLocked
		}
		return nil, fmt.Errorf("lock %s: %w", dir, err)
	}
	return &Lock{h: h}, nil
}

// LockBusy reports whether another process holds the lock, without keeping it.
func LockBusy(dir string) bool {
	l, err := AcquireLock(dir)
	if err != nil {
		return errors.Is(err, ErrLocked)
	}
	l.Release()
	return false
}

// Release frees the lock.
func (l *Lock) Release() {
	if l != nil && l.h != 0 {
		windows.CloseHandle(l.h)
		l.h = 0
	}
}
