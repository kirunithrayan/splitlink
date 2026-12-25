//go:build windows

package netinfo

import (
	"sync"

	"golang.org/x/sys/windows"
)

var changes struct {
	once     sync.Once
	callback uintptr

	mu  sync.Mutex
	all map[chan struct{}]bool
}

// Changes sends on changed whenever Windows adds, removes or changes a
// network, and once at the start. Several changes in a row can count as one.
// Call stop when it is no longer needed.
func Changes() (changed <-chan struct{}, stop func(), err error) {
	changes.once.Do(func() {
		changes.callback = windows.NewCallback(func(_, _, _ uintptr) uintptr { // on one of Windows' threads
			changes.mu.Lock()
			defer changes.mu.Unlock()
			for c := range changes.all {
				select {
				case c <- struct{}{}:
				default: // it has not looked at the last one yet
				}
			}
			return 0
		})
		changes.all = map[chan struct{}]bool{}
	})
	c := make(chan struct{}, 1)
	forget := func() {
		changes.mu.Lock()
		defer changes.mu.Unlock()
		delete(changes.all, c)
	}
	changes.mu.Lock()
	changes.all[c] = true
	changes.mu.Unlock()
	var h windows.Handle
	if err := windows.NotifyIpInterfaceChange(windows.AF_UNSPEC, changes.callback, nil, true, &h); err != nil {
		forget()
		return nil, nil, err
	}
	var once sync.Once
	return c, func() {
		once.Do(func() {
			windows.CancelMibChangeNotify2(h) // waits for a callback that is running
			forget()
		})
	}, nil
}
