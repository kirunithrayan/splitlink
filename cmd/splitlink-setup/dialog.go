//go:build windows

package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"splitlink/internal/setup"
)

// Buttons. Windows gives idCancel for Esc and the X.
const (
	idCancel = 2
	idYes    = 6
	idNo     = 7
	idClose  = 8
	idTick   = 50 // not a button: tick ended the dialog
	idFirst  = 100
)

const (
	iconSplitLink = 1 // the program's own
	iconWarning   = 0xFFFF
	iconError     = 0xFFFE
)

type button struct {
	id   int
	text string // with links, the part after a line break is smaller
}

// dialog is one of Windows' task dialogs. Texts may hold <a href> links;
// anything that is not setup's own text goes through plain first.
type dialog struct {
	icon            uintptr // 0: SplitLink's
	title, text     string
	more, moreLabel string // behind a small arrow
	footer          string
	check           string
	checked         bool
	links           bool // buttons are big and one below the other
	buttons         []button
	busy            bool              // a moving bar, and no way out but tick
	stay            func(id int) bool // the button does not end the dialog
	tick            func() bool       // called five times a second; true ends the dialog
	live            func() string     // the newest text
}

// plain keeps text from being read as a link.
func plain(s string) string { return strings.ReplaceAll(s, "<", "‹") }

var (
	taskDialog  = windows.NewLazySystemDLL("comctl32.dll").NewProc("TaskDialogIndirect")
	sendMessage = windows.NewLazySystemDLL("user32.dll").NewProc("SendMessageW")
	onDialog    = windows.NewCallback(event)
	open        *dialog // the one on screen; there is never more than one
	ended       bool    // by tick
	shownText   string
)

const (
	sendClick       = 0x400 + 102
	sendMarquee     = 0x400 + 107
	sendText        = 0x400 + 108
	sendEnable      = 0x400 + 111
	evCreated       = 0
	evButton        = 2
	evLink          = 3
	evTimer         = 4
	flagLinks       = 0x1
	flagEsc         = 0x8
	flagBigButtons  = 0x10
	flagChecked     = 0x100
	flagMarquee     = 0x400
	flagTimer       = 0x800
	stayOpen        = 1 // S_FALSE
	dialogWidth     = 260
	taskDialogBytes = 160
)

func event(hwnd, msg, w, l, _ uintptr) uintptr {
	d := open
	switch msg {
	case evCreated:
		if d.busy {
			sendMessage.Call(hwnd, sendMarquee, 1, 30)
			sendMessage.Call(hwnd, sendEnable, idCancel, 0)
		}
	case evButton:
		if ended {
			return 0
		}
		if d.busy || d.stay != nil && d.stay(int(w)) {
			return stayOpen
		}
	case evLink:
		_ = setup.OpenPage(windows.UTF16PtrToString(*(**uint16)(unsafe.Pointer(&l))))
	case evTimer:
		if d.live != nil {
			if s := d.live(); s != shownText {
				shownText = s
				p, _ := windows.UTF16PtrFromString(s)
				sendMessage.Call(hwnd, sendText, 0, uintptr(unsafe.Pointer(p)))
			}
		}
		if !ended && d.tick != nil && d.tick() {
			ended = true
			if d.busy {
				sendMessage.Call(hwnd, sendEnable, idCancel, 1)
			}
			sendMessage.Call(hwnd, sendClick, uintptr(d.buttons[len(d.buttons)-1].id), 0)
		}
	}
	return 0
}

// ask shows a dialog and returns the button that ended it.
func ask(d dialog) (id int, checked bool, err error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	open, ended, shownText = &d, false, d.text

	// TASKDIALOGCONFIG has no gaps between its fields, unlike a Go struct.
	var c, list []byte
	var keep [][]uint16
	u32 := func(v uint32) { c = binary.LittleEndian.AppendUint32(c, v) }
	ptr := func(v uintptr) { c = binary.LittleEndian.AppendUint64(c, uint64(v)) }
	str := func(s string) uintptr {
		if s == "" {
			return 0
		}
		b, e := windows.UTF16FromString(s)
		if e != nil {
			err = e
			return 0
		}
		keep = append(keep, b)
		return uintptr(unsafe.Pointer(&b[0]))
	}
	for _, b := range d.buttons {
		list = binary.LittleEndian.AppendUint32(list, uint32(b.id))
		list = binary.LittleEndian.AppendUint64(list, uint64(str(b.text)))
	}
	flags := uint32(flagLinks)
	if d.links {
		flags |= flagBigButtons
	}
	if d.checked {
		flags |= flagChecked
	}
	if d.busy {
		flags |= flagMarquee
	} else {
		flags |= flagEsc
	}
	if d.tick != nil || d.live != nil {
		flags |= flagTimer
	}
	icon := d.icon
	if icon == 0 {
		icon = iconSplitLink
	}
	var self windows.Handle
	if err := windows.GetModuleHandleEx(windows.GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, nil, &self); err != nil {
		return 0, false, err
	}
	u32(taskDialogBytes)
	ptr(0) // no window above it
	ptr(uintptr(self))
	u32(flags)
	u32(0) // no ready-made buttons
	ptr(str(inst.Name + " Setup"))
	ptr(icon)
	ptr(str(d.title))
	ptr(str(d.text))
	u32(uint32(len(d.buttons)))
	ptr(uintptr(unsafe.Pointer(&list[0])))
	u32(uint32(d.buttons[0].id))
	u32(0) // no round buttons
	ptr(0)
	u32(0)
	ptr(str(d.check))
	ptr(str(d.more))
	ptr(str(d.moreLabel)) // when open
	ptr(str(d.moreLabel)) // when closed
	ptr(0)
	ptr(str(d.footer))
	ptr(onDialog)
	ptr(0)
	u32(dialogWidth)
	if err != nil {
		return 0, false, err
	}
	if len(c) != taskDialogBytes {
		return 0, false, fmt.Errorf("the dialog has %d bytes", len(c))
	}
	var pressed, ticked int32
	r, _, _ := taskDialog.Call(uintptr(unsafe.Pointer(&c[0])), uintptr(unsafe.Pointer(&pressed)), 0, uintptr(unsafe.Pointer(&ticked)))
	runtime.KeepAlive(keep)
	runtime.KeepAlive(list)
	if int32(r) < 0 {
		return 0, false, fmt.Errorf("Windows could not show setup's window: %w", syscall.Errno(uint32(r)))
	}
	if ended {
		return idTick, ticked != 0, nil
	}
	return int(pressed), ticked != 0, nil
}

// work does something that takes a while and shows how far it is.
func work(title string, f func(say func(string)) error) error {
	if quiet {
		return f(func(string) {})
	}
	var mu sync.Mutex
	var err error
	text, done := "Please wait…", false
	go func() {
		e := f(func(s string) { mu.Lock(); text = plain(s); mu.Unlock() })
		mu.Lock()
		err, done = e, true
		mu.Unlock()
	}()
	finished := func() bool { mu.Lock(); defer mu.Unlock(); return done }
	_, _, shown := ask(dialog{title: title, text: text, busy: true, buttons: []button{{idCancel, "Cancel"}},
		tick: finished, live: func() string { mu.Lock(); defer mu.Unlock(); return text }})
	if shown != nil { // go on without the window
		fmt.Fprintln(os.Stderr, "error:", shown)
		for !finished() {
			windows.SleepEx(100, false)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	return err
}
