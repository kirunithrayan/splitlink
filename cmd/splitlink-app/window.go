//go:build windows

package main

import (
	"context"
	"fmt"
	"reflect"
	"sync"
	"time"
	"unsafe"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
	"github.com/wailsapp/wails/v3/pkg/services/notifications"
	"golang.org/x/sys/windows"

	"splitlink/internal/api"
	"splitlink/internal/brand"
	"splitlink/internal/desktop"
	"splitlink/internal/service"
)

// UI ties the window, the tray icon and the notifications to the hub. Its
// exported methods are what the window may call (see calls.go).
type UI struct {
	inst  service.Instance
	hub   *desktop.Hub
	icons desktop.Icons
	app   *application.App
	win   *application.WebviewWindow
	tray  *application.SystemTray
	notes *notifications.NotificationService

	end      context.CancelFunc
	settings string // file

	mu       sync.Mutex
	prefs    desktop.Settings
	shown    desktop.Tray // what the tray icon shows
	quitting bool
	asking   bool // the question before quitting is open
	noted    int
}

func newUI(inst service.Instance, settingsFile string) *UI {
	return &UI{inst: inst, hub: desktop.NewHub(inst), settings: settingsFile, prefs: desktop.LoadSettings(settingsFile)}
}

// open makes the window, and the tray icon once the app runs.
func (u *UI) open(onlyTray bool) {
	u.win = u.app.Window.NewWithOptions(application.WebviewWindowOptions{
		Name: "main", Title: u.inst.Name, URL: "/",
		Width: 1040, Height: 720, MinWidth: 760, MinHeight: 520,
		Hidden:                     onlyTray,
		BackgroundColour:           application.NewRGB(0x1f, 0x2b, 0x37),
		DefaultContextMenuDisabled: true,
	})
	u.win.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) {
		u.mu.Lock()
		quitting, stay, hint := u.quitting, u.prefs.CloseToTray, !u.prefs.TrayHint
		u.mu.Unlock()
		if quitting {
			return
		}
		e.Cancel()
		if !stay {
			go u.askQuit()
			return
		}
		u.win.Hide()
		if hint {
			u.change(func(s *desktop.Settings) { s.TrayHint = true })
			u.notify(desktop.Notice{Title: "SplitLink is still here", Text: "Click its icon next to the clock to open it again. Routing goes on either way."})
		}
	})
	for ev, looking := range map[events.WindowEventType]bool{
		events.Common.WindowShow: true, events.Common.WindowRestore: true, events.Common.WindowUnMinimise: true,
		events.Common.WindowHide: false, events.Common.WindowMinimise: false,
	} {
		u.win.OnWindowEvent(ev, func(*application.WindowEvent) { u.hub.Look(looking) })
	}

	u.hub.OnState = func(s desktop.State) {
		u.app.Event.Emit("state", s)
		u.draw(desktop.NewTray(s), false)
	}
	u.hub.OnEvent = func(e api.Event) { u.app.Event.Emit("event", e) }
	u.hub.OnNotice = u.notify
	u.hub.Lost = u.prefs.Lost
	u.hub.OnLost = func(programs []string) { u.change(func(s *desktop.Settings) { s.Lost = programs }) }
	u.notes.OnNotificationResponse(func(notifications.NotificationResult) { u.show() })
	u.app.Event.OnApplicationEvent(events.Common.ApplicationStarted, func(*application.ApplicationEvent) {
		// Not earlier: Wails (3.2.0) accepts a menu before the icon has its
		// window, and then the menu never opens.
		u.tray = u.app.SystemTray.New()
		u.tray.OnClick(u.show)
		u.tray.OnDoubleClick(u.show)
		u.draw(desktop.NewTray(u.hub.State()), true)

		ctx, cancel := context.WithCancel(context.Background())
		u.end = cancel
		u.hub.Look(!onlyTray)
		go u.hub.Run(ctx)
	})
}

func (u *UI) show() {
	u.win.UnMinimise()
	u.win.Show()
	u.win.Focus()
	u.hub.Look(true)
}

// draw brings the tray icon up to date.
func (u *UI) draw(t desktop.Tray, always bool) {
	u.mu.Lock()
	if !always && reflect.DeepEqual(t, u.shown) {
		u.mu.Unlock()
		return
	}
	u.shown = t
	u.mu.Unlock()

	u.tray.SetIcon(brand.PNG(32, t.Mark))
	u.tray.SetTooltip(t.Tooltip)
	menu := u.app.NewMenu()
	u.fill(menu, t.Items)
	if len(t.Items) > 0 {
		menu.AddSeparator()
	}
	menu.Add("Open SplitLink").OnClick(func(*application.Context) { u.show() })
	menu.Add("Quit…").OnClick(func(*application.Context) { go u.askQuit() })
	u.tray.SetMenu(menu)
}

func (u *UI) fill(menu *application.Menu, items []desktop.Item) {
	for _, it := range items {
		switch {
		case it.Line:
			menu.AddSeparator()
		case it.Sub != nil:
			u.fill(menu.AddSubmenu(it.Label), it.Sub)
		case it.Disabled && !it.Checked:
			menu.Add(it.Label).SetEnabled(false)
		default:
			menu.AddCheckbox(it.Label, it.Checked).SetEnabled(!it.Disabled).OnClick(func(*application.Context) { go u.fromTray(it.Do) })
		}
	}
}

// fromTray carries out a click in the tray menu. The window may be closed,
// so a refusal becomes a notification.
func (u *UI) fromTray(q api.Request) {
	r := u.hub.Ask(context.Background(), q)
	why := ""
	if r.Error != nil {
		why = r.Error.Text
	}
	for _, m := range r.Moves {
		if m.Error != nil {
			why = m.Error.Text
		}
	}
	if why != "" {
		u.notify(desktop.Notice{Title: "Nothing was changed", Text: why})
	}
	// Windows ticked the line that was clicked, whatever came of it.
	u.draw(desktop.NewTray(u.hub.State()), true)
}

func (u *UI) notify(n desktop.Notice) {
	u.mu.Lock()
	on := u.prefs.Notifications
	u.noted++
	id := fmt.Sprintf("%d-%d", time.Now().Unix(), u.noted)
	u.mu.Unlock()
	if on {
		// Without it the window and its log still say the same.
		_ = u.notes.SendNotification(notifications.NotificationOptions{ID: id, Title: n.Title, Body: n.Text})
	}
}

// change changes the app's settings and saves them.
func (u *UI) change(f func(*desktop.Settings)) (desktop.Settings, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	next := u.prefs
	f(&next)
	if err := next.Save(u.settings); err != nil {
		return u.prefs, err
	}
	u.prefs = next
	return next, nil
}

// askQuit asks whether to stop routing too, and then ends the app.
func (u *UI) askQuit() {
	s := u.hub.State()
	if s.Service != desktop.Running || s.Status.Paused || len(s.Status.Apps) == 0 && s.Status.Default.Chosen == "" {
		u.quit()
		return
	}
	u.mu.Lock()
	again := u.asking
	u.asking = true
	u.mu.Unlock()
	if again {
		return
	}
	done := func() { u.mu.Lock(); u.asking = false; u.mu.Unlock() }
	d := u.app.Dialog.Question().SetTitle("Quit SplitLink").
		SetMessage("Do you want to stop routing too?\n\nRouting works without this app: your apps stay on their networks. If you stop it, every app uses Windows' own settings until you turn routing on again.")
	keep := d.AddButton("Keep routing")
	keep.OnClick(u.quit)
	d.AddButton("Stop routing").OnClick(func() {
		done()
		if r := u.hub.Ask(context.Background(), api.Request{Cmd: api.CmdStop}); r.Error != nil {
			u.app.Dialog.Error().SetTitle("SplitLink").SetMessage("Routing could not be stopped: " + r.Error.Text).Show()
			return
		}
		u.quit()
	})
	cancel := d.AddButton("Cancel")
	cancel.OnClick(done)
	d.SetDefaultButton(keep).SetCancelButton(cancel).Show()
}

func (u *UI) quit() {
	u.mu.Lock()
	u.quitting = true
	u.mu.Unlock()
	if u.end != nil {
		u.end()
	}
	u.app.Quit()
}

var dwmSet = windows.NewLazySystemDLL("dwmapi.dll").NewProc("DwmSetWindowAttribute")

// paint gives the title bar the window's colours.
func (u *UI) paint(dark bool) {
	hwnd := uintptr(u.win.NativeWindow())
	if hwnd == 0 {
		return
	}
	const darkMode, captionColour, textColour = 20, 35, 36
	bar, text, night := uint32(0x00f1ece6), uint32(0x002b2015), uint32(0) // 0x00BBGGRR
	if dark {
		bar, text, night = 0x002b2117, 0x00f5f0ea, 1
	}
	for attr, v := range map[uintptr]*uint32{darkMode: &night, captionColour: &bar, textColour: &text} {
		dwmSet.Call(hwnd, attr, uintptr(unsafe.Pointer(v)), 4)
	}
}
