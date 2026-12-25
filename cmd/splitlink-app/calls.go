//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/wailsapp/wails/v3/pkg/application"
	"golang.org/x/sys/windows"

	"splitlink/internal/api"
	"splitlink/internal/appinfo"
	"splitlink/internal/desktop"
	"splitlink/internal/protect"
	"splitlink/internal/service"
)

// What the window may call. ui/src/bridge.ts is the other side.

// State returns what the window shows. Later states come as events.
func (u *UI) State() desktop.State { return u.hub.State() }

// Ask sends one command to the service, which checks it.
func (u *UI) Ask(ctx context.Context, q api.Request) *api.Response { return u.hub.Ask(ctx, q) }

func (u *UI) protection(ctx context.Context) *api.Protection {
	return u.hub.Ask(ctx, api.Request{Cmd: api.CmdProtected}).Protection
}

// Programs lists what runs now.
func (u *UI) Programs(ctx context.Context) ([]desktop.Program, error) {
	return desktop.Programs(u.protection(ctx))
}

// Icon returns a program's icon as a data URL, or "".
func (u *UI) Icon(program string, foundAt []string) string { return u.icons.Get(program, foundAt) }

// Browse lets the user choose a program's file.
func (u *UI) Browse(ctx context.Context) (*desktop.Program, error) {
	path, err := u.app.Dialog.OpenFile().SetTitle("Choose a program").AddFilter("Programs (*.exe)", "*.exe").
		AttachToWindow(u.win).PromptForSingleSelection()
	if err != nil || path == "" {
		return nil, chosen(err)
	}
	if !strings.EqualFold(filepath.Ext(path), ".exe") {
		return nil, errors.New("choose the program's .exe file")
	}
	list := protect.Shipped()
	if p := u.protection(ctx); p != nil {
		list = list.With(p.Added, p.Removed)
	}
	return &desktop.Program{Name: appinfo.Name(path), Path: path, Protected: list.Program(path)}, nil
}

// chosen: closing a file dialog is not an error.
func chosen(err error) error {
	if err == nil || strings.Contains(strings.ToLower(err.Error()), "cancel") {
		return nil
	}
	return err
}

const rulesFilter = "SplitLink rules (*.json)"

// ExportRules writes the rules to a file the user chooses, and returns its
// path.
func (u *UI) ExportRules(ctx context.Context) (string, error) {
	r := u.hub.Ask(ctx, api.Request{Cmd: api.CmdExport})
	if r.Error != nil {
		return "", r.Error
	}
	path, err := u.app.Dialog.SaveFile().SetFilename("splitlink-rules.json").AddFilter(rulesFilter, "*.json").
		AttachToWindow(u.win).PromptForSingleSelection()
	if err != nil || path == "" {
		return "", chosen(err)
	}
	if filepath.Ext(path) == "" {
		path += ".json"
	}
	return path, os.WriteFile(path, []byte(r.Rules), 0o644)
}

// RulesText is a file with exported rules.
type RulesText struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

// OpenRules reads a file with exported rules. The service only ever gets
// its content.
func (u *UI) OpenRules() (*RulesText, error) {
	path, err := u.app.Dialog.OpenFile().SetTitle("Choose exported rules").AddFilter(rulesFilter, "*.json").
		AttachToWindow(u.win).PromptForSingleSelection()
	if err != nil || path == "" {
		return nil, chosen(err)
	}
	if st, err := os.Stat(path); err != nil {
		return nil, err
	} else if st.Size() > 1<<20 {
		return nil, errors.New("the file is too big to be SplitLink's rules")
	}
	b, err := os.ReadFile(path)
	return &RulesText{filepath.Base(path), string(b)}, err
}

// Settings are the app's settings as the window shows them.
type Settings struct {
	desktop.Settings
	StartWithWindows bool `json:"startWithWindows"`
}

// Settings returns the app's settings.
func (u *UI) Settings() Settings {
	on, _ := u.app.Autostart.IsEnabled()
	u.mu.Lock()
	defer u.mu.Unlock()
	return Settings{u.prefs, on}
}

// SetSettings changes them.
func (u *UI) SetSettings(s Settings) (Settings, error) {
	if on, err := u.app.Autostart.IsEnabled(); err != nil {
		return u.Settings(), err
	} else if on != s.StartWithWindows {
		if s.StartWithWindows {
			args := []string{onlyTray}
			if u.inst != service.Main {
				args = append(args, instance, u.inst.Name)
			}
			err = u.app.Autostart.EnableWithOptions(application.AutostartOptions{Identifier: u.inst.Name, Arguments: args})
		} else {
			err = u.app.Autostart.Disable()
		}
		if err != nil {
			return u.Settings(), err
		}
	}
	_, err := u.change(func(p *desktop.Settings) {
		hint := p.TrayHint
		*p = s.Settings
		p.TrayHint = hint
	})
	return u.Settings(), err
}

// SetTheme gives the title bar the page's colours.
func (u *UI) SetTheme(dark bool) { application.InvokeSync(func() { u.paint(dark) }) }

// Elevate installs or starts the service, or restores the network settings
// without it. Windows asks the user for permission.
func (u *UI) Elevate(what string) error {
	tool, err := desktop.Tool(u.inst.Exe())
	if err != nil {
		return err
	}
	err = desktop.Elevate(uintptr(u.win.NativeWindow()), tool, u.inst, what)
	u.hub.Refresh()
	return err
}

// OpenLogFolder shows the service's log in Explorer.
func (u *UI) OpenLogFolder() error {
	dir := filepath.Dir(u.inst.LogFile())
	if _, err := os.Stat(dir); err != nil {
		return errors.New("there is no log yet")
	}
	verb, _ := windows.UTF16PtrFromString("explore")
	path, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, verb, path, nil, nil, windows.SW_SHOWNORMAL)
}
