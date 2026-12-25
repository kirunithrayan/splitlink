//go:build windows

// Command splitlink-setup installs SplitLink. Built without the program
// inside (without the tag payload) it is the uninstaller. tools/build makes
// both. They ask Windows for administrator rights when they start.
package main

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/windows"

	"splitlink/internal/brand"
	"splitlink/internal/service"
	"splitlink/internal/setup"
	"splitlink/internal/winpolicy"
)

var (
	inst  = service.Main
	quiet bool
	notes []string // what was done, to show when something fails

	// Only test builds change these, see uitest.go.
	haveNeed    = setup.Need.Have
	haveWebView = func() bool { return setup.WebView2() != "" }
)

// errCancelled means that the user changed their mind.
var errCancelled = errors.New("cancelled")

func main() {
	installs := len(payload) > 0
	what := "installed"
	if !installs {
		what = "removed"
	}
	flags := flag.NewFlagSet("setup", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.BoolVar(&quiet, "quiet", false, "")
	name := flags.String("instance", inst.Name, "")
	var keepBoth, rulesToo bool
	if installs {
		flags.BoolVar(&keepBoth, "keep-both", false, "")
	} else {
		flags.BoolVar(&rulesToo, "delete-rules", false, "")
	}
	err := flags.Parse(os.Args[1:])
	if err == nil && flags.NArg() > 0 {
		err = fmt.Errorf("%q is not something setup knows", flags.Arg(0))
	}
	if err == nil {
		inst, err = service.NewInstance(*name)
	}
	if err == nil && !windows.GetCurrentProcessToken().IsElevated() {
		err = errors.New("this needs administrator rights")
	}
	if err == nil {
		err = alone()
	}
	if err == nil && installs {
		err = install(keepBoth)
	} else if err == nil {
		err = uninstall(rulesToo)
	}
	switch {
	case errors.Is(err, errCancelled):
		os.Exit(3)
	case err != nil:
		fmt.Fprintln(os.Stderr, "error:", err)
		if !quiet {
			failed(what, err)
		}
		os.Exit(1)
	}
}

// sentence makes an error readable in a window.
func sentence(err error) string {
	s := plain(err.Error())
	first, n := utf8.DecodeRuneInString(s)
	s = string(unicode.ToUpper(first)) + s[n:]
	if !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}

func failed(what string, err error) {
	d := dialog{icon: iconError, title: inst.Name + " could not be " + what, text: sentence(err), buttons: []button{{idClose, "Close"}}}
	if len(notes) > 0 {
		d.more, d.moreLabel = plain(strings.Join(notes, "\n")), "What was done"
	}
	if _, _, err := ask(d); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
	}
}

// alone makes sure that setup and the uninstaller do not run twice.
func alone() error {
	n, err := windows.UTF16PtrFromString("splitlink.setup." + inst.Name)
	if err != nil {
		return err
	}
	if _, err := windows.CreateMutex(nil, false, n); errors.Is(err, windows.ERROR_ALREADY_EXISTS) { // kept until this program ends
		return errors.New("setup or the uninstaller is open already")
	} else if err != nil {
		return err
	}
	return nil
}

func note(format string, a ...any) string {
	s := fmt.Sprintf(format, a...)
	notes = append(notes, s)
	fmt.Println(s)
	return s
}

// ---- installing ----

func unpack() ([]service.File, error) {
	z, err := zip.NewReader(bytes.NewReader(payload), int64(len(payload)))
	if err != nil {
		return nil, err
	}
	var out []service.File
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(r) // checks the file's checksum
		r.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w. This setup file is damaged; get it again", f.Name, err)
		}
		out = append(out, service.File{Name: f.Name, Data: b})
	}
	return out, nil
}

// usedBefore finds the rules of a SplitLink that was used without setup:
// they are in the folder "data" next to splitlink.exe, and so is setup.
func usedBefore() string {
	self, err := os.Executable()
	if err != nil {
		return ""
	}
	data := filepath.Join(filepath.Dir(self), "data")
	for _, f := range []string{filepath.Join(filepath.Dir(self), "splitlink.exe"), filepath.Join(data, "config.json")} {
		if _, err := os.Stat(f); err != nil {
			return ""
		}
	}
	return data
}

func install(keepBoth bool) error {
	user, who, err := service.SessionUser()
	if err != nil {
		return err
	}
	files, err := unpack()
	if err != nil {
		return err
	}
	data, old := usedBefore(), setup.Installed(inst)
	policy, err := winpolicy.ReadMinimize()
	if err != nil {
		return err
	}
	if !quiet {
		d := dialog{title: "Install " + inst.Name + " " + brand.Version, check: "Keep WiFi connected while a cable or a phone is connected too", checked: true,
			text: "SplitLink sends each app you choose through the network you choose.\n\nSetup adds the app and a service that works in the background and starts with Windows. Only " + plain(who) + " can control it.",
			more: "Files in " + plain(inst.ProgramDir()) + "\nThe Windows service " + inst.Name + "\nYour rules and the log in " + plain(inst.DataDir()) +
				"\nEntries in the Start menu and in Windows' list of installed apps\n\nBy default Windows disconnects WiFi while another connection is there. The box below changes that setting. Uninstalling puts it back and removes everything listed here.",
			moreLabel: "What setup changes", footer: `<a href="` + setup.Home + `">What SplitLink can and cannot do</a>`,
			buttons: []button{{idYes, "Install"}, {idCancel, "Cancel"}}}
		if data != "" && old == "" {
			d.text += "\n\nYour rules in " + plain(data) + " are taken over, unless there are newer ones from an earlier installation."
		}
		if policy.ValueExists && policy.Value == winpolicy.AllowSimultaneous {
			d.check = ""
		}
		if old != "" {
			d.title, d.buttons[0].text = "Update "+inst.Name+" from "+old+" to "+brand.Version, "Update"
			if old == brand.Version {
				d.title, d.buttons[0].text = "Install "+inst.Name+" "+old+" again", "Install again"
			}
			d.text = "Your rules stay. For the few seconds this takes, every app uses the default network."
		}
		id, checked, err := ask(d)
		if err != nil {
			return err
		}
		if id != idYes {
			return errCancelled
		}
		keepBoth = checked && d.check != ""
	}
	wasOpen := false
	err = work("Installing "+inst.Name, func(say func(string)) error {
		var err error
		wasOpen, err = setup.Install(inst, setup.Options{User: user, Files: files, Data: data, KeepBoth: keepBoth,
			Logf: func(f string, a ...any) { say(note(f, a...)) }})
		return err
	})
	if err != nil {
		return err
	}
	if err := webView2(); err != nil {
		return err
	}
	missing, err := needs()
	if err != nil {
		return err
	}
	if quiet {
		if wasOpen {
			return setup.OpenApp(inst, true)
		}
		return nil
	}
	id, err := done(missing)
	if err == nil && (id == idYes || wasOpen) {
		return setup.OpenApp(inst, id != idYes)
	}
	return err
}

func done(missing []setup.Need) (id int, err error) {
	d := dialog{title: inst.Name + " is installed", text: "You find it in the Start menu, and next to the clock while it is open.",
		buttons: []button{{idYes, "Open " + inst.Name}, {idClose, "Close"}}}
	if len(missing) > 0 {
		d.icon = iconWarning
		d.text = "It cannot move apps yet, because this is still missing: " + names(missing) + ". Once it is installed, SplitLink starts routing by itself. Start this setup again to see where to get it."
	}
	id, _, err = ask(d)
	return id, err
}

func names(l []setup.Need) string {
	var s []string
	for _, n := range l {
		s = append(s, n.Name)
	}
	return strings.Join(s, " and ")
}

// webView2 offers to get what draws the window, if this PC does not have
// it. Nothing is downloaded without a yes.
func webView2() error {
	if haveWebView() {
		return nil
	}
	if quiet {
		note("Microsoft Edge WebView2 is missing. The window needs it: %s", setup.WebView2Page)
		return nil
	}
	for {
		id, _, err := ask(dialog{links: true, title: "The window needs one more thing from Microsoft",
			text: "This PC does not have Microsoft Edge WebView2, which draws SplitLink's window. Setup can download Microsoft's installer (2 MB, which then gets the rest) and run it.\n\n" +
				`<a href="` + setup.WebView2Page + `">Microsoft's page about WebView2</a>`,
			buttons: []button{{idYes, "Download and install WebView2\nFrom Microsoft: go.microsoft.com"}, {idNo, "Not now\nRouting works, but the window does not open"}}})
		if err != nil {
			return err
		}
		if id != idYes {
			return nil
		}
		err = work("Installing WebView2", func(say func(string)) error {
			say("Downloading it from Microsoft…")
			return setup.GetWebView2(context.Background(), inst)
		})
		if err == nil {
			note("Installed WebView2 %s.", setup.WebView2())
			return nil
		}
		if _, _, err := ask(dialog{icon: iconWarning, title: "WebView2 was not installed", text: sentence(err), buttons: []button{{idClose, "Back"}}}); err != nil {
			return err
		}
	}
}

func missingNeeds() (out []setup.Need) {
	for _, n := range setup.Needs {
		if !haveNeed(n) {
			out = append(out, n)
		}
	}
	return out
}

// needs asks for the driver and ProxiFyre and waits until they are there
// or the user goes on without them.
func needs() ([]setup.Need, error) {
	for {
		missing := missingNeeds()
		if quiet {
			for _, n := range missing {
				note("%s is missing. Without it SplitLink cannot move apps. Get %s from %s", n.Name, n.File, n.Page)
			}
		}
		if len(missing) == 0 || quiet {
			return missing, nil
		}
		d := dialog{links: true, title: "SplitLink also needs " + names(missing),
			text: "ProxiFyre, with the driver Windows Packet Filter, catches the traffic of the apps you choose. Both come from another maker, and SplitLink may not include the driver. It is free for personal use only.\n\n" +
				"Do you want to install what is missing? Download it from its maker's page, open the file and follow its steps, in the order below. This window goes on by itself when everything is there."}
		for k, n := range missing {
			d.buttons = append(d.buttons, button{idFirst + k, "Open the page of " + n.Name + " " + n.Version + "\nFile: " + n.File})
		}
		d.buttons = append(d.buttons, button{idNo, "Not now\nSplitLink cannot move apps until then"})
		d.stay = func(id int) bool {
			if id < idFirst || id >= idFirst+len(missing) {
				return false
			}
			if err := setup.OpenPage(missing[id-idFirst].Page); err != nil {
				note("could not open the browser: %v", err)
			}
			return true
		}
		last := time.Now()
		d.tick = func() bool {
			if time.Since(last) < time.Second {
				return false
			}
			last = time.Now()
			return len(missingNeeds()) != len(missing)
		}
		id, _, err := ask(d)
		if err != nil {
			return missing, err
		}
		if id != idTick {
			return missing, nil
		}
	}
}

// ---- uninstalling ----

func uninstall(rulesToo bool) error {
	if !quiet {
		id, checked, err := ask(dialog{title: "Remove " + inst.Name + "?",
			text:  "Routing stops, and every app uses Windows' own network settings again, as they were before SplitLink changed them.\n\nThe app, its service and everything else setup added are removed.",
			check: "Delete my rules and settings too", checked: rulesToo,
			buttons: []button{{idYes, "Remove"}, {idCancel, "Cancel"}}})
		if err != nil {
			return err
		}
		if id != idYes {
			return errCancelled
		}
		rulesToo = checked
	}
	err := work("Removing "+inst.Name, func(say func(string)) error {
		return setup.Uninstall(inst, rulesToo, func(f string, a ...any) { say(note(f, a...)) })
	})
	if err != nil && !quiet && !inst.Installed() {
		_, _, err = ask(dialog{icon: iconWarning, title: inst.Name + " is removed, but something was left behind",
			text: "Your network settings are back as they were.\n\n" + sentence(err), more: plain(strings.Join(notes, "\n")), moreLabel: "What was done", buttons: []button{{idClose, "Next"}}})
	}
	if err != nil || quiet {
		return err
	}
	restart, err := removeNeeds()
	if err != nil {
		return err
	}
	text := "Your network settings are back as they were."
	if !rulesToo {
		text += "\n\nYour rules are kept for the next time, in " + plain(inst.DataDir()) + "."
	}
	if restart {
		text += "\n\nWindows needs a restart to finish removing the driver."
	}
	_, _, err = ask(dialog{title: inst.Name + " is removed", text: text, buttons: []button{{idClose, "Close"}}})
	return err
}

// removeNeeds asks about the driver and ProxiFyre: other programs may use
// them.
func removeNeeds() (restart bool, err error) {
	var have []setup.Need
	for _, n := range setup.Needs {
		if n.Removable() {
			have = append([]setup.Need{n}, have...) // ProxiFyre first: it uses the driver
		}
	}
	if len(have) == 0 {
		return false, nil
	}
	d := dialog{links: true, title: "Remove " + have[0].Name + " too?", buttons: []button{{idNo, "Keep it"}},
		text: "SplitLink used it, but other programs may use it too. Keep it if you are not sure. You can remove it later in Windows' Settings under Apps, Installed apps."}
	if len(have) > 1 {
		d.title, d.buttons[0].text = "Remove "+have[1].Name+" and "+have[0].Name+" too?", "Keep both"
		d.text = "SplitLink used them, but other programs may use them too, the driver above all. Keep them if you are not sure. You can remove them later in Windows' Settings under Apps, Installed apps."
	}
	d.buttons = append(d.buttons, button{idFirst, "Remove only " + have[0].Name})
	if len(have) > 1 {
		d.buttons = append(d.buttons, button{idFirst + 1, "Remove both"})
	} else {
		d.buttons[1].text = "Remove " + have[0].Name
	}
	id, _, err := ask(d)
	if err != nil || id < idFirst {
		return false, err
	}
	err = work("Removing", func(say func(string)) error {
		for _, n := range have[:id-idFirst+1] {
			say("Removing " + n.Name + "…")
			again, err := n.Remove()
			if err != nil {
				return err
			}
			note("Removed %s.", n.Name)
			restart = restart || again
		}
		return nil
	})
	if err != nil {
		return restart, fmt.Errorf("SplitLink itself is removed. But: %w", err)
	}
	return restart, nil
}
