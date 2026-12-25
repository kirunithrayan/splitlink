//go:build windows

// Command splitlink-app is SplitLink's window and tray icon. It runs as a
// normal user, and everything it changes goes through the service, which
// keeps routing when this program ends. Start it with --tray to show only
// the tray icon, and with --quit to end the one that is open.
package main

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/services/notifications"
	"golang.org/x/sys/windows"

	"splitlink/internal/brand"
	"splitlink/internal/desktop"
	"splitlink/internal/service"
	"splitlink/ui"
)

const (
	onlyTray = "--tray"
	quit     = "--quit" // setup ends the open app with this
	instance = "--instance"
)

// Only test builds change these, see uitest.go.
var (
	browserArgs []string
	logger      = slog.New(slog.DiscardHandler)
)

func main() {
	inst := service.Main
	name := os.Getenv("SPLITLINK_INSTANCE") // tests have their own
	if at := slices.Index(os.Args, instance); at > 0 && at+1 < len(os.Args) {
		name = os.Args[at+1]
	}
	if name != "" {
		var err error
		if inst, err = service.NewInstance(name); err != nil {
			stop(err.Error())
		}
	}
	files := ui.Files()
	if f, err := files.Open("index.html"); err != nil {
		stop("This program was built without its window. Build it with: go run ./tools/build")
	} else {
		f.Close()
	}
	settingsFile, err := desktop.SettingsFile(inst.Name)
	if err != nil {
		stop(err.Error())
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		stop(err.Error())
	}

	u := newUI(inst, settingsFile)
	u.notes = notifications.New()
	u.app = application.New(application.Options{
		Name:        inst.Name, // also the name notifications carry
		Description: "Chooses the network of every app",
		Icon:        brand.PNG(256, brand.On),
		Logger:      logger,
		Services:    []application.Service{application.NewService(u), application.NewService(u.notes)},
		Assets:      application.AssetOptions{Handler: application.BundledAssetFileServer(files), DisableLogging: true},
		Windows: application.WindowsOptions{
			DisableQuitOnLastWindowClosed: true,
			AdditionalBrowserArgs:         browserArgs,
			WebviewUserDataPath:           filepath.Join(cache, inst.Name, "Window"),
		},
		SingleInstance: &application.SingleInstanceOptions{
			UniqueID: "splitlink.app." + inst.Name,
			OnSecondInstanceLaunch: func(d application.SecondInstanceData) {
				switch {
				case slices.Contains(d.Args, quit):
					go u.quit()
				case !slices.Contains(d.Args, onlyTray):
					u.show()
				}
			},
		},
	})
	if slices.Contains(os.Args, quit) {
		return // none was open
	}
	u.open(slices.Contains(os.Args[1:], onlyTray))
	if err := u.app.Run(); err != nil {
		stop(err.Error())
	}
}

// stop shows why the app cannot run: it has no console.
func stop(why string) {
	text, _ := windows.UTF16PtrFromString(why)
	title, _ := windows.UTF16PtrFromString("SplitLink")
	windows.MessageBox(0, text, title, windows.MB_ICONERROR)
	fmt.Fprintln(os.Stderr, "error:", why)
	os.Exit(1)
}
