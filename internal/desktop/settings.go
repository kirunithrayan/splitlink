//go:build windows

package desktop

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
)

// Settings are the app's own; the rules belong to the service.
type Settings struct {
	Theme         string `json:"theme"`         // system, light or dark
	CloseToTray   bool   `json:"closeToTray"`   // closing the window keeps the tray icon
	Notifications bool   `json:"notifications"` // Windows notifications
	// TrayHint: the user was told once that the app is still in the tray.
	TrayHint bool `json:"trayHint"`
	// Lost are the programs the user was told are not where their rules say.
	Lost []string `json:"lost,omitempty"`
}

// Themes a user can choose.
var Themes = []string{"system", "light", "dark"}

func (s Settings) check() error {
	if !slices.Contains(Themes, s.Theme) {
		return errors.New("the theme must be system, light or dark")
	}
	return nil
}

// SettingsFile is where the app of the installation called name keeps its
// settings.
func SettingsFile(name string) (string, error) {
	dir, err := os.UserConfigDir()
	return filepath.Join(dir, name, "app.json"), err
}

// LoadSettings reads the settings. Without a usable file they are the
// usual ones.
func LoadSettings(path string) Settings {
	usual := Settings{Theme: "system", CloseToTray: true, Notifications: true}
	s := usual
	b, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(b, &s) != nil || s.check() != nil {
		return usual
	}
	return s
}

// Save writes the settings.
func (s Settings) Save(path string) error {
	if err := s.check(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}
