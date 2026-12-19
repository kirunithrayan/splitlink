// Package winpolicy manages the one Windows policy SplitLink needs: letting
// several internet connections stay up at once. It records the original
// value before changing it so it can be undone exactly.
package winpolicy

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// Registry location of the "Minimize the number of simultaneous
// connections to the Internet or a Windows Domain" policy (wcm.admx).
const (
	WCMKey   = `SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy`
	WCMValue = "fMinimizeConnections"
	// AllowSimultaneous is the value SplitLink sets.
	AllowSimultaneous = 0
)

// MinimizeState is the policy as found in the registry.
type MinimizeState struct {
	KeyExists   bool   `json:"keyExisted"`
	ValueExists bool   `json:"valueExisted"`
	Value       uint32 `json:"value"`
}

// Describe explains a state in words (values from Microsoft's ADMX docs).
func (s MinimizeState) Describe() string {
	if !s.ValueExists {
		return "not configured (Windows default: keeps Ethernet plus one preferred connection and soft-disconnects the rest)"
	}
	switch s.Value {
	case 0:
		return "0 = allow simultaneous connections"
	case 1:
		return "1 = minimize simultaneous connections"
	case 2:
		return "2 = stay connected to cellular"
	case 3:
		return "3 = prevent Wi-Fi when on Ethernet"
	}
	return fmt.Sprintf("%d (unknown value)", s.Value)
}

// Record is what SplitLink saved before its first change.
type Record struct {
	Original MinimizeState `json:"original"`
	SavedAt  time.Time     `json:"savedAt"`
}

// Changes is the file listing system-wide changes SplitLink made, so that
// "setup --undo" (and uninstall) can reverse them.
type Changes struct {
	WCMMinimizeConnections *Record `json:"wcmMinimizeConnections,omitempty"`
}

// ChangesFile is the file name inside SplitLink's home directory.
const ChangesFile = "system-changes.json"

// LoadChanges reads the record; a missing file yields an empty one.
func LoadChanges(home string) (*Changes, error) {
	b, err := os.ReadFile(filepath.Join(home, ChangesFile))
	if errors.Is(err, fs.ErrNotExist) {
		return &Changes{}, nil
	}
	if err != nil {
		return nil, err
	}
	var c Changes
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%s is damaged: %w", ChangesFile, err)
	}
	return &c, nil
}

// Save writes the record atomically, or deletes the file when empty.
func (c *Changes) Save(home string) error {
	p := filepath.Join(home, ChangesFile)
	if c.WCMMinimizeConnections == nil {
		err := os.Remove(p)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := os.MkdirAll(home, 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.Create(p + ".tmp")
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(p+".tmp", p)
}
