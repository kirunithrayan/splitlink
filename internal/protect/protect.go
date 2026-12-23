// Package protect recognises games with anti-cheat. SplitLink never
// redirects, injects into or hooks them; they only follow the default
// network. Recognition is by a list of known programs and by anti-cheat
// files near the program, so it is not perfect: a game can use an
// anti-cheat this package does not know.
package protect

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

//go:embed protected.json
var shipped []byte

// List is what SplitLink knows about protected programs. All names are
// compared without regard to case.
type List struct {
	// Programs are executable names that are always protected.
	Programs []string `json:"programs"`
	// AntiCheatFiles maps the start of a file or folder name to the
	// anti-cheat it belongs to.
	AntiCheatFiles map[string]string `json:"antiCheatFiles"`
	// AntiCheatProcesses maps a process name to its anti-cheat.
	AntiCheatProcesses map[string]string `json:"antiCheatProcesses"`
}

// Shipped returns the list that comes with SplitLink.
func Shipped() *List {
	l := &List{}
	if err := json.Unmarshal(shipped, l); err != nil {
		panic("protected.json: " + err.Error()) // caught by the unit tests
	}
	return l
}

// Program says why an executable is protected, or "" if nothing suggests
// it. path may be a bare file name; then only the name list is used.
func (l *List) Program(path string) string {
	base := filepath.Base(path)
	for _, p := range l.Programs {
		if strings.EqualFold(p, base) {
			return base + " is on the protected list"
		}
	}
	if !filepath.IsAbs(path) {
		return ""
	}
	if ac, where := l.near(filepath.Dir(path)); ac != "" {
		return fmt.Sprintf("%s was found next to it (%s)", ac, where)
	}
	return ""
}

// Folders that hold many unrelated programs: the search for a game's own
// folder stops below them.
var containers = map[string]bool{
	"program files": true, "program files (x86)": true, "windowsapps": true,
	"common": true, "steamapps": true, "epic games": true, "games": true,
	"xboxgames": true, "ea games": true, "gog games": true,
	"riot games": true, "ubisoft": true,
	"users": true, "appdata": true, "local": true, "roaming": true,
	"programs": true, "desktop": true, "downloads": true, "documents": true,
	"windows": true, "system32": true, "temp": true,
}

// near looks for anti-cheat files in dir and its parents, up to the
// program's own top folder.
func (l *List) near(dir string) (antiCheat, where string) {
	starts := make([]string, 0, len(l.AntiCheatFiles))
	for s := range l.AntiCheatFiles {
		starts = append(starts, s)
	}
	sort.Strings(starts)
	for range 6 {
		parent := filepath.Dir(dir)
		if parent == dir || containers[strings.ToLower(filepath.Base(dir))] {
			return "", ""
		}
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			name := strings.ToLower(e.Name())
			for _, s := range starts {
				if strings.HasPrefix(name, strings.ToLower(s)) {
					return l.AntiCheatFiles[s], filepath.Join(dir, e.Name())
				}
			}
		}
		dir = parent
	}
	return "", ""
}
