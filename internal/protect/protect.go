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
	"slices"
	"sort"
	"strings"

	"splitlink/internal/config"
)

//go:embed protected.json
var shipped []byte

// List is what SplitLink knows about protected programs. All names are
// compared without regard to case.
type List struct {
	// Programs are always protected: executable names, or full paths whose
	// folder names may hold wildcards.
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

// With returns the list with the user's changes: programs they protected, in
// any version, and names they took off. Taking a name off does not switch off
// the search for anti-cheat files, so a game that has one stays protected.
func (l *List) With(add, remove []string) *List {
	n := &List{AntiCheatFiles: l.AntiCheatFiles, AntiCheatProcesses: l.AntiCheatProcesses}
	has := func(list []string, s string) bool {
		return slices.ContainsFunc(list, func(e string) bool { return strings.EqualFold(e, s) })
	}
	for _, p := range l.Programs {
		if !has(remove, p) {
			n.Programs = append(n.Programs, p)
		}
	}
	for _, p := range add {
		// A game stays protected when an update moves it: a rule for it may
		// cover its new version, too.
		for _, m := range []string{p, config.AnyVersion(p)} {
			if !has(n.Programs, m) {
				n.Programs = append(n.Programs, m)
			}
		}
	}
	return n
}

// Program says why an executable is protected, or "" if nothing suggests
// it. path may be a bare file name; then only the names are used.
func (l *List) Program(path string) string {
	base := filepath.Base(path)
	for _, p := range l.Programs {
		if config.Matches(p, path) {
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
		if parent == dir || config.SharedFolder(filepath.Base(dir)) {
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
