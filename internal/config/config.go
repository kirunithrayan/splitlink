// Package config stores user settings in a readable JSON file: network
// nicknames (by interface GUID) and managed apps with their fixed proxy
// ports and routes.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

// Network is what SplitLink remembers about one adapter, keyed by its
// interface GUID (never by name or IP, which change).
type Network struct {
	Nickname string `json:"nickname,omitempty"`
	// LastAlias and LastDescription help a person reading the file
	// recognise the GUID, and let SplitLink name a network that is not
	// connected right now (a phone tether's adapter disappears when
	// unplugged).
	LastAlias       string `json:"lastAlias,omitempty"`
	LastDescription string `json:"lastDescription,omitempty"`
}

// App is one managed app. Its Port is fixed for the app's life, whatever
// its route, so switching never reloads the redirector.
type App struct {
	Name string `json:"name"`
	// Match is the executable's file name ("discord.exe") or full path. A
	// path may have * and ? in its folder names, for programs whose folder
	// changes with every update.
	Match string `json:"match"`
	// FoundAt is where SplitLink has found and checked the program, if
	// Match is only a file name. Only these copies are redirected.
	FoundAt []string `json:"foundAt,omitempty"`
	Port    uint16   `json:"port"`
	// Route is "default", "block" or a network's interface GUID.
	Route string `json:"route"`
	// OnNetworkDown is "block" (the default) or "fallback".
	OnNetworkDown string `json:"onNetworkDown,omitempty"`
}

// Config is the whole file.
type Config struct {
	Version int `json:"version"`
	// Default is the GUID of the network the SplitLink service makes the
	// default, or "": Windows chooses.
	Default string `json:"defaultNetwork,omitempty"`
	// Paused means the service is to change nothing: no redirecting, and
	// Windows' own default network.
	Paused   bool                `json:"paused,omitempty"`
	Networks map[string]*Network `json:"networks"`
	// Apps is keyed by the app's name in lower case.
	Apps map[string]*App `json:"apps,omitempty"`
	// Protected holds the user's changes to the list of programs that are
	// never redirected (the list itself comes with SplitLink).
	Protected Protected `json:"protected,omitzero"`
}

// Protected entries are file names ("game.exe") or full paths, whose
// folder names may hold wildcards.
type Protected struct {
	// Add are programs the user protected.
	Add []string `json:"add,omitempty"`
	// Remove are names on SplitLink's own list the user took off it.
	Remove []string `json:"remove,omitempty"`
}

// FirstAppPort is where app port assignment starts.
const FirstAppPort = 10801

// Load reads path; a missing file yields an empty config.
func Load(path string) (*Config, error) {
	c := &Config{Version: 1, Networks: map[string]*Network{}, Apps: map[string]*App{}}
	b, err := os.ReadFile(path)
	for try := 0; try < 20 && err != nil && !errors.Is(err, fs.ErrNotExist); try++ {
		time.Sleep(20 * time.Millisecond) // it may be being replaced; see Save
		b, err = os.ReadFile(path)
	}
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	if err := decode(b, c); err != nil {
		return nil, fmt.Errorf("%s has a mistake in it: %w", path, err)
	}
	if c.Networks == nil {
		c.Networks = map[string]*Network{}
	}
	if c.Apps == nil {
		c.Apps = map[string]*App{}
	}
	return c, nil
}

// decode reads JSON strictly: people edit this file, and a misspelt key
// must not be ignored silently and then lost at the next save.
func decode(b []byte, into any) error {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")) // some editors add a BOM
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	err := dec.Decode(into)
	if err == nil {
		if _, more := dec.Token(); more != io.EOF {
			return errors.New("there is extra text after the closing }")
		}
		return nil
	}
	at := int64(-1)
	var syn *json.SyntaxError
	var typ *json.UnmarshalTypeError
	switch {
	case errors.As(err, &syn):
		at = syn.Offset
	case errors.As(err, &typ):
		at = typ.Offset
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
		return fmt.Errorf("line %d: it ends too early", 1+bytes.Count(bytes.TrimSpace(b), []byte("\n")))
	}
	if at >= 0 && at <= int64(len(b)) {
		return fmt.Errorf("line %d: %w", 1+bytes.Count(b[:at], []byte("\n")), err)
	}
	return err
}

// Decode reads another of SplitLink's files with the same strictness.
func Decode(b []byte, into any) error { return decode(b, into) }

// Save writes path atomically.
func (c *Config) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		return err
	}
	// Windows refuses to replace a file while someone reads it, and a
	// running engine reads this one when it changes.
	for try := 0; ; try++ {
		if err = os.Rename(tmp, path); err == nil {
			return nil
		}
		if try == 20 {
			os.Remove(tmp)
			return err
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Nickname returns the nickname for a GUID ("" if none).
func (c *Config) Nickname(guid string) string {
	if n, ok := c.Networks[strings.ToUpper(guid)]; ok {
		return n.Nickname
	}
	return ""
}

// Remember records a network's current alias and description, so it can
// be named later while it is not connected. It reports whether anything
// changed.
func (c *Config) Remember(guid, alias, desc string) bool {
	guid = strings.ToUpper(guid)
	n := c.Networks[guid]
	if n == nil {
		n = &Network{}
		c.Networks[guid] = n
	}
	if n.LastAlias == alias && n.LastDescription == desc {
		return false
	}
	n.LastAlias, n.LastDescription = alias, desc
	return true
}

// SetNickname sets or clears (empty name) a nickname. Nicknames are unique,
// case-insensitively, and cannot look like a GUID or an interface index.
func (c *Config) SetNickname(guid, alias, desc, name string) error {
	guid = strings.ToUpper(guid)
	name = strings.TrimSpace(name)
	if name != "" {
		if strings.HasPrefix(name, "{") || isDigits(name) {
			return fmt.Errorf("nickname %q could be confused with a GUID or interface index", name)
		}
		if reserved(name) {
			return fmt.Errorf("%q is a route word (default, block); choose another nickname", name)
		}
		for g, n := range c.Networks {
			if g != guid && strings.EqualFold(n.Nickname, name) {
				return fmt.Errorf("nickname %q is already used by %s", name, n.LastAlias)
			}
		}
	}
	n := c.Networks[guid]
	if n == nil {
		n = &Network{}
		c.Networks[guid] = n
	}
	n.Nickname, n.LastAlias, n.LastDescription = name, alias, desc
	return nil
}

func reserved(name string) bool {
	switch strings.ToLower(name) {
	case "default", "block", "blocked":
		return true
	}
	return false
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// AppKey is the map key for an app name.
func AppKey(name string) string { return strings.ToLower(strings.TrimSpace(name)) }

// AddApp adds a managed app with the lowest port from FirstAppPort that no
// other app uses and that free (if not nil) reports as available. New apps
// start on the default network.
func (c *Config) AddApp(name, match string, free func(uint16) bool) (*App, error) {
	name, match = strings.TrimSpace(name), strings.TrimSpace(match)
	key := AppKey(name)
	switch {
	case key == "":
		return nil, errors.New("an app needs a name")
	case c.Apps[key] != nil:
		return nil, fmt.Errorf("an app called %q is already managed", name)
	}
	if err := CheckApp(match); err != nil {
		return nil, err
	}
	if a := c.Clash(match, nil); a != nil {
		return nil, fmt.Errorf("%s is already managed as %q, perhaps in another version", match, a.Name)
	}
	a := &App{Name: name, Match: match, Port: c.NextPort(free), Route: "default"}
	c.Apps[key] = a
	return a, nil
}

// Clash returns an app other than except that has a rule for the program that
// match is for, or for one of them. It returns nil if there is none.
func (c *Config) Clash(match string, except *App) *App {
	for _, k := range c.AppKeys() {
		if a := c.Apps[k]; a != except && overlap(a.Match, match) {
			return a
		}
	}
	return nil
}

// NextPort is the lowest port from FirstAppPort that no app has.
func (c *Config) NextPort(free func(uint16) bool) uint16 {
	used := map[uint16]bool{}
	for _, a := range c.Apps {
		used[a.Port] = true
	}
	p := uint16(FirstAppPort)
	for used[p] || (free != nil && !free(p)) {
		p++
	}
	return p
}

// Normalize checks a file that a person may have edited. It gives apps
// without a port one (changed is then true, and the file should be saved
// so the port stays) and files each app under its own name. On an error
// the file must not be used.
func (c *Config) Normalize(free func(uint16) bool) (changed bool, err error) {
	networks, names := map[string]*Network{}, map[string]bool{}
	for k, n := range c.Networks {
		guid := strings.ToUpper(k)
		if len(k) != 38 || k[0] != '{' || k[37] != '}' {
			return false, fmt.Errorf("networks: %q is not a network's GUID", k)
		}
		if n == nil || networks[guid] != nil {
			return false, fmt.Errorf("networks: %s is empty or there twice", k)
		}
		if nick := strings.ToLower(n.Nickname); nick != "" {
			if names[nick] {
				return false, fmt.Errorf("networks: two are called %q", n.Nickname)
			}
			names[nick] = true
		}
		networks[guid], changed = n, changed || guid != k
	}
	c.Networks = networks
	apps, ports := map[string]*App{}, map[uint16]string{}
	all := c.AppKeys()
	for i, k := range all {
		a := c.Apps[k]
		if a == nil {
			return false, fmt.Errorf("app %q is empty", k)
		}
		if strings.TrimSpace(a.Name) == "" {
			a.Name, changed = k, true
		}
		key := AppKey(a.Name)
		if apps[key] != nil {
			return false, fmt.Errorf("two apps are called %q", a.Name)
		}
		if err := CheckApp(a.Match); err != nil {
			return false, fmt.Errorf("%s: %w", a.Name, err)
		}
		for _, o := range all[:i] {
			if b := c.Apps[o]; overlap(a.Match, b.Match) {
				return false, fmt.Errorf("%s and %s are for the same program (%s, %s), but a program can only have one rule", b.Name, a.Name, b.Match, a.Match)
			}
		}
		if other, dup := ports[a.Port]; dup && a.Port != 0 {
			return false, fmt.Errorf("%s and %s have the same port %d", other, a.Name, a.Port)
		}
		if a.Port != 0 && a.Port < 1024 {
			return false, fmt.Errorf("%s: port %d is reserved for Windows; use one from 1024", a.Name, a.Port)
		}
		found := slices.DeleteFunc(slices.Clone(a.FoundAt), func(p string) bool {
			return filepath.IsAbs(a.Match) || !filepath.IsAbs(p) || CheckMatch(p) != nil || strings.ContainsAny(p, "*?") || !Matches(a.Match, p)
		})
		if len(found) != len(a.FoundAt) { // e.g. Match was edited
			a.FoundAt, changed = found, true
		}
		changed = changed || key != k
		apps[key], ports[a.Port] = a, a.Name
	}
	c.Apps = apps
	for _, k := range c.AppKeys() {
		if a := c.Apps[k]; a.Port == 0 {
			a.Port, changed = c.NextPort(free), true
		}
	}
	for _, e := range append(append([]string{}, c.Protected.Add...), c.Protected.Remove...) {
		if err := CheckMatch(e); err != nil {
			return false, fmt.Errorf("protected list: %w", err)
		}
	}
	return changed, nil
}

// Clone returns an independent copy.
func (c *Config) Clone() *Config {
	n := &Config{Version: c.Version, Default: c.Default, Paused: c.Paused, Networks: map[string]*Network{}, Apps: map[string]*App{}}
	for k, v := range c.Networks {
		w := *v
		n.Networks[k] = &w
	}
	for k, v := range c.Apps {
		w := *v
		w.FoundAt = slices.Clone(v.FoundAt)
		n.Apps[k] = &w
	}
	n.Protected.Add = append([]string(nil), c.Protected.Add...)
	n.Protected.Remove = append([]string(nil), c.Protected.Remove...)
	return n
}

// Matches reports whether the program at path (a full path, or a file name
// if that is all that is known) is the one match describes. Like Windows,
// it ignores case; a * stays within one folder name.
func Matches(match, path string) bool {
	if !filepath.IsAbs(match) {
		return strings.EqualFold(match, filepath.Base(path))
	}
	return strings.EqualFold(match, path) || MatchName(match, path)
}

// overlap reports whether two matches are for the same program. One program can
// only have one rule: the redirector would use the first it finds, and the
// firewall both.
func overlap(a, b string) bool { return Matches(a, b) || Matches(b, a) }

// MatchName is Matches for one part of a path, or for a whole one with
// wildcards. Only * and ? are special: a folder's name can have a [ in it.
func MatchName(match, name string) bool {
	ok, err := filepath.Match(strings.ReplaceAll(strings.ToLower(match), "[", "[[]"), strings.ToLower(name))
	return err == nil && ok
}

// CheckMatch keeps a rule to one program: a file name, or a full path whose
// folder names may hold wildcards. Broader patterns could catch programs
// that must not be redirected.
func CheckMatch(match string) error {
	base := filepath.Base(match)
	switch {
	case !strings.HasSuffix(strings.ToLower(match), ".exe"):
		return fmt.Errorf("%q is not an .exe name or path", match)
	case strings.HasPrefix(match, `\\`):
		// Looking at a path on another computer would sign the service in
		// there.
		return fmt.Errorf("%q: only programs on this PC's own drives can be used", match)
	case strings.ContainsAny(match, `/"<>|`):
		return fmt.Errorf("%q has characters a Windows path cannot have", match)
	case strings.ContainsAny(base, "*?"):
		return fmt.Errorf("%q: the program's file name cannot have wildcards, only its folders", match)
	case strings.Contains(match, "**"):
		return fmt.Errorf("%q: ** is not allowed; use one * per folder", match)
	case base != match && !filepath.IsAbs(match):
		return fmt.Errorf("%q: give the full path, starting with the drive", match)
	case strings.EqualFold(base, "splitlink.exe") || strings.EqualFold(base, "proxifyre.exe"):
		return fmt.Errorf("%s is part of SplitLink's own routing and cannot be managed", base)
	}
	return nil
}

var sharedFolders = map[string]bool{
	"program files": true, "program files (x86)": true, "windowsapps": true,
	"common": true, "steamapps": true, "epic games": true, "games": true,
	"xboxgames": true, "ea games": true, "gog games": true,
	"riot games": true, "ubisoft": true,
	"users": true, "appdata": true, "local": true, "roaming": true,
	"programs": true, "desktop": true, "downloads": true, "documents": true,
	"windows": true, "system32": true, "temp": true,
}

// SharedFolder reports whether a folder of that name usually holds many
// unrelated programs, so that what is in it says nothing about one of them.
func SharedFolder(name string) bool { return sharedFolders[strings.ToLower(name)] }

// CheckApp is CheckMatch for a program to manage. It also refuses a folder
// written as just * where many programs live: that would match a game
// installed later. The folder of a Windows user may be written that way.
func CheckApp(match string) error {
	if err := CheckMatch(match); err != nil {
		return err
	}
	for dir := filepath.Dir(match); filepath.IsAbs(match) && filepath.Dir(dir) != dir; dir = filepath.Dir(dir) {
		if strings.Trim(filepath.Base(dir), "*?.") != "" {
			continue
		}
		parent := filepath.Dir(dir)
		if filepath.Dir(parent) == parent || SharedFolder(filepath.Base(parent)) && !strings.EqualFold(filepath.Base(parent), "users") {
			return fmt.Errorf("%q would match any program folder in %s, also a game you install later; write at least the start of the folder's name", match, parent)
		}
	}
	return nil
}

// App finds a managed app by name (case-insensitive).
func (c *Config) App(name string) (*App, bool) {
	a, ok := c.Apps[AppKey(name)]
	return a, ok
}

// RemoveApp forgets a managed app.
func (c *Config) RemoveApp(name string) bool {
	key := AppKey(name)
	if _, ok := c.Apps[key]; !ok {
		return false
	}
	delete(c.Apps, key)
	return true
}

// AppKeys returns the app keys in sorted order.
func (c *Config) AppKeys() []string {
	keys := make([]string, 0, len(c.Apps))
	for k := range c.Apps {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
