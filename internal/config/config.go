// Package config stores user settings in a readable JSON file: network
// nicknames (by interface GUID) and managed apps with their fixed proxy
// ports and routes. Phase 4 grows the app rules into profiles.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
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
	Port  uint16 `json:"port"`
	// Route is "default", "block" or a network's interface GUID.
	Route string `json:"route"`
	// OnNetworkDown is "block" (the default) or "fallback".
	OnNetworkDown string `json:"onNetworkDown,omitempty"`
}

// Config is the whole file.
type Config struct {
	Version  int                 `json:"version"`
	Networks map[string]*Network `json:"networks"`
	// Apps is keyed by the app's name in lower case.
	Apps map[string]*App `json:"apps,omitempty"`
}

// FirstAppPort is where app port assignment starts.
const FirstAppPort = 10801

// Load reads path; a missing file yields an empty config.
func Load(path string) (*Config, error) {
	c := &Config{Version: 1, Networks: map[string]*Network{}, Apps: map[string]*App{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("%s is not valid JSON: %w", path, err)
	}
	if c.Networks == nil {
		c.Networks = map[string]*Network{}
	}
	if c.Apps == nil {
		c.Apps = map[string]*App{}
	}
	return c, nil
}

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
	return os.Rename(tmp, path)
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
	case !strings.HasSuffix(strings.ToLower(match), ".exe"):
		return nil, fmt.Errorf("%q is not an .exe name or path", match)
	}
	if err := checkMatch(match); err != nil {
		return nil, err
	}
	for _, a := range c.Apps {
		if strings.EqualFold(a.Match, match) {
			return nil, fmt.Errorf("%s is already managed as %q", match, a.Name)
		}
	}
	used := map[uint16]bool{}
	for _, a := range c.Apps {
		used[a.Port] = true
	}
	p := uint16(FirstAppPort)
	for used[p] || (free != nil && !free(p)) {
		p++
	}
	a := &App{Name: name, Match: match, Port: p, Route: "default"}
	c.Apps[key] = a
	return a, nil
}

// checkMatch keeps a rule to one program: a file name, or a full path whose
// folder names may hold wildcards. Broader patterns could catch programs
// that must not be redirected.
func checkMatch(match string) error {
	base := filepath.Base(match)
	switch {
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
