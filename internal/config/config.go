// Package config stores user settings in a readable JSON file: network
// nicknames and proxy ports so far; later phases add rules and profiles.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Network is what SplitLink remembers about one adapter, keyed by its
// interface GUID (never by name or IP, which change).
type Network struct {
	Nickname string `json:"nickname,omitempty"`
	// LastAlias and LastDescription are informational: they help a person
	// reading the file recognise the GUID.
	LastAlias       string `json:"lastAlias,omitempty"`
	LastDescription string `json:"lastDescription,omitempty"`
	// ProxyPort is the 127.0.0.1 port of this network's SOCKS5 proxy. It is
	// assigned once and kept, so redirect configs stay valid.
	ProxyPort uint16 `json:"proxyPort,omitempty"`
}

// FirstProxyPort is where automatic proxy port assignment starts.
const FirstProxyPort = 10801

// ProxyPort returns the network's proxy port, assigning the lowest unused
// port from FirstProxyPort when it has none. free reports whether a port
// can be listened on now (nil means do not check). The caller saves the
// config if changed is true.
func (c *Config) ProxyPort(guid, alias, desc string, free func(uint16) bool) (port uint16, changed bool) {
	guid = strings.ToUpper(guid)
	n := c.Networks[guid]
	if n != nil && n.ProxyPort != 0 {
		return n.ProxyPort, false
	}
	used := map[uint16]bool{}
	for _, o := range c.Networks {
		used[o.ProxyPort] = true
	}
	p := uint16(FirstProxyPort)
	for used[p] || (free != nil && !free(p)) {
		p++
	}
	if n == nil {
		n = &Network{}
		c.Networks[guid] = n
	}
	n.ProxyPort = p
	if n.LastAlias == "" {
		n.LastAlias, n.LastDescription = alias, desc
	}
	return p, true
}

// Config is the whole file.
type Config struct {
	Version  int                 `json:"version"`
	Networks map[string]*Network `json:"networks"`
}

// Load reads path; a missing file yields an empty config.
func Load(path string) (*Config, error) {
	c := &Config{Version: 1, Networks: map[string]*Network{}}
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

// SetNickname sets or clears (empty name) a nickname. Nicknames are unique,
// case-insensitively, and cannot look like a GUID or an interface index.
func (c *Config) SetNickname(guid, alias, desc, name string) error {
	guid = strings.ToUpper(guid)
	name = strings.TrimSpace(name)
	if name != "" {
		if strings.HasPrefix(name, "{") || isDigits(name) {
			return fmt.Errorf("nickname %q could be confused with a GUID or interface index", name)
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
