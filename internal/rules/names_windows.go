//go:build windows

// Package rules applies the saved rules. It keeps a running engine and the
// redirector in step with the rules file, keeps protected programs out of
// both, and moves rules between PCs.
package rules

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"

	"splitlink/internal/config"
	"splitlink/internal/engine"
	"splitlink/internal/netinfo"
)

// DisplayName words a network: its nickname, if any, and its adapter name.
func DisplayName(guid, alias string, cfg *config.Config) string {
	if n := cfg.Nickname(guid); n != "" {
		return fmt.Sprintf("%s (%s)", n, alias)
	}
	return alias
}

// ResolveNetwork finds an adapter by GUID, nickname, alias or ifIndex.
func ResolveNetwork(arg string, adapters []netinfo.Adapter, cfg *config.Config) (netinfo.Adapter, error) {
	norm := strings.ToUpper(strings.Trim(strings.TrimSpace(arg), "{}"))
	for _, a := range adapters {
		if a.Type != "loopback" && strings.EqualFold(strings.Trim(a.GUID, "{}"), norm) {
			return a, nil
		}
	}
	for _, by := range []func(a netinfo.Adapter) bool{
		func(a netinfo.Adapter) bool { return strings.EqualFold(cfg.Nickname(a.GUID), arg) && arg != "" },
		func(a netinfo.Adapter) bool { return strings.EqualFold(a.Alias, arg) },
		func(a netinfo.Adapter) bool { return strconv.FormatUint(uint64(a.IfIndex), 10) == arg },
	} {
		var matches []netinfo.Adapter
		for _, a := range adapters {
			if a.Type != "loopback" && by(a) {
				matches = append(matches, a)
			}
		}
		if len(matches) == 1 {
			return matches[0], nil
		}
		if len(matches) > 1 {
			return netinfo.Adapter{}, fmt.Errorf("%q matches more than one adapter; use its GUID", arg)
		}
	}
	var names []string
	for _, a := range adapters {
		if a.Up && a.HasInternetGateway() {
			names = append(names, fmt.Sprintf("%s [%s]", DisplayName(a.GUID, a.Alias, cfg), a.GUID))
		}
	}
	if len(names) == 0 {
		names = []string{"none"}
	}
	return netinfo.Adapter{}, fmt.Errorf("no network called %q. Connected networks: %s", arg, strings.Join(names, ", "))
}

// ResolveKnown finds a network that is not connected now (a phone tether's
// adapter disappears when unplugged) among networks SplitLink has seen
// before, by nickname, last adapter name or GUID.
func ResolveKnown(arg string, cfg *config.Config) (netinfo.Adapter, bool) {
	norm := strings.ToUpper(strings.Trim(strings.TrimSpace(arg), "{}"))
	if norm == "" {
		return netinfo.Adapter{}, false
	}
	var found []netinfo.Adapter
	for g, n := range cfg.Networks {
		if strings.Trim(g, "{}") == norm || strings.EqualFold(n.Nickname, arg) || strings.EqualFold(n.LastAlias, arg) {
			found = append(found, netinfo.Adapter{GUID: g, Alias: n.LastAlias, Description: n.LastDescription})
		}
	}
	if len(found) == 1 {
		return found[0], true
	}
	// A GUID names exactly one adapter even if SplitLink has never seen it.
	if g, err := windows.GUIDFromString("{" + norm + "}"); err == nil && len(found) == 0 {
		guid := strings.ToUpper(g.String())
		return netinfo.Adapter{GUID: guid, Alias: guid}, true
	}
	return netinfo.Adapter{}, false
}

// ResolveRoute turns "default", "block" or a network's name into a route.
// Networks not connected now are found among those SplitLink has seen.
func ResolveRoute(arg string, adapters []netinfo.Adapter, cfg *config.Config) (engine.Route, error) {
	switch strings.ToLower(strings.TrimSpace(arg)) {
	case "default":
		return engine.DefaultRoute(), nil
	case "block", "blocked":
		return engine.BlockRoute(), nil
	case "":
		return engine.Route{}, errors.New("no network given")
	}
	a, err := ResolveNetwork(arg, adapters, cfg)
	if err != nil {
		known, ok := ResolveKnown(arg, cfg)
		if !ok {
			return engine.Route{}, err
		}
		a = known
	}
	return engine.Via(a.GUID), nil
}

// NetworkName is the short name of a network SplitLink has seen, or its
// GUID.
func NetworkName(guid string, cfg *config.Config) string {
	if n, ok := cfg.Networks[strings.ToUpper(guid)]; ok {
		if n.Nickname != "" {
			return n.Nickname
		}
		if n.LastAlias != "" {
			return n.LastAlias
		}
	}
	return guid
}

// RouteName words a stored route for people.
func RouteName(stored string, cfg *config.Config) string {
	r, err := engine.ParseRoute(stored)
	if err != nil {
		return stored + " (invalid)"
	}
	switch r.Kind {
	case engine.RouteDefault:
		return "default network"
	case engine.RouteBlock:
		return "blocked"
	}
	return NetworkName(r.Network, cfg)
}

// Remember records every connected internet adapter's name in cfg, so that
// routes to it can be named while it is unplugged. It reports whether cfg
// changed.
func Remember(cfg *config.Config, adapters []netinfo.Adapter) bool {
	changed := false
	for _, a := range adapters {
		if a.Up && a.Type != "loopback" && a.HasInternetGateway() {
			changed = cfg.Remember(a.GUID, a.Alias, a.Description) || changed
		}
	}
	return changed
}

// Load reads the rules file and checks all of it, because a person may
// have edited it. Apps without a port get one that free accepts, and a
// route may be a network's name; changed is true if such things were
// filled in and the file should be saved. After an error nothing of the
// file may be used, or saved over it.
func Load(path string, adapters []netinfo.Adapter, free func(uint16) bool) (cfg *config.Config, changed bool, err error) {
	cfg, err = config.Load(path)
	if err != nil {
		return nil, false, err
	}
	if changed, err = cfg.Normalize(free); err != nil {
		return nil, false, fmt.Errorf("%s: %w", path, err)
	}
	if d := cfg.Default; d != "" {
		if r, err := engine.ParseRoute(d); err != nil || r.Kind != engine.RouteNetwork {
			if r, err = ResolveRoute(d, adapters, cfg); err != nil {
				return nil, false, fmt.Errorf("%s: defaultNetwork: %w", path, err)
			}
			if r.Kind != engine.RouteNetwork {
				return nil, false, fmt.Errorf("%s: defaultNetwork is %q, want a network; leave it out to let Windows choose", path, d)
			}
			cfg.Default, changed = r.Network, true
		}
	}
	for _, k := range cfg.AppKeys() {
		a := cfg.Apps[k]
		if _, err := engine.ParseOnDrop(a.OnNetworkDown); err != nil {
			return nil, false, fmt.Errorf("%s: %s: %w", path, a.Name, err)
		}
		if _, err := engine.ParseRoute(a.Route); err == nil {
			continue
		}
		r, err := ResolveRoute(a.Route, adapters, cfg)
		if err != nil {
			return nil, false, fmt.Errorf("%s: %s: %w", path, a.Name, err)
		}
		a.Route, changed = r.String(), true
	}
	return cfg, changed, nil
}
