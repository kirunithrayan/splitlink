// Package engine runs SplitLink's proxy engine: one SOCKS5 port per managed
// app on 127.0.0.1, and a live map from each app to its route (a network,
// the default network, or Block). Switching an app changes only that map
// and closes only that app's sessions; the redirector is never reloaded.
//
// The package holds no UI or command-line code, so the service can use it.
package engine

import (
	"errors"
	"fmt"
	"strings"
)

// RouteKind is what a route points at.
type RouteKind int

const (
	RouteDefault RouteKind = iota // normal Windows routing (the default network)
	RouteNetwork                  // one network, by interface GUID
	RouteBlock                    // refuse all traffic
)

// Route is where an app's traffic goes.
type Route struct {
	Kind    RouteKind
	Network string // interface GUID, for RouteNetwork
}

// DefaultRoute, BlockRoute and Via build routes.
func DefaultRoute() Route   { return Route{Kind: RouteDefault} }
func BlockRoute() Route     { return Route{Kind: RouteBlock} }
func Via(guid string) Route { return Route{Kind: RouteNetwork, Network: strings.ToUpper(guid)} }
func (r Route) Equal(o Route) bool {
	return r.Kind == o.Kind && strings.EqualFold(r.Network, o.Network)
}

// String is the stored form: "default", "block" or the network's GUID.
func (r Route) String() string {
	switch r.Kind {
	case RouteBlock:
		return "block"
	case RouteNetwork:
		return r.Network
	}
	return "default"
}

// ParseRoute reads the stored form.
func ParseRoute(s string) (Route, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "default":
		return DefaultRoute(), nil
	case "block", "blocked":
		return BlockRoute(), nil
	}
	if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") && len(s) == 38 {
		return Via(s), nil
	}
	return Route{}, fmt.Errorf("route %q is not \"default\", \"block\" or a network GUID", s)
}

// OnDrop is what happens to an app when its network disconnects.
type OnDrop int

const (
	DropBlock    OnDrop = iota // refuse its traffic until the network returns (default)
	DropFallback               // use the default network meanwhile (reported, never silent)
)

func (d OnDrop) String() string {
	if d == DropFallback {
		return "fallback"
	}
	return "block"
}

// ParseOnDrop reads "block" or "fallback" ("" means block).
func ParseOnDrop(s string) (OnDrop, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "block":
		return DropBlock, nil
	case "fallback", "default":
		return DropFallback, nil
	}
	return 0, fmt.Errorf("on-network-down %q is not \"block\" or \"fallback\"", s)
}

// App is one managed app as the engine sees it. ID is any stable key
// chosen by the caller; Port is the app's fixed 127.0.0.1 port (0 picks a
// free one, for checks and tests).
type App struct {
	ID     string
	Name   string
	Port   uint16
	Route  Route
	OnDrop OnDrop
}

// Errors returned by Switch.
var (
	ErrUnknownApp  = errors.New("no such managed app")
	ErrNetworkDown = errors.New("network is not connected")
)
