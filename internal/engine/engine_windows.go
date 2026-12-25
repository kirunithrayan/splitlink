//go:build windows

package engine

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"splitlink/internal/netinfo"
	"splitlink/internal/socks"
)

// EventKind classifies engine events.
type EventKind string

const (
	EventSwitched       EventKind = "switched"        // the user moved an app
	EventNetworkDown    EventKind = "network-down"    // an app's network dropped
	EventNetworkBack    EventKind = "network-back"    // it returned
	EventAddressChanged EventKind = "address-changed" // its network got a new address
	EventDefaultChanged EventKind = "default-changed" // apps on the default were moved
	EventReconnected    EventKind = "reconnected"     // a switched app receives data again
	EventNotReconnected EventKind = "not-reconnected" // a switched app received nothing
	EventBlocked        EventKind = "blocked"         // an app was kept offline by its rule
)

// Event is something the user should hear about. Network drops and
// fallbacks are always reported (never silent).
type Event struct {
	Time  time.Time
	Kind  EventKind
	AppID string
	App   string
	Text  string
}

// Status is one app's current state.
type Status struct {
	App
	Addr      netip.AddrPort
	Effective string // where its traffic goes now, in words
	Binding   socks.Binding
	TCP, UDP  int // open sessions
	Stats     *socks.Stats
}

// SwitchResult reports one switch.
type SwitchResult struct {
	From, To  Route
	Unchanged bool // already on that route: nothing was closed
	// TCP connections closed, and UDP sessions moved (closed too if the
	// new route blocks the app).
	TCP, UDP  int
	Effective string
}

// Engine owns the app ports and the live route map.
type Engine struct {
	// Logf receives proxy failures and, with Verbose, every connection.
	Logf    func(format string, args ...any)
	Verbose bool
	// OnEvent receives events. It is called without engine locks held.
	OnEvent func(Event)
	// NetworkName turns a GUID into a display name (nickname); by default
	// the adapter's alias.
	NetworkName func(guid, alias string) string
	// Adapters lists the networks for Run; by default netinfo.List.
	Adapters func() ([]netinfo.Adapter, error)

	mu       sync.Mutex
	apps     map[string]*appState
	adapters map[string]netinfo.Adapter // connected adapters by upper-case GUID
	known    map[string]string          // GUID -> last alias seen
	v6inet   map[uint32]bool            // ifIndex -> Windows says IPv6 reaches the internet

	// Used only by Run's goroutine (and tests).
	readDefault func() defaultNet
	lastDefault defaultNet

	reconnectWait time.Duration // tests shorten it
}

type appState struct {
	App
	srv  *socks.Server
	addr netip.AddrPort
	bind socks.Binding
	gen  int // counts switches

	// When the user was last told that the app wanted to go online but its
	// rule blocks it, and gen at that time.
	toldAt  time.Time
	toldGen int
}

// New returns an empty engine.
func New() *Engine {
	return &Engine{
		Logf:     func(string, ...any) {},
		apps:     map[string]*appState{},
		adapters: map[string]netinfo.Adapter{},
		known:    map[string]string{},

		Adapters:      netinfo.List,
		readDefault:   readDefault,
		reconnectWait: reconnectWait,
	}
}

func (e *Engine) emit(evs []Event) {
	if e.OnEvent == nil {
		return
	}
	for _, ev := range evs {
		e.OnEvent(ev)
	}
}

func (e *Engine) netName(guid string) string {
	alias := e.known[strings.ToUpper(guid)]
	if alias == "" {
		alias = guid
	}
	if e.NetworkName != nil {
		return e.NetworkName(guid, alias)
	}
	return alias
}

// usable returns the binding for a connected network that can carry
// traffic, or false.
func (e *Engine) usable(guid string) (socks.Binding, bool) {
	a, ok := e.adapters[strings.ToUpper(guid)]
	if !ok || !a.Up {
		return socks.Binding{}, false
	}
	b := BindingFor(a, e.netName(guid))
	if e.v6inet != nil && b.Src6.IsValid() {
		if ok, known := e.v6inet[b.IfIndex6]; known && !ok {
			b.Src6 = netip.Addr{} // Windows says this network's IPv6 has no internet
		}
	}
	return b, b.Has4() || b.Has6()
}

// Usable reports whether a network can carry an app's traffic, as far as its
// addresses and routes tell.
func Usable(a netinfo.Adapter) bool {
	b := BindingFor(a, "")
	return a.Up && a.Type != "loopback" && (b.Has4() || b.Has6())
}

// bindingFor computes an app's binding from its route and the networks.
func (e *Engine) bindingFor(a *appState) socks.Binding {
	switch a.Route.Kind {
	case RouteBlock:
		return socks.Binding{Mode: socks.ModeBlock, Name: "blocked", Why: "blocked by its rule"}
	case RouteDefault:
		return socks.Binding{Mode: socks.ModeDefault, Name: "default network"}
	}
	if b, ok := e.usable(a.Route.Network); ok {
		return b
	}
	name := e.netName(a.Route.Network)
	if a.OnDrop == DropFallback {
		return socks.Binding{Mode: socks.ModeDefault, Name: "default network", GUID: a.Route.Network,
			Why: name + " is not connected; the rule falls back to the default network"}
	}
	return socks.Binding{Mode: socks.ModeNetwork, Name: name, GUID: a.Route.Network, Up: false,
		Why: name + " is not connected; the rule blocks this app until it returns"}
}

// Effective describes where a binding sends traffic.
func Effective(b socks.Binding) string {
	switch {
	case b.Mode == socks.ModeBlock:
		return "blocked by its rule"
	case b.Mode == socks.ModeDefault && b.Why != "":
		return "default network (fallback: " + b.Why + ")"
	case b.Mode == socks.ModeDefault:
		return "default network"
	case !b.Up:
		return "blocked: " + b.Why
	}
	return b.Name
}

// SetAdapters gives the engine the current adapter list and recomputes
// every app's binding. Apps whose network dropped, returned or changed
// address are moved (their sessions closed); a new DNS server list alone
// moves nobody. It returns the events (also sent to OnEvent).
func (e *Engine) SetAdapters(adapters []netinfo.Adapter) []Event {
	e.mu.Lock()
	e.adapters = map[string]netinfo.Adapter{}
	for _, a := range adapters {
		g := strings.ToUpper(a.GUID)
		if a.Up && a.Type != "loopback" {
			e.adapters[g] = a
		}
		e.known[g] = a.Alias
	}
	var evs []Event
	for _, id := range e.sortedIDs() {
		a := e.apps[id]
		nb := e.bindingFor(a)
		ob := a.bind
		if ev, moved := change(a, ob, nb); moved {
			a.bind = nb
			a.srv.Switch(nb)
			if ev.Text != "" {
				evs = append(evs, ev)
			}
		} else if !slices.Equal(ob.DNS, nb.DNS) || ob.IfIndex4 != nb.IfIndex4 || ob.IfIndex6 != nb.IfIndex6 {
			a.bind = nb
			a.srv.SetBinding(nb)
		}
	}
	e.mu.Unlock()
	e.emit(evs)
	return evs
}

// change decides whether a binding change must move the app, and words it.
func change(a *appState, ob, nb socks.Binding) (Event, bool) {
	ev := Event{Time: time.Now(), AppID: a.ID, App: a.Name}
	wasUp := ob.Mode == socks.ModeNetwork && ob.Up
	isUp := nb.Mode == socks.ModeNetwork && nb.Up
	switch {
	case ob.Mode == nb.Mode && ob.Up == nb.Up && ob.Src4 == nb.Src4 && ob.Src6 == nb.Src6 && ob.Why == nb.Why:
		return ev, false
	case wasUp && !isUp:
		ev.Kind = EventNetworkDown
		if nb.Mode == socks.ModeDefault {
			ev.Text = fmt.Sprintf("%s: %s dropped; using the default network until it returns (fallback rule)", a.Name, ob.Name)
		} else {
			ev.Text = fmt.Sprintf("%s: %s dropped; its traffic is blocked until it returns (rule)", a.Name, ob.Name)
		}
	case !wasUp && isUp && a.Route.Kind == RouteNetwork:
		ev.Kind = EventNetworkBack
		ev.Text = fmt.Sprintf("%s: %s is back; the app is on it again", a.Name, nb.Name)
	case wasUp && isUp:
		ev.Kind = EventAddressChanged
		ev.Text = fmt.Sprintf("%s: %s has a new address; the app's connections were closed so it reconnects", a.Name, nb.Name)
	}
	return ev, true
}

func (e *Engine) sortedIDs() []string {
	ids := make([]string, 0, len(e.apps))
	for id := range e.apps {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// Add starts an app's port. The port must be free.
func (e *Engine) Add(app App) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.apps[app.ID]; ok {
		return fmt.Errorf("app %q is already managed", app.ID)
	}
	a := &appState{App: app}
	a.bind = e.bindingFor(a)
	srv := socks.NewServer(a.bind)
	srv.Label = app.Name
	srv.Logf = e.Logf
	srv.Verbose = e.Verbose
	srv.OnRefused = func(b socks.Binding) { e.blocked(a, b) }
	addr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), app.Port)
	if err := srv.Listen(addr.String()); err != nil {
		return fmt.Errorf("port for %s (%s): %w", app.Name, addr, err)
	}
	a.srv, a.addr = srv, srv.Addr()
	e.apps[app.ID] = a
	go func() {
		if err := srv.Serve(); err != nil {
			e.Logf("%s: proxy stopped: %v", app.Name, err)
		}
	}()
	return nil
}

// Remove stops an app's port and closes its sessions.
func (e *Engine) Remove(id string) error {
	e.mu.Lock()
	a, ok := e.apps[id]
	delete(e.apps, id)
	e.mu.Unlock()
	if !ok {
		return ErrUnknownApp
	}
	return a.srv.Close()
}

// Switch moves an app to a new route at once: the map changes atomically,
// then only that app's TCP connections are closed, so it reconnects
// through the new route, and its UDP sessions move there (see
// socks.Server.Switch). Other apps are not touched. If the target
// network is not connected, nothing changes and ErrNetworkDown is
// returned. Saving the rule is the caller's job.
func (e *Engine) Switch(id string, to Route) (SwitchResult, error) { return e.move(id, to, false) }

// Revert is Switch back to the saved route after a temporary one. It also
// moves the app if that network is not connected: then the app's rule for
// a dropped network applies.
func (e *Engine) Revert(id string, to Route) (SwitchResult, error) { return e.move(id, to, true) }

func (e *Engine) move(id string, to Route, evenIfDown bool) (SwitchResult, error) {
	e.mu.Lock()
	a, ok := e.apps[id]
	if !ok {
		e.mu.Unlock()
		return SwitchResult{}, ErrUnknownApp
	}
	res := SwitchResult{From: a.Route, To: to}
	if to.Kind == RouteNetwork && !evenIfDown {
		if _, up := e.usable(to.Network); !up {
			name := e.netName(to.Network)
			e.mu.Unlock()
			return res, fmt.Errorf("%w: %s; %s stays on %s", ErrNetworkDown, name, a.Name, Effective(a.bind))
		}
	}
	if a.Route.Equal(to) {
		res.Unchanged, res.Effective = true, Effective(a.bind)
		e.mu.Unlock()
		return res, nil
	}
	a.Route = to
	a.bind = e.bindingFor(a)
	res.TCP, res.UDP = a.srv.Switch(a.bind)
	res.Effective = Effective(a.bind)
	text := fmt.Sprintf("%s moved to %s (%s)", a.Name, res.Effective, moved(res.TCP, res.UDP))
	if to.Kind == RouteBlock {
		text = fmt.Sprintf("%s is now blocked by its rule (TCP connections closed: %d, UDP sessions closed: %d)", a.Name, res.TCP, res.UDP)
	}
	ev := Event{Time: time.Now(), Kind: EventSwitched, AppID: a.ID, App: a.Name, Text: text}
	a.gen++
	if a.bind.Mode == socks.ModeDefault || a.bind.Mode == socks.ModeNetwork && a.bind.Up {
		e.watchReconnect(a, res.TCP > 0, res.UDP > 0, res.Effective, e.reconnectWait)
	}
	e.mu.Unlock()
	e.emit([]Event{ev})
	return res, nil
}

// Refused reports an attempt to go online that never reached the app's port,
// because Windows' firewall stopped it. If the app's route carries nothing
// now, it is logged and told like one that did.
func (e *Engine) Refused(id, proto string) {
	e.mu.Lock()
	a := e.apps[id]
	e.mu.Unlock()
	if a != nil {
		a.srv.Refused(proto)
	}
}

// blocked tells the user, once per switch and hour, that an app wanted to
// go online although its rule blocks it.
func (e *Engine) blocked(a *appState, b socks.Binding) {
	if b.Mode != socks.ModeBlock {
		return // its network dropped, which was reported then
	}
	e.mu.Lock()
	told := !a.toldAt.IsZero() && a.toldGen == a.gen && time.Since(a.toldAt) < time.Hour
	if !told {
		a.toldAt, a.toldGen = time.Now(), a.gen
	}
	ev := Event{Time: time.Now(), Kind: EventBlocked, AppID: a.ID, App: a.Name, Text: a.Name + " tried to go online and was blocked by its rule"}
	e.mu.Unlock()
	if !told {
		e.emit([]Event{ev})
	}
}

// SwitchMany moves several apps to one route. Each result or error is
// keyed by app ID; a down target network refuses all of them.
func (e *Engine) SwitchMany(ids []string, to Route) (map[string]SwitchResult, map[string]error) {
	res, errs := map[string]SwitchResult{}, map[string]error{}
	for _, id := range ids {
		r, err := e.Switch(id, to)
		if err != nil {
			errs[id] = err
		} else {
			res[id] = r
		}
	}
	return res, errs
}

// SetOnDrop changes what happens to an app when its network drops, and
// applies it at once if the network is down now.
func (e *Engine) SetOnDrop(id string, d OnDrop) error {
	e.mu.Lock()
	a, ok := e.apps[id]
	if !ok {
		e.mu.Unlock()
		return ErrUnknownApp
	}
	a.OnDrop = d
	nb := e.bindingFor(a)
	var evs []Event
	if ev, moved := change(a, a.bind, nb); moved {
		a.bind = nb
		a.srv.Switch(nb)
		if ev.Text != "" {
			evs = append(evs, ev)
		}
	}
	e.mu.Unlock()
	e.emit(evs)
	return nil
}

// moved words what a switch did to an app's sessions.
func moved(tcp, udp int) string {
	return fmt.Sprintf("TCP connections closed so they reconnect: %d, UDP sessions moved: %d", tcp, udp)
}

// DefaultChanged moves the sessions of every app that uses the default
// network (by its route or by a fallback) to the new default at once. Call it after the default network changes. Apps
// without a rule are not SplitLink's: they keep their connections until
// they reconnect by themselves.
func (e *Engine) DefaultChanged() int {
	e.mu.Lock()
	var evs []Event
	n := 0
	for _, id := range e.sortedIDs() {
		a := e.apps[id]
		if a.bind.Mode != socks.ModeDefault {
			continue
		}
		tcp, udp := a.srv.Switch(a.bind)
		n++
		evs = append(evs, Event{Time: time.Now(), Kind: EventDefaultChanged, AppID: a.ID, App: a.Name,
			Text: fmt.Sprintf("%s follows the new default network (%s)", a.Name, moved(tcp, udp))})
	}
	e.mu.Unlock()
	e.emit(evs)
	return n
}

// Apps returns every app's state, sorted by ID.
func (e *Engine) Apps() []Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []Status
	for _, id := range e.sortedIDs() {
		a := e.apps[id]
		tcp, udp := a.srv.Sessions()
		out = append(out, Status{App: a.App, Addr: a.addr, Effective: Effective(a.bind), Binding: a.bind,
			TCP: tcp, UDP: udp, Stats: &a.srv.Stats})
	}
	return out
}

// App returns one app's state.
func (e *Engine) App(id string) (Status, bool) {
	for _, s := range e.Apps() {
		if s.ID == id {
			return s, true
		}
	}
	return Status{}, false
}

// Connected reports whether a network can carry traffic now.
func (e *Engine) Connected(guid string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, ok := e.usable(guid)
	return ok
}

// proxy returns an app's port as the checks see it.
func (e *Engine) proxy(id string) *Proxy {
	e.mu.Lock()
	defer e.mu.Unlock()
	a, ok := e.apps[id]
	if !ok {
		return nil
	}
	name := a.Name
	if a.Route.Kind == RouteNetwork {
		name = e.netName(a.Route.Network)
	}
	return &Proxy{Name: name, GUID: a.Route.Network, Addr: a.addr, Server: a.srv}
}

// Run watches the networks every interval until ctx ends, reading the
// adapters (and, when they change, Windows' IPv6 internet verdict) and
// applying them with SetAdapters. It also notices when the default network
// changes and moves the apps that follow it.
func (e *Engine) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	var lastKey string
	e.watchDefault() // remember the default the apps start on
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		adapters, err := e.Adapters()
		if err != nil {
			e.Logf("watch: %v", err)
			continue
		}
		if k := adapterKey(adapters); k != lastKey {
			lastKey = k
			if m, err := netinfo.IPv6Internet(); err == nil {
				e.mu.Lock()
				e.v6inet = m
				e.mu.Unlock()
			}
		}
		e.SetAdapters(adapters)
		e.watchDefault()
	}
}

// RefreshIPv6Internet reads Windows' IPv6 internet verdict now.
func (e *Engine) RefreshIPv6Internet() {
	if m, err := netinfo.IPv6Internet(); err == nil {
		e.mu.Lock()
		e.v6inet = m
		e.mu.Unlock()
	}
}

func adapterKey(adapters []netinfo.Adapter) string {
	var parts []string
	for _, a := range adapters {
		if a.Up {
			s6, _ := a.SourceIPv6()
			s4, _ := a.SourceIPv4()
			parts = append(parts, fmt.Sprintf("%s/%d/%s/%s", a.GUID, a.LUID, s4, s6))
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

// Close stops every app's port.
func (e *Engine) Close() {
	e.mu.Lock()
	apps := e.apps
	e.apps = map[string]*appState{}
	e.mu.Unlock()
	for _, a := range apps {
		a.srv.Close()
	}
}
