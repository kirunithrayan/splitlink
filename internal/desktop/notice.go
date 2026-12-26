//go:build windows

package desktop

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"splitlink/internal/api"
	"splitlink/internal/engine"
)

// Notice is one Windows notification.
type Notice struct{ Title, Text string }

// appNotice is about one app.
func appNotice(ev api.Event) (Notice, bool) {
	switch engine.EventKind(ev.Kind) {
	case engine.EventBlocked:
		return Notice{ev.App + " was blocked", "It tried to go online, and its rule blocks it. You can change the rule in SplitLink."}, true
	case engine.EventNotReconnected:
		return Notice{ev.App + " has not reconnected", "It has received nothing since you moved it. It may be idle. If it is stuck, restart it. Some networks also block some apps."}, true
	}
	return Notice{}, false
}

// lostNotice is about programs that are not where their rules say. told are
// those the user has heard of. It returns them as they are from now on: each
// is told once, until it was there again.
func lostNotice(s *api.Status, told []string) (n Notice, tell bool, now []string) {
	var fresh []string
	for _, a := range s.Apps {
		if !filepath.IsAbs(a.Program) {
			continue // it is looked for wherever it runs
		}
		knows := slices.Contains(told, a.Program)
		if a.NotFound || knows && a.Now == "" { // without routing nobody has looked
			now = append(now, a.Program)
		}
		if a.NotFound && !knows {
			fresh = append(fresh, a.Name)
		}
	}
	switch len(fresh) {
	case 0:
		return n, false, now
	case 1:
		n = Notice{"SplitLink can't find " + fresh[0], "It is not where its rule says. If an update moved it, it uses the default network now: add it again. If you removed it, remove its rule."}
	default:
		n = Notice{fmt.Sprintf("SplitLink can't find %d apps", len(fresh)), names(fresh) + " are not where their rules say. If an update moved them, they use the default network now: add them again. If you removed them, remove their rules."}
	}
	return n, true, now
}

// networkNotice is about a network that dropped or returned, and what that
// means for the apps on it. s is the state a moment later.
func networkNotice(ev api.Event, s *api.Status) (Notice, bool) {
	if s.Paused {
		return Notice{}, false
	}
	var net *api.Network
	for i := range s.Networks {
		if strings.EqualFold(s.Networks[i].GUID, ev.Network) {
			net = &s.Networks[i]
		}
	}
	lost := ev.Kind == api.EventNetworkLost
	if net != nil && net.Connected == lost {
		return Notice{}, false // it has changed again
	}
	if net == nil && !lost {
		return Notice{}, false
	}
	name := strings.TrimSuffix(strings.TrimSuffix(ev.Text, " is not connected any more"), " is connected")
	if net != nil {
		name = net.Name
	}
	var blocked, moved []string
	for _, a := range s.Apps {
		route := a.Route
		if a.Temporary != "" {
			route = a.Temporary
		}
		switch {
		case a.Protected != "" || !strings.EqualFold(route, ev.Network):
		case a.OnDrop == "fallback":
			moved = append(moved, a.Name)
		default:
			blocked = append(blocked, a.Name)
		}
	}
	if !lost {
		text := "No app has a rule for it."
		if on := append(blocked, moved...); len(on) > 0 {
			text = fmt.Sprintf("%s %s on it again.", names(on), be(on))
		}
		return Notice{name + " is back", text}, true
	}
	var text []string
	if len(blocked) > 0 {
		text = append(text, fmt.Sprintf("%s %s blocked until it returns.", names(blocked), be(blocked)))
	}
	if len(moved) > 0 {
		text = append(text, fmt.Sprintf("%s %s the default network for now.", names(moved), map[bool]string{true: "uses", false: "use"}[len(moved) == 1]))
	}
	if len(text) == 0 {
		text = []string{"No app has a rule for it."}
	}
	return Notice{name + " dropped", strings.Join(text, " ")}, true
}

func be(list []string) string {
	if len(list) == 1 {
		return "is"
	}
	return "are"
}

// names lists up to three names in words.
func names(list []string) string {
	switch n := len(list); {
	case n == 1:
		return list[0]
	case n <= 3:
		return strings.Join(list[:n-1], ", ") + " and " + list[n-1]
	default:
		return fmt.Sprintf("%s, %s and %d more", list[0], list[1], n-2)
	}
}
