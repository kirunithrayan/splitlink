//go:build windows

package desktop

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"splitlink/internal/api"
	"splitlink/internal/brand"
)

// Item is one line of the tray menu. A line with Sub opens a menu of its
// own; Do is what a click asks the service for.
type Item struct {
	Label    string
	Checked  bool
	Disabled bool
	Line     bool // a separator
	Sub      []Item
	Do       api.Request
}

// Tray is what the tray icon shows.
type Tray struct {
	Mark    brand.Mark
	Tooltip string
	Items   []Item // above "Open" and "Quit"
}

// maxTrayApps keeps the menu on the screen.
const maxTrayApps = 25

// NewTray words a state for the tray.
func NewTray(st State) Tray {
	switch st.Service {
	case Running:
	case Missing:
		return Tray{Mark: brand.Off, Tooltip: "SplitLink: its service is not installed"}
	default:
		return Tray{Mark: brand.Trouble, Tooltip: "SplitLink: its service is not running"}
	}
	s := st.Status
	t := Tray{Tooltip: "SplitLink: routing is on", Items: []Item{{Label: "Routing", Checked: !s.Paused, Do: api.Request{Cmd: api.CmdStop}}}}
	switch {
	case s.Paused:
		t.Mark, t.Tooltip, t.Items[0].Do.Cmd = brand.Off, "SplitLink: routing is off", api.CmdStart
	case s.Problem != "" || s.Held || s.Unseen != "":
		t.Mark, t.Tooltip = brand.Trouble, "SplitLink: apps are not routed. Open it to see why"
	}
	if len(s.Apps) == 0 {
		return t
	}
	t.Items = append(t.Items, Item{Line: true})
	nets := append([]api.Network{}, s.Networks...)
	sort.SliceStable(nets, func(i, j int) bool { return nets[i].Connected && !nets[j].Connected })
	for i, a := range s.Apps {
		if i == maxTrayApps {
			t.Items = append(t.Items, Item{Label: fmt.Sprintf("%d more in the window", len(s.Apps)-i), Disabled: true})
			break
		}
		if a.Protected != "" {
			t.Items = append(t.Items, Item{Label: label(a.Name) + ": protected", Disabled: true})
			continue
		}
		route, where := a.Route, a.RouteName
		if a.Temporary != "" {
			route, where = a.Temporary, a.TemporaryName
		}
		to := func(name, route2 string) Item {
			return Item{Label: name, Checked: strings.EqualFold(route, route2), Do: api.Request{Cmd: api.CmdSwitch, Apps: []string{a.Name}, Route: route2}}
		}
		app := Item{Label: label(a.Name) + ": " + label(where)}
		if a.NotFound && filepath.IsAbs(a.Program) {
			app.Label = label(a.Name) + ": program not found"
		}
		for _, n := range nets {
			it := to(label(n.Name), n.GUID)
			if !n.Connected {
				it.Label += " (not connected)"
				it.Disabled = !it.Checked
			}
			app.Sub = append(app.Sub, it)
		}
		def := "Default network"
		if s.Default.IPv4 != "" {
			def += " (" + label(s.Default.IPv4) + ")"
		}
		app.Sub = append(app.Sub, Item{Line: true}, to(def, "default"), to("Block", "block"))
		t.Items = append(t.Items, app)
	}
	return t
}

// label keeps Windows from taking & for a shortcut key.
func label(s string) string { return strings.ReplaceAll(s, "&", "&&") }
