// Package netmgr switches the default network by changing interface
// metrics, and saves and restores the original settings.
//
// Planning is pure (this file) so it can be tested without admin rights;
// reading and writing the system lives in the _windows files.
package netmgr

import (
	"fmt"
	"slices"
	"sort"
)

// Family is an address family: 4 or 6.
type Family int

const (
	V4 Family = 4
	V6 Family = 6
)

func (f Family) String() string { return fmt.Sprintf("IPv%d", int(f)) }

// Families lists both families in a fixed order.
var Families = []Family{V4, V6}

// Setting is the part of an IP interface that SplitLink changes. It is
// exactly what gets saved and restored.
type Setting struct {
	Auto                 bool   `json:"automaticMetric"`
	Metric               uint32 `json:"metric"` // meaningful only when Auto is false
	DisableDefaultRoutes bool   `json:"disableDefaultRoutes"`
}

func (s Setting) String() string {
	m := "auto"
	if !s.Auto {
		m = fmt.Sprintf("%d", s.Metric)
	}
	if s.DisableDefaultRoutes {
		return "metric " + m + ", default routes OFF"
	}
	return "metric " + m
}

// Same reports whether two settings are equivalent. The metric number of
// an automatic interface is chosen by Windows (it follows link speed), so
// it is not compared.
func (s Setting) Same(o Setting) bool {
	if s.Auto != o.Auto || s.DisableDefaultRoutes != o.DisableDefaultRoutes {
		return false
	}
	return s.Auto || s.Metric == o.Metric
}

// FamilyState is one family of one interface as it is right now.
type FamilyState struct {
	Present bool    `json:"present"` // an IP interface exists for this family
	Setting Setting `json:"setting"`
	// Metric is the interface metric Windows is using now (for automatic
	// interfaces this is the computed value).
	Metric uint32 `json:"currentMetric"`
	// HasDefault is true when the routing table holds a default route on
	// this interface; RouteMetric is the lowest such route's own metric.
	HasDefault  bool   `json:"hasDefaultRoute"`
	RouteMetric uint32 `json:"defaultRouteMetric"`
}

// Effective is the metric Windows compares between default routes.
func (f FamilyState) Effective() uint32 { return f.RouteMetric + f.Metric }

// Competes reports whether this family's default route is in play.
func (f FamilyState) Competes() bool {
	return f.Present && f.HasDefault && !f.Setting.DisableDefaultRoutes
}

// Iface is one network adapter as the planner sees it.
type Iface struct {
	GUID    string      `json:"guid"`
	Alias   string      `json:"alias"`
	LUID    uint64      `json:"luid"`
	IfIndex uint32      `json:"ifIndex"`
	Up      bool        `json:"up"`
	V4      FamilyState `json:"ipv4"`
	V6      FamilyState `json:"ipv6"`
}

// Fam returns the state of one family.
func (i *Iface) Fam(f Family) *FamilyState {
	if f == V4 {
		return &i.V4
	}
	return &i.V6
}

// Change is one family of one interface moving from one Setting to another.
type Change struct {
	GUID   string  `json:"guid"`
	Alias  string  `json:"alias"`
	Family Family  `json:"family"`
	From   Setting `json:"from"`
	To     Setting `json:"to"`
	Reason string  `json:"reason"`
}

func (c Change) String() string {
	return fmt.Sprintf("%s %s: %s -> %s (%s)", c.Alias, c.Family, c.From, c.To, c.Reason)
}

// Options tune planning.
type Options struct {
	// TargetMetric is the manual metric given to the default network.
	TargetMetric uint32
	// Margin is how far above the default network a competing network's
	// effective metric is pushed when it has to be raised.
	Margin uint32
	// KeepOtherFamilies leaves other networks' default routes alone in a
	// family the default network lacks (e.g. IPv6 on an IPv4-only WiFi).
	// Off by default: then that family is switched off on the others so it
	// cannot carry traffic that should use the default network.
	KeepOtherFamilies bool
}

// DefaultOptions are the options SplitLink uses.
func DefaultOptions() Options { return Options{TargetMetric: 1, Margin: 10} }

// maxMetric is the largest interface metric Windows accepts.
const maxMetric = 9999

// Plan returns the changes needed for target (by GUID) to be the default
// network, given the current state. It is idempotent: once the changes are
// applied, planning again returns no changes. Notes explain decisions.
//
// If the target is missing or down, Plan returns no changes and a note:
// Windows then falls back to the remaining networks by itself.
func Plan(ifaces []Iface, target string, o Options) (changes []Change, notes []string, err error) {
	if o.TargetMetric == 0 {
		o.TargetMetric = 1
	}
	var t *Iface
	for i := range ifaces {
		if ifaces[i].GUID == target {
			t = &ifaces[i]
		}
	}
	if t == nil || !t.Up {
		return nil, []string{"default network is not connected; Windows uses the remaining networks until it returns"}, nil
	}
	if !t.V4.HasDefault && !t.V6.HasDefault {
		return nil, nil, fmt.Errorf("%s has no default gateway, so it cannot be the default network", t.Alias)
	}

	for _, f := range Families {
		tf := t.Fam(f)
		if tf.HasDefault {
			want := Setting{Auto: false, Metric: o.TargetMetric, DisableDefaultRoutes: false}
			if !tf.Setting.Same(want) {
				changes = append(changes, Change{GUID: t.GUID, Alias: t.Alias, Family: f, From: tf.Setting, To: want,
					Reason: "make it the default network"})
			}
			eT := tf.RouteMetric + o.TargetMetric
			for i := range ifaces {
				oi := &ifaces[i]
				of := oi.Fam(f)
				if oi.GUID == t.GUID || !oi.Up || !of.Competes() {
					continue
				}
				if of.Effective() > eT {
					continue
				}
				m := uint32(1)
				if need := int64(eT) + int64(o.Margin) - int64(of.RouteMetric); need > 1 {
					m = uint32(min(need, maxMetric))
				}
				to := Setting{Auto: false, Metric: m, DisableDefaultRoutes: false}
				changes = append(changes, Change{GUID: oi.GUID, Alias: oi.Alias, Family: f, From: of.Setting, To: to,
					Reason: fmt.Sprintf("its effective metric %d would compete with %s's %d", of.Effective(), t.Alias, eT)})
			}
			continue
		}

		// The target has no default route in this family.
		var others []string
		for i := range ifaces {
			oi := &ifaces[i]
			if oi.GUID != t.GUID && oi.Up && oi.Fam(f).Competes() {
				others = append(others, oi.Alias)
			}
		}
		if len(others) == 0 {
			continue
		}
		if o.KeepOtherFamilies {
			notes = append(notes, fmt.Sprintf("%s has no %s; %s traffic still uses %v (kept on request)", t.Alias, f, f, others))
			continue
		}
		for i := range ifaces {
			oi := &ifaces[i]
			of := oi.Fam(f)
			if oi.GUID == t.GUID || !oi.Up || !of.Competes() {
				continue
			}
			to := of.Setting
			to.DisableDefaultRoutes = true
			changes = append(changes, Change{GUID: oi.GUID, Alias: oi.Alias, Family: f, From: of.Setting, To: to,
				Reason: fmt.Sprintf("%s has no %s, so %s default routes elsewhere are switched off; apps fall back to IPv4", t.Alias, f, f)})
		}
	}
	sort.SliceStable(changes, func(i, j int) bool {
		if changes[i].GUID == target && changes[j].GUID != target {
			return true
		}
		return false
	})
	return changes, notes, nil
}

// PlanFromOriginals plans target as the default network starting from the
// original settings of the adapters SplitLink has already changed (saved),
// and returns the changes needed from the current settings. Moving the
// default from A to B therefore undoes what was done for A instead of
// stacking on it, and an adapter no longer in the way goes back to its
// original setting. Like Plan it is idempotent. An original automatic
// metric is assumed to be the value Windows used when it was saved.
func PlanFromOriginals(ifaces []Iface, saved map[string]SavedIface, target string, o Options) (changes []Change, notes []string, err error) {
	virt := slices.Clone(ifaces)
	desired := map[string]Setting{}
	key := func(g string, f Family) string { return g + "/" + f.String() }
	for i := range virt {
		sv, ok := saved[virt[i].GUID]
		if !ok {
			continue
		}
		for _, f := range Families {
			if s, fs := sv.Fam(f), virt[i].Fam(f); s != nil && fs.Present {
				fs.Setting, fs.Metric = *s, s.Metric
				desired[key(virt[i].GUID, f)] = *s
			}
		}
	}
	want, notes, err := Plan(virt, target, o)
	if err != nil {
		return nil, notes, err
	}
	reasons := map[string]string{}
	for _, c := range want {
		desired[key(c.GUID, c.Family)] = c.To
		reasons[key(c.GUID, c.Family)] = c.Reason
	}
	for _, it := range ifaces {
		for _, f := range Families {
			fs := it.Fam(f)
			d, ok := desired[key(it.GUID, f)]
			if !fs.Present || !ok || fs.Setting.Same(d) {
				continue
			}
			r := reasons[key(it.GUID, f)]
			if r == "" {
				r = "back to its original setting; no longer needed for the default network"
			}
			changes = append(changes, Change{GUID: it.GUID, Alias: it.Alias, Family: f, From: fs.Setting, To: d, Reason: r})
		}
	}
	sort.SliceStable(changes, func(i, j int) bool {
		return changes[i].GUID == target && changes[j].GUID != target
	})
	return changes, notes, nil
}

// Mismatch is a difference found when verifying a restore.
type Mismatch struct {
	GUID   string  `json:"guid"`
	Alias  string  `json:"alias"`
	Family Family  `json:"family"`
	Want   Setting `json:"want"`
	Got    Setting `json:"got"`
}

func (m Mismatch) String() string {
	return fmt.Sprintf("%s %s: expected %s, found %s", m.Alias, m.Family, m.Want, m.Got)
}

// Compare checks current interfaces against saved settings. Interfaces
// that are not connected are returned in missing (they cannot be checked).
func Compare(saved map[string]SavedIface, now []Iface) (mismatches []Mismatch, missing []string) {
	byGUID := map[string]*Iface{}
	for i := range now {
		byGUID[now[i].GUID] = &now[i]
	}
	keys := make([]string, 0, len(saved))
	for k := range saved {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, g := range keys {
		s := saved[g]
		cur, ok := byGUID[g]
		if !ok {
			missing = append(missing, s.Alias)
			continue
		}
		for _, f := range Families {
			want := s.Fam(f)
			if want == nil {
				continue
			}
			cf := cur.Fam(f)
			if !cf.Present {
				missing = append(missing, fmt.Sprintf("%s %s", s.Alias, f))
				continue
			}
			if !cf.Setting.Same(*want) {
				mismatches = append(mismatches, Mismatch{GUID: g, Alias: s.Alias, Family: f, Want: *want, Got: cf.Setting})
			}
		}
	}
	return mismatches, missing
}
