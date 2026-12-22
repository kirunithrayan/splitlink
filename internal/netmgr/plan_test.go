package netmgr

import (
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	wifi   = "{WIFI}"
	tether = "{TETHER}"
)

func auto(m uint32) Setting   { return Setting{Auto: true, Metric: m} }
func manual(m uint32) Setting { return Setting{Metric: m} }

func fam(s Setting, hasDefault bool, routeMetric uint32) FamilyState {
	return FamilyState{Present: true, Setting: s, Metric: s.Metric, HasDefault: hasDefault, RouteMetric: routeMetric}
}

// The machine as measured on 2026-12-19: WiFi IPv4 only, tether dual-stack.
func machine() []Iface {
	return []Iface{
		{GUID: wifi, Alias: "WiFi", LUID: 1, IfIndex: 11, Up: true,
			V4: fam(auto(50), true, 0), V6: fam(auto(50), false, 0)},
		{GUID: tether, Alias: "Ethernet", LUID: 2, IfIndex: 10, Up: true,
			V4: fam(auto(25), true, 0), V6: fam(auto(25), true, 16)},
	}
}

// applyAll mimics Windows applying the changes to the model.
func applyAll(ifaces []Iface, changes []Change) {
	for _, c := range changes {
		for i := range ifaces {
			if ifaces[i].GUID != c.GUID {
				continue
			}
			f := ifaces[i].Fam(c.Family)
			f.Setting = c.To
			if !c.To.Auto {
				f.Metric = c.To.Metric
			}
		}
	}
}

func find(t *testing.T, changes []Change, guid string, f Family) Change {
	t.Helper()
	for _, c := range changes {
		if c.GUID == guid && c.Family == f {
			return c
		}
	}
	t.Fatalf("no change for %s %s in %v", guid, f, changes)
	return Change{}
}

func TestPlanWiFiDefaultSwitchesOffTetherIPv6(t *testing.T) {
	ifs := machine()
	changes, _, err := Plan(ifs, wifi, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 2 {
		t.Fatalf("want 2 changes, got %v", changes)
	}
	if c := find(t, changes, wifi, V4); !c.To.Same(manual(1)) {
		t.Errorf("WiFi IPv4 -> %v, want manual 1", c.To)
	}
	if c := find(t, changes, tether, V6); !c.To.DisableDefaultRoutes || !c.To.Auto {
		t.Errorf("tether IPv6 -> %v, want default routes off and metric kept automatic", c.To)
	}
	if changes[0].GUID != wifi {
		t.Errorf("target should be changed first, got %v", changes[0])
	}
	// Tether IPv4 (effective 25) already loses to WiFi (effective 1).
	for _, c := range changes {
		if c.GUID == tether && c.Family == V4 {
			t.Errorf("tether IPv4 should not change: %v", c)
		}
	}
}

func TestPlanIsIdempotent(t *testing.T) {
	for _, target := range []string{wifi, tether} {
		ifs := machine()
		changes, _, err := Plan(ifs, target, DefaultOptions())
		if err != nil {
			t.Fatal(err)
		}
		applyAll(ifs, changes)
		again, _, err := Plan(ifs, target, DefaultOptions())
		if err != nil {
			t.Fatal(err)
		}
		if len(again) != 0 {
			t.Errorf("target %s: second plan should be empty, got %v", target, again)
		}
	}
}

func TestPlanTetherDefault(t *testing.T) {
	ifs := machine()
	changes, notes, err := Plan(ifs, tether, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 2 || len(notes) != 0 {
		t.Fatalf("changes %v notes %v", changes, notes)
	}
	find(t, changes, tether, V4)
	find(t, changes, tether, V6)
}

func TestPlanRaisesCompetitorThatWouldWin(t *testing.T) {
	ifs := machine()
	// WiFi has a manual metric of 1: as low as the target will get.
	ifs[0].V4 = fam(manual(1), true, 0)
	changes, _, err := Plan(ifs, tether, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	c := find(t, changes, wifi, V4)
	// eT = 0 + 1; competitor needs eT + margin - its route metric = 11.
	if !c.To.Same(manual(11)) {
		t.Fatalf("WiFi raised to %v, want manual 11", c.To)
	}
}

func TestPlanUsesRouteMetrics(t *testing.T) {
	ifs := machine()
	// Target's IPv6 default route has a high route metric (256).
	ifs[1].V6 = fam(auto(25), true, 256)
	ifs[0].V6 = fam(auto(50), true, 0) // WiFi gets IPv6 too: effective 50
	changes, _, err := Plan(ifs, tether, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	c := find(t, changes, wifi, V6)
	// eT = 256 + 1 = 257; WiFi needs 257 + 10 - 0 = 267.
	if !c.To.Same(manual(267)) {
		t.Fatalf("WiFi IPv6 -> %v, want manual 267", c.To)
	}
	applyAll(ifs, changes)
	if again, _, _ := Plan(ifs, tether, DefaultOptions()); len(again) != 0 {
		t.Fatalf("not idempotent: %v", again)
	}
}

func TestPlanKeepOtherFamilies(t *testing.T) {
	ifs := machine()
	o := DefaultOptions()
	o.KeepOtherFamilies = true
	changes, notes, err := Plan(ifs, wifi, o)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 1 || changes[0].GUID != wifi {
		t.Fatalf("want only the WiFi change, got %v", changes)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "IPv6") {
		t.Fatalf("want an IPv6 note, got %v", notes)
	}
}

func TestPlanTargetDownOrUnusable(t *testing.T) {
	ifs := machine()
	ifs[0].Up = false
	changes, notes, err := Plan(ifs, wifi, DefaultOptions())
	if err != nil || len(changes) != 0 || len(notes) != 1 {
		t.Fatalf("down target: changes %v notes %v err %v", changes, notes, err)
	}
	ifs = machine()
	ifs[0].V4.HasDefault = false
	if _, _, err := Plan(ifs, wifi, DefaultOptions()); err == nil {
		t.Fatal("target without any default route must be refused")
	}
}

func TestPlanIgnoresDownCompetitor(t *testing.T) {
	ifs := machine()
	ifs[0].Up = false // WiFi down but its stale default route still listed
	ifs[0].V4 = fam(manual(1), true, 0)
	changes, _, err := Plan(ifs, tether, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range changes {
		if c.GUID == wifi {
			t.Fatalf("down adapter must not be touched: %v", c)
		}
	}
}

func TestCompare(t *testing.T) {
	saved := map[string]SavedIface{
		wifi:     {GUID: wifi, Alias: "WiFi", V4: &Setting{Auto: true, Metric: 45}, V6: &Setting{Auto: true}},
		tether:   {GUID: tether, Alias: "Ethernet", V4: &Setting{Metric: 30}},
		"{GONE}": {GUID: "{GONE}", Alias: "Old", V4: &Setting{Auto: true}},
	}
	now := machine() // WiFi auto 50 (Windows recomputed), tether auto 25
	mm, missing := Compare(saved, now)
	if len(mm) != 1 || mm[0].GUID != tether {
		t.Fatalf("mismatches %v: want only tether (manual 30 vs auto)", mm)
	}
	if len(missing) != 1 || missing[0] != "Old" {
		t.Fatalf("missing %v", missing)
	}
}

func TestSessionRoundTrip(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if s, err := ReadSession(dir); err != nil || s != nil {
		t.Fatalf("empty dir: %v %v", s, err)
	}
	ifs := machine()
	s := &Session{Version: 1, PID: 42, Started: time.Now().Round(time.Second), Target: wifi, TargetAlias: "WiFi",
		Saved:        map[string]SavedIface{wifi: SaveOriginal(ifs[0]), tether: SaveOriginal(ifs[1])},
		RoutesBefore: []RouteKey{{Family: V4, GUID: wifi, Alias: "WiFi", NextHop: netip.MustParseAddr("10.10.200.1")}}}
	if err := WriteSession(dir, s); err != nil {
		t.Fatal(err)
	}
	got, err := ReadSession(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got.PID != 42 || got.Target != wifi || !got.Saved[tether].V6.Same(auto(25)) || got.RoutesBefore[0].NextHop != s.RoutesBefore[0].NextHop {
		t.Fatalf("round trip mismatch: %+v", got)
	}
	if err := RemoveSession(dir); err != nil {
		t.Fatal(err)
	}
	if s, _ := ReadSession(dir); s != nil {
		t.Fatal("session should be gone")
	}
}

func TestDiffRoutes(t *testing.T) {
	gw := netip.MustParseAddr("10.10.200.1")
	a := RouteKey{Family: V4, GUID: wifi, NextHop: gw}
	b := RouteKey{Family: V4, GUID: tether, NextHop: netip.MustParseAddr("10.14.231.163")}
	gone, added := DiffRoutes([]RouteKey{a, b}, []RouteKey{a})
	if len(gone) != 1 || gone[0].GUID != tether || len(added) != 0 {
		t.Fatalf("gone %v added %v", gone, added)
	}
}

// TestRetargetUndoesPreviousDefault moves the default WiFi -> tether ->
// WiFi the way Manager does (originals saved before each first change) and
// checks nothing stacks: each step ends exactly where a fresh start on
// that network would, and every adapter the new default no longer needs
// is back on its original setting.
func TestRetargetUndoesPreviousDefault(t *testing.T) {
	ifaces := machine()
	saved := map[string]SavedIface{}
	step := func(target string) []Change {
		t.Helper()
		changes, _, err := PlanFromOriginals(ifaces, saved, target, DefaultOptions())
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range changes {
			if _, ok := saved[c.GUID]; !ok {
				for _, it := range ifaces {
					if it.GUID == c.GUID {
						saved[c.GUID] = SaveOriginal(it)
					}
				}
			}
		}
		applyAll(ifaces, changes)
		again, _, _ := PlanFromOriginals(ifaces, saved, target, DefaultOptions())
		if len(again) != 0 {
			t.Fatalf("not idempotent after moving to %s: %v", target, again)
		}
		return changes
	}
	settings := func() map[string]Setting {
		out := map[string]Setting{}
		for _, it := range ifaces {
			out[it.GUID+"/4"], out[it.GUID+"/6"] = it.V4.Setting, it.V6.Setting
		}
		return out
	}

	step(wifi)
	afterWiFi := settings()
	if s := afterWiFi[tether+"/6"]; !s.DisableDefaultRoutes {
		t.Fatalf("WiFi default left tether IPv6 on: %v", s)
	}

	ch := step(tether)
	if c := find(t, ch, wifi, V4); !c.To.Same(auto(50)) || !strings.Contains(c.Reason, "original") {
		t.Fatalf("WiFi IPv4 not returned to its original: %v", c)
	}
	if c := find(t, ch, tether, V6); c.To.DisableDefaultRoutes || c.To.Auto || c.To.Metric != 1 {
		t.Fatalf("tether IPv6 not made the default: %v", c)
	}
	got := settings()
	if !got[wifi+"/4"].Same(auto(50)) || !got[tether+"/4"].Same(manual(1)) {
		t.Fatalf("after moving to the tether: %v", got)
	}

	step(wifi)
	for k, v := range settings() {
		if !v.Same(afterWiFi[k]) {
			t.Fatalf("WiFi -> tether -> WiFi left %s at %v, a fresh start gives %v", k, v, afterWiFi[k])
		}
	}
	// Restoring the saved originals gives back the machine exactly.
	orig := machine()
	for _, o := range orig {
		for _, f := range Families {
			if s := saved[o.GUID].Fam(f); s != nil && !s.Same(o.Fam(f).Setting) {
				t.Fatalf("saved original of %s %s is %v, was %v", o.Alias, f, s, o.Fam(f).Setting)
			}
		}
	}
}
