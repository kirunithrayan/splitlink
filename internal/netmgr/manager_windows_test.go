//go:build windows

package netmgr

import (
	"errors"
	"testing"
)

func TestAdaptersChanged(t *testing.T) {
	a := &Snapshot{Ifaces: machine()}
	b := &Snapshot{Ifaces: machine()}
	if adaptersChanged(a, b) {
		t.Fatal("identical snapshots reported as changed")
	}
	b.Ifaces[1].LUID = 99 // tether re-created after replug
	if !adaptersChanged(a, b) {
		t.Fatal("re-created interface not detected")
	}
	b = &Snapshot{Ifaces: machine()[:1]} // tether unplugged
	if !adaptersChanged(a, b) {
		t.Fatal("removed adapter not detected")
	}
	b = &Snapshot{Ifaces: machine()}
	b.Ifaces[0].Up = false
	if !adaptersChanged(a, b) {
		t.Fatal("adapter going down not detected")
	}
}

// While Windows shuts down PowerShell gives no answer, and other programs may
// not start either.
func TestRestoreAtShutdown(t *testing.T) {
	defer func(a, b func() (*Snapshot, error), c func(uint64, Family, Setting) (uint32, error), d func(uint32, Family, bool) error) {
		readFast, readFull, setMetric, setIgnoreDefaultRoutes = a, b, c, d
	}(readFast, readFull, setMetric, setIgnoreDefaultRoutes)

	for name, c := range map[string]struct {
		flag     bool // SplitLink switched off WiFi's IPv6 default routes
		noNetsh  bool
		programs int
		complete bool
	}{
		"only metrics were changed":                 {programs: 0, complete: true},
		"a flag was changed, and netsh still works": {flag: true, programs: 1, complete: true},
		"a flag was changed, and netsh fails":       {flag: true, noNetsh: true, programs: 1},
	} {
		// What Windows has. A fast read leaves the flags out.
		now, flags, programs := machine(), map[string]bool{}, 0
		now[1].V4.Setting, now[1].V6.Setting = manual(1), manual(1)
		at := func(luid uint64) *Iface { return &now[luid-1] }
		readFast = func() (*Snapshot, error) {
			s := &Snapshot{Ifaces: append([]Iface(nil), now...)}
			return s, nil
		}
		readFull = func() (*Snapshot, error) {
			t.Errorf("%s: asked PowerShell", name)
			return nil, errors.New("exit status 1")
		}
		setMetric = func(luid uint64, f Family, s Setting) (uint32, error) {
			s.DisableDefaultRoutes = false
			at(luid).Fam(f).Setting = s
			return at(luid).IfIndex, nil
		}
		setIgnoreDefaultRoutes = func(ifIndex uint32, f Family, on bool) error {
			programs++
			if c.noNetsh {
				return errors.New("netsh: exit status 0xc0000142")
			}
			for _, it := range now {
				if it.IfIndex == ifIndex {
					flags[ddrKey(it.GUID, f)] = on
				}
			}
			return nil
		}

		m := &Manager{Dir: t.TempDir(), Logf: t.Logf, ddr: map[string]bool{}, sess: &Session{Version: 1, Target: tether,
			Saved: map[string]SavedIface{tether: SaveOriginal(machine()[1])}}}
		if c.flag {
			m.sess.Saved[wifi] = SaveOriginal(machine()[0])
			m.ddr[ddrKey(wifi, V6)], flags[ddrKey(wifi, V6)] = true, true
		}
		if err := WriteSession(m.Dir, m.sess); err != nil {
			t.Fatal(err)
		}
		rep := m.RestoreAtShutdown()
		if rep.Complete != c.complete || (len(rep.Errors) == 0) != c.complete {
			t.Errorf("%s: %q", name, rep.Describe())
		}
		if programs != c.programs {
			t.Errorf("%s: started %d programs, want %d", name, programs, c.programs)
		}
		if !now[1].V4.Setting.Auto || !now[1].V6.Setting.Auto {
			t.Errorf("%s: the metrics are still %v and %v", name, now[1].V4.Setting, now[1].V6.Setting)
		}
		if flags[ddrKey(wifi, V6)] != c.noNetsh {
			t.Errorf("%s: WiFi ignores IPv6 default routes: %v", name, !c.noNetsh)
		}
		if m.Session() != nil {
			t.Errorf("%s: the session goes on", name)
		}
		// What is left is for the next start, and only that.
		left, err := ReadSession(m.Dir)
		if err != nil || (left == nil) != c.complete {
			t.Errorf("%s: left for the next start: %+v %v", name, left, err)
		}
		if left != nil && (len(left.Saved) != 1 || left.Saved[wifi].V6 == nil) {
			t.Errorf("%s: left for the next start: %+v", name, left.Saved)
		}
	}
}

func TestOverlayDDRKeepsWhatSplitLinkSet(t *testing.T) {
	m := &Manager{}
	full := &Snapshot{Ifaces: machine()}
	full.Ifaces[1].V6.Setting.DisableDefaultRoutes = true
	m.rememberDDR(full)
	fast := &Snapshot{Ifaces: machine()} // fast read: flags all false
	m.overlayDDR(fast)
	if !fast.Ifaces[1].V6.Setting.DisableDefaultRoutes || fast.Ifaces[0].V4.Setting.DisableDefaultRoutes {
		t.Fatalf("overlay wrong: %+v", fast.Ifaces)
	}
	// With the flag overlaid, the WiFi plan is already satisfied for IPv6.
	full.Ifaces[0].V4.Setting = manual(1)
	full.Ifaces[0].V4.Metric = 1
	changes, _, _ := Plan(full.Ifaces, wifi, DefaultOptions())
	if len(changes) != 0 {
		t.Fatalf("plan should be satisfied, got %v", changes)
	}
}
