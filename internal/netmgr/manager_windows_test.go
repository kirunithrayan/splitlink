//go:build windows

package netmgr

import "testing"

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
