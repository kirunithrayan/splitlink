//go:build windows

package engine

import (
	"net/netip"

	"splitlink/internal/netmgr"
)

// defaultNet identifies the default network: what Windows picks right now
// for a new connection without a rule, per IP family. Zero means the
// family has no route.
type defaultNet struct {
	if4  uint32
	src4 netip.Addr
	if6  uint32 // no source: IPv6 privacy addresses rotate on their own
}

func readDefault() defaultNet {
	var d defaultNet
	if idx, src, ok := netmgr.BestRoute(netmgr.CheckTargetV4.Addr()); ok {
		d.if4, d.src4 = idx, src
	}
	if idx, _, ok := netmgr.BestRoute(netmgr.CheckTargetV6.Addr()); ok {
		d.if6 = idx
	}
	return d
}

// watchDefault moves the apps that follow the default network when Windows'
// choice has changed since the last call, whoever changed it (SplitLink,
// the user, or Windows after an unplug). A family that has no route for
// now keeps its last known network, so a short outage that ends on the
// same network closes nothing.
func (e *Engine) watchDefault() {
	d, last := e.readDefault(), &e.lastDefault
	moved := false
	if d.if4 != 0 {
		moved = last.if4 != 0 && (d.if4 != last.if4 || d.src4 != last.src4)
		last.if4, last.src4 = d.if4, d.src4
	}
	if d.if6 != 0 {
		moved = moved || last.if6 != 0 && d.if6 != last.if6
		last.if6 = d.if6
	}
	if moved {
		e.DefaultChanged()
	}
}
