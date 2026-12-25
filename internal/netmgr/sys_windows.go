//go:build windows

package netmgr

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"splitlink/internal/netinfo"
)

var (
	iphlpapi                = windows.NewLazySystemDLL("iphlpapi.dll")
	procSetIpInterfaceEntry = iphlpapi.NewProc("SetIpInterfaceEntry")
	procGetBestRoute2       = iphlpapi.NewProc("GetBestRoute2")
)

// Snapshot is the system state the manager works from.
type Snapshot struct {
	Ifaces   []Iface
	Defaults []RouteKey
	Adapters []netinfo.Adapter
}

// Find returns the interface with this GUID.
func (s *Snapshot) Find(guid string) (*Iface, bool) {
	for i := range s.Ifaces {
		if s.Ifaces[i].GUID == guid {
			return &s.Ifaces[i], true
		}
	}
	return nil, false
}

// Adapter returns the netinfo adapter with this GUID.
func (s *Snapshot) Adapter(guid string) (netinfo.Adapter, bool) {
	for _, a := range s.Adapters {
		if a.GUID == guid {
			return a, true
		}
	}
	return netinfo.Adapter{}, false
}

// Read captures adapters, their per-family settings and the default routes.
// It is fast but does NOT know the "ignore default routes" flags (always
// false); use ReadFull when they matter, or overlay known values.
func Read() (*Snapshot, error) {
	adapters, err := netinfo.List()
	if err != nil {
		return nil, err
	}
	return build(adapters)
}

// ReadFull is Read plus the real "ignore default routes" flags from
// Windows. It takes about a second.
func ReadFull() (*Snapshot, error) {
	adapters, err := netinfo.List()
	if err != nil {
		return nil, err
	}
	if err := netinfo.OverlayIgnoreDefaultRoutes(adapters); err != nil {
		return nil, err
	}
	return build(adapters)
}

func build(adapters []netinfo.Adapter) (*Snapshot, error) {
	routes, err := netinfo.Routes(adapters)
	if err != nil {
		return nil, err
	}
	snap := &Snapshot{Adapters: adapters}
	byLUID := map[uint64]int{}
	for _, a := range adapters {
		if a.Type == "loopback" {
			continue
		}
		it := Iface{GUID: a.GUID, Alias: a.Alias, LUID: a.LUID, IfIndex: a.IfIndex, Up: a.Up}
		it.V4 = familyFrom(a.IPv4)
		it.V6 = familyFrom(a.IPv6)
		byLUID[a.LUID] = len(snap.Ifaces)
		snap.Ifaces = append(snap.Ifaces, it)
	}
	for _, r := range routes {
		if !r.IsDefault() {
			continue
		}
		idx, ok := byLUID[r.LUID]
		if !ok {
			continue
		}
		it := &snap.Ifaces[idx]
		f := V4
		if r.Family == "IPv6" {
			f = V6
		}
		fs := it.Fam(f)
		if !fs.HasDefault || r.RouteMetric < fs.RouteMetric {
			fs.RouteMetric = r.RouteMetric
		}
		fs.HasDefault = true
		snap.Defaults = append(snap.Defaults, RouteKey{Family: f, GUID: it.GUID, Alias: it.Alias,
			NextHop: r.NextHop, RouteMetric: r.RouteMetric})
	}
	return snap, nil
}

func familyFrom(fi netinfo.FamilyInfo) FamilyState {
	return FamilyState{
		Present: fi.Enabled,
		Setting: Setting{Auto: fi.AutomaticMetric, Metric: fi.InterfaceMetric, DisableDefaultRoutes: fi.DisableDefaultRoutes},
		Metric:  fi.InterfaceMetric,
	}
}

// ApplySetting writes one family's Setting to an interface. It needs
// administrator rights.
func ApplySetting(luid uint64, f Family, s Setting) error {
	ifIndex, err := setMetric(luid, f, s)
	if err != nil {
		return err
	}
	// SetIpInterfaceEntry accepts DisableDefaultRoutes but Windows ignores
	// it (measured 2026-12-19: the route stayed in use). netsh's
	// ignoredefaultroutes works, so it is always set that way. store=active
	// means a reboot clears it, like the metric change.
	return setIgnoreDefaultRoutes(ifIndex, f, s.DisableDefaultRoutes)
}

// Tests replace these two: they change the PC.
var (
	setMetric              = setInterfaceMetric
	setIgnoreDefaultRoutes = netshIgnoreDefaultRoutes
)

// setInterfaceMetric is the part of ApplySetting that needs no program
// (SetIpInterfaceEntry). It returns the interface's index.
func setInterfaceMetric(luid uint64, f Family, s Setting) (uint32, error) {
	af := uint16(windows.AF_INET)
	if f == V6 {
		af = windows.AF_INET6
	}
	row := windows.MibIpInterfaceRow{Family: af, InterfaceLuid: luid}
	if err := windows.GetIpInterfaceEntry(&row); err != nil {
		return 0, fmt.Errorf("read %s interface: %w", f, err)
	}
	if f == V4 {
		// SetIpInterfaceEntry rejects IPv4 rows with a non-zero site prefix.
		row.SitePrefixLength = 0
	}
	row.UseAutomaticMetric = boolByte(s.Auto)
	if !s.Auto {
		if s.Metric < 1 || s.Metric > maxMetric {
			return 0, fmt.Errorf("metric %d out of range 1..%d", s.Metric, maxMetric)
		}
		row.Metric = s.Metric
	}
	row.DisableDefaultRoutes = boolByte(s.DisableDefaultRoutes)
	r, _, _ := procSetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&row)))
	if r != 0 {
		err := windows.Errno(r)
		if err == windows.ERROR_ACCESS_DENIED {
			return 0, fmt.Errorf("set %s interface: %w (administrator rights needed)", f, err)
		}
		return 0, fmt.Errorf("set %s interface: %w", f, err)
	}
	return row.InterfaceIndex, nil
}

func netshIgnoreDefaultRoutes(ifIndex uint32, f Family, on bool) error {
	proto := "ipv4"
	if f == V6 {
		proto = "ipv6"
	}
	val := "disabled"
	if on {
		val = "enabled"
	}
	cmd := exec.Command(netinfo.SystemTool("netsh.exe"), "interface", proto, "set", "interface", strconv.FormatUint(uint64(ifIndex), 10),
		"ignoredefaultroutes="+val, "store=active")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("netsh %s ignoredefaultroutes=%s on interface %d: %v: %s", proto, val, ifIndex, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func boolByte(b bool) uint8 {
	if b {
		return 1
	}
	return 0
}

// IsElevated reports whether this process runs with administrator rights.
func IsElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// BestRoute asks Windows which interface and source address it would use
// for dst right now (GetBestRoute2). ok is false when there is no route.
func BestRoute(dst netip.Addr) (ifIndex uint32, src netip.Addr, ok bool) {
	var dest, best windows.RawSockaddrInet
	if dst.Is4() {
		p := (*windows.RawSockaddrInet4)(unsafe.Pointer(&dest))
		p.Family = windows.AF_INET
		p.Addr = dst.As4()
	} else {
		p := (*windows.RawSockaddrInet6)(unsafe.Pointer(&dest))
		p.Family = windows.AF_INET6
		p.Addr = dst.As16()
	}
	var row windows.MibIpForwardRow2
	r, _, _ := procGetBestRoute2.Call(0, 0, 0, uintptr(unsafe.Pointer(&dest)), 0,
		uintptr(unsafe.Pointer(&row)), uintptr(unsafe.Pointer(&best)))
	if r != 0 {
		return 0, netip.Addr{}, false
	}
	switch best.Family {
	case windows.AF_INET:
		src = netip.AddrFrom4((*windows.RawSockaddrInet4)(unsafe.Pointer(&best)).Addr)
	case windows.AF_INET6:
		src = netip.AddrFrom16((*windows.RawSockaddrInet6)(unsafe.Pointer(&best)).Addr)
	}
	return row.InterfaceIndex, src, true
}

// Probe targets used to check which network new connections really use.
var (
	CheckTargetV4 = netip.MustParseAddrPort("1.1.1.1:443")
	CheckTargetV6 = netip.MustParseAddrPort("[2606:4700:4700::1111]:443")
)

// ConnCheck is the result of opening a real, unbound TCP connection the way
// an app without a rule would.
type ConnCheck struct {
	Family Family
	OK     bool       // connected
	Local  netip.Addr // source address Windows picked
	Alias  string     // adapter owning Local ("" if unknown)
	GUID   string
	Err    string
}

// CheckConnections opens one unbound TCP connection per family and reports
// which adapter it left from.
func CheckConnections(ctx context.Context, snap *Snapshot) []ConnCheck {
	var out []ConnCheck
	for _, t := range []struct {
		f   Family
		dst netip.AddrPort
	}{{V4, CheckTargetV4}, {V6, CheckTargetV6}} {
		c := ConnCheck{Family: t.f}
		network := "tcp4"
		if t.f == V6 {
			network = "tcp6"
		}
		d := net.Dialer{Timeout: 3 * time.Second}
		conn, err := d.DialContext(ctx, network, t.dst.String())
		if err != nil {
			c.Err = shortNetErr(err)
		} else {
			c.OK = true
			c.Local = conn.LocalAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
			conn.Close()
			for _, a := range snap.Adapters {
				for _, ad := range append(append([]netinfo.AddrInfo{}, a.IPv4.Addresses...), a.IPv6.Addresses...) {
					if ad.IP == c.Local {
						c.Alias, c.GUID = a.Alias, a.GUID
					}
				}
			}
		}
		out = append(out, c)
	}
	return out
}

func shortNetErr(err error) string {
	var op *net.OpError
	if errors.As(err, &op) && op.Err != nil {
		return op.Err.Error()
	}
	return err.Error()
}
