//go:build windows

package netinfo

import (
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// SystemTool is the full path of a program that comes with Windows. The
// SplitLink service has administrator rights, so it must never start a
// program of the same name from another folder.
func SystemTool(name string) string {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		dir = `C:\Windows\System32`
	}
	return filepath.Join(dir, name)
}

// List returns every adapter Windows reports, including down ones. Callers
// filter as they need (see Adapter.Up and Adapter.HasInternetGateway).
func List() ([]Adapter, error) {
	flags := uint32(windows.GAA_FLAG_INCLUDE_GATEWAYS | windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST)
	size := uint32(16 * 1024)
	var buf []uint64 // []uint64 keeps the buffer 8-byte aligned
	for attempt := 0; ; attempt++ {
		buf = make([]uint64, (size+7)/8)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0,
			(*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) && attempt < 4 {
			continue
		}
		return nil, fmt.Errorf("GetAdaptersAddresses: %w", err)
	}

	var out []Adapter
	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		a := Adapter{
			GUID:        strings.ToUpper(windows.BytePtrToString(aa.AdapterName)),
			Alias:       windows.UTF16PtrToString(aa.FriendlyName),
			Description: windows.UTF16PtrToString(aa.Description),
			IfIndex:     aa.IfIndex,
			IPv6IfIndex: aa.Ipv6IfIndex,
			LUID:        aa.Luid,
			IfType:      aa.IfType,
			Type:        IfTypeName(aa.IfType),
			Up:          aa.OperStatus == windows.IfOperStatusUp,
			MTU:         aa.Mtu,
			TxSpeed:     aa.TransmitLinkSpeed,
			RxSpeed:     aa.ReceiveLinkSpeed,
			MAC:         formatMAC(aa.PhysicalAddress[:min(int(aa.PhysicalAddressLength), len(aa.PhysicalAddress))]),
		}
		for u := aa.FirstUnicastAddress; u != nil; u = u.Next {
			ip, ok := socketAddrToAddr(u.Address)
			if !ok {
				continue
			}
			ai := AddrInfo{IP: ip, Prefix: int(u.OnLinkPrefixLength),
				Origin: PrefixOriginName(u.PrefixOrigin), State: DadStateName(u.DadState)}
			if ip.Is4() {
				a.IPv4.Addresses = append(a.IPv4.Addresses, ai)
			} else {
				a.IPv6.Addresses = append(a.IPv6.Addresses, ai)
			}
		}
		for g := aa.FirstGatewayAddress; g != nil; g = g.Next {
			if ip, ok := socketAddrToAddr(g.Address); ok {
				if ip.Is4() {
					a.IPv4.Gateways = append(a.IPv4.Gateways, ip)
				} else {
					a.IPv6.Gateways = append(a.IPv6.Gateways, ip)
				}
			}
		}
		for d := aa.FirstDnsServerAddress; d != nil; d = d.Next {
			if ip, ok := socketAddrToAddr(d.Address); ok {
				a.DNS = append(a.DNS, ip)
			}
		}
		fillIPInterface(&a.IPv4, windows.AF_INET, aa.Luid)
		fillIPInterface(&a.IPv6, windows.AF_INET6, aa.Luid)
		out = append(out, a)
	}
	runtime.KeepAlive(buf)
	return out, nil
}

// fillIPInterface reads the per-family metric settings (MIB_IPINTERFACE_ROW).
func fillIPInterface(fi *FamilyInfo, family uint16, luid uint64) {
	row := windows.MibIpInterfaceRow{Family: family, InterfaceLuid: luid}
	if err := windows.GetIpInterfaceEntry(&row); err != nil {
		fi.Enabled = false
		return
	}
	fi.Enabled = true
	fi.AutomaticMetric = row.UseAutomaticMetric != 0
	fi.InterfaceMetric = row.Metric
	fi.Connected = row.Connected != 0
	// row.DisableDefaultRoutes is NOT read: Windows reports it as false even
	// while "ignore default routes" is on (measured 2026-12-19). Use
	// OverlayIgnoreDefaultRoutes for the real value.
}

// query reads Windows' network settings where Get-NetIPInterface and
// Get-NetConnectionProfile get them, three times faster than those do
// (0.6 s, most of it PowerShell's start). It returns one line per object
// with the given numbers separated by "/".
func query(from string, fields ...string) ([][]string, error) {
	cmd := exec.Command(SystemTool(`WindowsPowerShell\v1.0\powershell.exe`), "-NoProfile", "-NonInteractive", "-Command",
		fmt.Sprintf(`([wmisearcher]::new('root\StandardCimv2','SELECT * FROM %s')).Get() | ForEach-Object { @($_.%s) -join '/' }`,
			from, strings.Join(fields, ",$_.")))
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", from, err)
	}
	var rows [][]string
	for _, line := range strings.Split(string(out), "\n") {
		if p := strings.Split(strings.TrimSpace(line), "/"); len(p) == len(fields) {
			rows = append(rows, p)
		}
	}
	return rows, nil
}

// IgnoreDefaultRoutes reads every interface's "ignore default routes" flag
// from Windows' active settings. Keys are "ifIndex/IPv4" and
// "ifIndex/IPv6". Callers use it when accuracy matters, not in tight loops.
func IgnoreDefaultRoutes() (map[string]bool, error) {
	const active = "1"
	rows, err := query("MSFT_NetIPInterface WHERE Store = "+active, "InterfaceIndex", "AddressFamily", "IgnoreDefaultRoutes")
	if err != nil {
		return nil, err
	}
	families := map[string]string{"2": "IPv4", "23": "IPv6"}
	m := map[string]bool{}
	for _, r := range rows {
		m[r[0]+"/"+families[r[1]]] = r[2] != "0"
	}
	if len(m) == 0 {
		return nil, fmt.Errorf("Windows returned no network interfaces")
	}
	return m, nil
}

// IPv6Internet reads Windows' own verdict (Network Connectivity Status
// Indicator) of whether each network's IPv6 reaches the internet, keyed by
// interface index. Networks without a connection profile are absent.
func IPv6Internet() (map[uint32]bool, error) {
	const internet = "4"
	rows, err := query("MSFT_NetConnectionProfile", "InterfaceIndex", "IPv6Connectivity")
	if err != nil {
		return nil, err
	}
	m := map[uint32]bool{}
	for _, r := range rows {
		var i uint32
		if _, err := fmt.Sscan(r[0], &i); err == nil {
			m[i] = r[1] == internet
		}
	}
	return m, nil
}

// OverlayIgnoreDefaultRoutes fills FamilyInfo.DisableDefaultRoutes from
// IgnoreDefaultRoutes.
func OverlayIgnoreDefaultRoutes(adapters []Adapter) error {
	m, err := IgnoreDefaultRoutes()
	if err != nil {
		return err
	}
	for i := range adapters {
		a := &adapters[i]
		a.IPv4.DisableDefaultRoutes = m[fmt.Sprintf("%d/IPv4", a.IfIndex)]
		idx6 := a.IPv6IfIndex
		if idx6 == 0 {
			idx6 = a.IfIndex
		}
		a.IPv6.DisableDefaultRoutes = m[fmt.Sprintf("%d/IPv6", idx6)]
	}
	return nil
}

// Routes returns the full IPv4 + IPv6 routing table, annotated with the
// interface metric and the effective metric. The lowest-effective-metric
// default route of each family is marked Active.
func Routes(adapters []Adapter) ([]Route, error) {
	byLUID := make(map[uint64]Adapter, len(adapters))
	for _, a := range adapters {
		byLUID[a.LUID] = a
	}

	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_UNSPEC, &table); err != nil {
		return nil, fmt.Errorf("GetIpForwardTable2: %w", err)
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))

	var routes []Route
	for _, row := range table.Rows() {
		dst, ok := rawInetToAddr(&row.DestinationPrefix.Prefix)
		if !ok {
			continue
		}
		nh, _ := rawInetToAddr(&row.NextHop)
		r := Route{
			Destination: netip.PrefixFrom(dst, int(row.DestinationPrefix.PrefixLength)),
			NextHop:     nh,
			IfIndex:     row.InterfaceIndex,
			LUID:        row.InterfaceLuid,
			RouteMetric: row.Metric,
			Protocol:    RouteProtocolName(row.Protocol),
		}
		a, known := byLUID[row.InterfaceLuid]
		if dst.Is4() {
			r.Family = "IPv4"
			if known {
				r.InterfaceMetric = a.IPv4.InterfaceMetric
			}
		} else {
			r.Family = "IPv6"
			if known {
				r.InterfaceMetric = a.IPv6.InterfaceMetric
			}
		}
		if known {
			r.Alias = a.Alias
		}
		r.EffectiveMetric = r.RouteMetric + r.InterfaceMetric
		routes = append(routes, r)
	}
	MarkActiveDefaults(routes)
	sort.SliceStable(routes, func(i, j int) bool {
		if routes[i].Family != routes[j].Family {
			return routes[i].Family < routes[j].Family
		}
		if routes[i].Destination.Bits() != routes[j].Destination.Bits() {
			return routes[i].Destination.Bits() < routes[j].Destination.Bits()
		}
		return routes[i].EffectiveMetric < routes[j].EffectiveMetric
	})
	return routes, nil
}

// socketAddrToAddr converts a SOCKET_ADDRESS into a netip.Addr.
func socketAddrToAddr(sa windows.SocketAddress) (netip.Addr, bool) {
	if sa.Sockaddr == nil {
		return netip.Addr{}, false
	}
	ip := sa.IP()
	if ip == nil {
		return netip.Addr{}, false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// rawInetToAddr converts a SOCKADDR_INET union into a netip.Addr.
func rawInetToAddr(r *windows.RawSockaddrInet) (netip.Addr, bool) {
	switch r.Family {
	case windows.AF_INET:
		p := (*windows.RawSockaddrInet4)(unsafe.Pointer(r))
		return netip.AddrFrom4(p.Addr), true
	case windows.AF_INET6:
		p := (*windows.RawSockaddrInet6)(unsafe.Pointer(r))
		return netip.AddrFrom16(p.Addr), true
	}
	return netip.Addr{}, false
}

func formatMAC(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	parts := make([]string, len(b))
	for i, x := range b {
		parts[i] = fmt.Sprintf("%02X", x)
	}
	return strings.Join(parts, "-")
}
