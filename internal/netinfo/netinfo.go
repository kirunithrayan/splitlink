// Package netinfo reads the machine's network adapters, IP interfaces,
// metrics and routes. It is read-only: nothing here changes system state.
package netinfo

import (
	"net/netip"
	"strconv"
)

// AddrInfo is one unicast address on an adapter.
type AddrInfo struct {
	IP     netip.Addr `json:"ip"`
	Prefix int        `json:"prefixLength"`
	Origin string     `json:"origin"` // dhcp, manual, wellknown, ra, other
	State  string     `json:"state"`  // preferred, deprecated, tentative, duplicate, invalid
}

// FamilyInfo holds the per-address-family (IPv4 or IPv6) view of an adapter.
type FamilyInfo struct {
	Enabled         bool         `json:"enabled"` // an IP interface exists for this family
	Addresses       []AddrInfo   `json:"addresses"`
	Gateways        []netip.Addr `json:"gateways"`
	AutomaticMetric bool         `json:"automaticMetric"`
	InterfaceMetric uint32       `json:"interfaceMetric"`
	Connected       bool         `json:"connected"`
	// DisableDefaultRoutes is set when Windows ignores this interface's
	// default routes for this family (netsh "ignoredefaultroutes"). List
	// leaves it false; OverlayIgnoreDefaultRoutes fills in the real value.
	DisableDefaultRoutes bool `json:"disableDefaultRoutes"`
}

// Adapter describes one network adapter. GUID is the stable identity
// (it does not change when the adapter is renamed or gets a new IP).
type Adapter struct {
	GUID        string       `json:"guid"`
	Alias       string       `json:"alias"`
	Description string       `json:"description"`
	IfIndex     uint32       `json:"ifIndex"`
	IPv6IfIndex uint32       `json:"ipv6IfIndex"`
	LUID        uint64       `json:"luid"`
	IfType      uint32       `json:"ifType"`
	Type        string       `json:"type"`
	Up          bool         `json:"up"`
	MTU         uint32       `json:"mtu"`
	TxSpeed     uint64       `json:"txLinkSpeedBps"`
	RxSpeed     uint64       `json:"rxLinkSpeedBps"`
	MAC         string       `json:"mac"`
	IPv4        FamilyInfo   `json:"ipv4"`
	IPv6        FamilyInfo   `json:"ipv6"`
	DNS         []netip.Addr `json:"dnsServers"`
}

// Route is one entry of the IP routing table.
type Route struct {
	Family          string       `json:"family"`
	Destination     netip.Prefix `json:"destination"`
	NextHop         netip.Addr   `json:"nextHop"`
	IfIndex         uint32       `json:"ifIndex"`
	LUID            uint64       `json:"luid"`
	Alias           string       `json:"alias"`
	RouteMetric     uint32       `json:"routeMetric"`
	InterfaceMetric uint32       `json:"interfaceMetric"`
	// EffectiveMetric is RouteMetric + InterfaceMetric, which is what
	// Windows compares when it picks between routes of equal prefix length.
	EffectiveMetric uint32 `json:"effectiveMetric"`
	Protocol        string `json:"protocol"`
	Active          bool   `json:"activeDefault"` // lowest-metric default route of its family
}

// IsDefault reports whether the route is a default route (0.0.0.0/0 or ::/0).
func (r Route) IsDefault() bool { return r.Destination.Bits() == 0 }

// MarkActiveDefaults sets Active on the default route with the lowest
// effective metric in each family (ties keep the first one seen).
func MarkActiveDefaults(routes []Route) {
	best := map[string]int{}
	for i := range routes {
		routes[i].Active = false
		if !routes[i].IsDefault() {
			continue
		}
		j, seen := best[routes[i].Family]
		if !seen || routes[i].EffectiveMetric < routes[j].EffectiveMetric {
			best[routes[i].Family] = i
		}
	}
	for _, i := range best {
		routes[i].Active = true
	}
}

// HasInternetGateway reports whether the adapter has a default gateway in
// either family, which makes it a candidate for internet traffic.
func (a Adapter) HasInternetGateway() bool {
	return len(a.IPv4.Gateways) > 0 || len(a.IPv6.Gateways) > 0
}

// SourceIPv4 returns the address to use as the source for IPv4 traffic on
// this adapter: the first preferred, non-link-local IPv4 address.
func (a Adapter) SourceIPv4() (netip.Addr, bool) {
	for _, ad := range a.IPv4.Addresses {
		if ad.IP.Is4() && !ad.IP.IsLinkLocalUnicast() && ad.State == "preferred" {
			return ad.IP, true
		}
	}
	return netip.Addr{}, false
}

// SourceIPv6 returns a preferred global unicast IPv6 address (not link-local,
// not unique-local). If there is none, the network has no usable IPv6
// internet path and IPv6 should be failed fast.
func (a Adapter) SourceIPv6() (netip.Addr, bool) {
	for _, ad := range a.IPv6.Addresses {
		ip := ad.IP
		if ip.Is6() && !ip.Is4In6() && ip.IsGlobalUnicast() && !ip.IsPrivate() && ad.State == "preferred" {
			return ip, true
		}
	}
	return netip.Addr{}, false
}

// IfTypeName maps an IANA ifType to a short human label.
func IfTypeName(t uint32) string {
	switch t {
	case 6:
		return "ethernet"
	case 71:
		return "wifi"
	case 24:
		return "loopback"
	case 131:
		return "tunnel"
	case 243, 244:
		return "mobile-broadband"
	case 53:
		return "virtual"
	case 23:
		return "ppp"
	default:
		return "other"
	}
}

// PrefixOriginName maps NL_PREFIX_ORIGIN to a label.
func PrefixOriginName(o int32) string {
	switch o {
	case 1:
		return "manual"
	case 2:
		return "wellknown"
	case 3:
		return "dhcp"
	case 4:
		return "ra"
	default:
		return "other"
	}
}

// DadStateName maps NL_DAD_STATE to a label.
func DadStateName(s int32) string {
	switch s {
	case 1:
		return "tentative"
	case 2:
		return "duplicate"
	case 3:
		return "deprecated"
	case 4:
		return "preferred"
	default:
		return "invalid"
	}
}

// RouteProtocolName maps NL_ROUTE_PROTOCOL to a label.
func RouteProtocolName(p uint32) string {
	switch p {
	case 2:
		return "local"
	case 3:
		return "static"
	case 19:
		return "dhcp"
	case 10002:
		return "autostatic"
	case 10006:
		return "static"
	case 10007:
		return "static-nondod"
	default:
		if p == 1 {
			return "other"
		}
		return "proto-" + strconv.FormatUint(uint64(p), 10)
	}
}
