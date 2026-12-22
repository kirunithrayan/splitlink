//go:build windows

package engine

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"

	"splitlink/internal/netinfo"
	"splitlink/internal/socks"
)

// BindingFor builds the outbound binding for an adapter. A family is usable
// only with a source address and a default gateway in that family; IPv6
// additionally needs a global address, so networks without real IPv6 fail
// IPv6 requests at once instead of timing out.
func BindingFor(a netinfo.Adapter, name string) socks.Binding {
	b := socks.Binding{
		Mode:     socks.ModeNetwork,
		Name:     name,
		GUID:     a.GUID,
		Up:       a.Up,
		IfIndex4: a.IfIndex,
		IfIndex6: a.IPv6IfIndex,
		DNS:      slices.Clone(a.DNS),
	}
	if b.IfIndex6 == 0 {
		b.IfIndex6 = a.IfIndex
	}
	if ip, ok := a.SourceIPv4(); ok && len(a.IPv4.Gateways) > 0 {
		b.Src4 = ip
	}
	if ip, ok := a.SourceIPv6(); ok && len(a.IPv6.Gateways) > 0 {
		b.Src6 = ip
	}
	return b
}

// Describe summarises a binding for people.
func Describe(b socks.Binding) string {
	switch b.Mode {
	case socks.ModeBlock:
		return "blocked: " + orText(b.Why, "by its rule")
	case socks.ModeDefault:
		return b.Name + ": normal Windows routing"
	}
	if !b.Up {
		return orText(b.Why, b.Name+" is not connected") + ": requests are refused"
	}
	var parts []string
	if b.Has4() {
		parts = append(parts, "IPv4 "+b.Src4.String())
	} else {
		parts = append(parts, "no IPv4")
	}
	if b.Has6() {
		parts = append(parts, "IPv6 "+b.Src6.String())
	} else {
		parts = append(parts, "no IPv6 (IPv6 requests fail at once)")
	}
	return b.Name + ": " + strings.Join(parts, ", ")
}

func orText(s, alt string) string {
	if s != "" {
		return s
	}
	return alt
}

// Proxy is one running app port as the checks see it.
type Proxy struct {
	Name   string // the network's name (for check output)
	GUID   string
	Addr   netip.AddrPort
	Server *socks.Server
}

func find(adapters []netinfo.Adapter, guid string) (netinfo.Adapter, bool) {
	for _, a := range adapters {
		if strings.EqualFold(a.GUID, guid) {
			return a, true
		}
	}
	return netinfo.Adapter{}, false
}

// PortFree reports whether 127.0.0.1:port can be listened on now.
func PortFree(port uint16) bool {
	ln, err := net.Listen("tcp", netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), port).String())
	if err != nil {
		return false
	}
	ln.Close()
	return true
}

// ErrNoNetworks is returned when there is nothing to check.
var ErrNoNetworks = errors.New("no connected network with an internet gateway")
