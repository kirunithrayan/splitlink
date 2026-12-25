//go:build windows

package ifbind

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// Set applies IP_UNICAST_IF or IPV6_UNICAST_IF to a socket handle. An
// ifIndex of 0 means "no interface pinning" and does nothing.
func Set(h windows.Handle, ipv6 bool, ifIndex uint32) error {
	if ifIndex == 0 {
		return nil
	}
	if ipv6 {
		return windows.SetsockoptInt(h, windows.IPPROTO_IPV6, IPv6UnicastIf, int(int32(V6Value(ifIndex))))
	}
	return windows.SetsockoptInt(h, windows.IPPROTO_IP, IPUnicastIf, int(int32(V4Value(ifIndex))))
}

// setRaw is Set with the raw option value supplied by the caller. Tests use
// it to show what happens with the wrong byte order.
func setRaw(h windows.Handle, ipv6 bool, value uint32) error {
	if ipv6 {
		return windows.SetsockoptInt(h, windows.IPPROTO_IPV6, IPv6UnicastIf, int(int32(value)))
	}
	return windows.SetsockoptInt(h, windows.IPPROTO_IP, IPUnicastIf, int(int32(value)))
}

// control returns a socket Control function that pins the socket to
// ifIndex. The family comes from the network name ("tcp6", "udp4", ...) or,
// for dual-stack names, from the target address.
func control(ifIndex uint32) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		ipv6 := strings.HasSuffix(network, "6")
		if !ipv6 && !strings.HasSuffix(network, "4") {
			if ap, err := netip.ParseAddrPort(address); err == nil {
				ipv6 = ap.Addr().Is6() && !ap.Addr().Is4In6()
			}
		}
		var serr error
		if err := c.Control(func(fd uintptr) { serr = Set(windows.Handle(fd), ipv6, ifIndex) }); err != nil {
			return err
		}
		return serr
	}
}

// DialerFor returns a net.Dialer for network ("tcp", "tcp4", "udp6", ...)
// whose sockets are bound to src (if valid) and forced onto ifIndex. Both
// are used: the source bind picks the address, the option pins the route
// lookup to the interface. The address alone is not enough: Intel's
// Connectivity Performance Suite, which comes with some laptops, moved such
// connections to the default network here, and they never opened.
func DialerFor(network string, src netip.Addr, ifIndex uint32) *net.Dialer {
	d := &net.Dialer{Control: control(ifIndex)}
	if src.IsValid() {
		if strings.HasPrefix(network, "udp") {
			d.LocalAddr = &net.UDPAddr{IP: src.AsSlice()}
		} else {
			d.LocalAddr = &net.TCPAddr{IP: src.AsSlice()}
		}
	}
	return d
}

// Dialer is DialerFor("tcp", ...).
func Dialer(src netip.Addr, ifIndex uint32) *net.Dialer { return DialerFor("tcp", src, ifIndex) }

// ListenUDP opens an unconnected UDP socket on src:0 pinned to ifIndex, for
// sending to many destinations (UDP ASSOCIATE). network is "udp4" or "udp6".
func ListenUDP(ctx context.Context, network string, src netip.Addr, ifIndex uint32) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: control(ifIndex)}
	addr := ":0"
	if src.IsValid() {
		addr = netip.AddrPortFrom(src, 0).String()
	}
	pc, err := lc.ListenPacket(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}
