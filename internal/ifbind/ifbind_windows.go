//go:build windows

package ifbind

import (
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/windows"
)

// Set applies IP_UNICAST_IF or IPV6_UNICAST_IF to a socket handle.
func Set(h windows.Handle, ipv6 bool, ifIndex uint32) error {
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

// Dialer returns a net.Dialer whose sockets are bound to src (if valid) and
// forced onto ifIndex with the unicast-interface option. Both are used: the
// source bind picks the address, the option pins the route lookup to the
// interface.
func Dialer(src netip.Addr, ifIndex uint32) *net.Dialer {
	d := &net.Dialer{}
	if src.IsValid() {
		d.LocalAddr = &net.TCPAddr{IP: src.AsSlice()}
	}
	d.Control = func(network, address string, c syscall.RawConn) error {
		ipv6 := network == "tcp6" || network == "udp6"
		if !ipv6 && network != "tcp4" && network != "udp4" {
			// Dual-stack names: decide by the target address.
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
	return d
}
