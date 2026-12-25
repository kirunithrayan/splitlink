//go:build windows

package probe

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"splitlink/internal/ifbind"
)

var (
	iphlpapi            = windows.NewLazySystemDLL("iphlpapi.dll")
	procIcmpCreateFile  = iphlpapi.NewProc("IcmpCreateFile")
	procIcmpCloseHandle = iphlpapi.NewProc("IcmpCloseHandle")
	procIcmpSendEcho2Ex = iphlpapi.NewProc("IcmpSendEcho2Ex")
)

// icmpPinger wraps an ICMP handle. IcmpSendEcho2Ex accepts a source
// address; with Windows' strong-host send model that limits the route
// lookup to the interface owning that address, so the echo leaves through
// the chosen adapter. No admin rights are needed.
type icmpPinger struct{ h uintptr }

func newICMPPinger() (*icmpPinger, error) {
	h, _, err := procIcmpCreateFile.Call()
	if windows.Handle(h) == windows.InvalidHandle || h == 0 {
		return nil, fmt.Errorf("IcmpCreateFile: %w", err)
	}
	return &icmpPinger{h: h}, nil
}

func (p *icmpPinger) Close() { procIcmpCloseHandle.Call(p.h) }

var icmpPayload = []byte("splitlink-diag-probe-0123456789")

// ICMP_ECHO_REPLY on 64-bit Windows: Address(4) Status(4) RoundTripTime(4)
// DataSize(2) Reserved(2) Data(8) Options(16) = 40 bytes.
const echoReplySize = 40

// Echo sends one ICMP echo from src to dst and returns the round trip time
// measured with the monotonic clock (finer than the API's 1 ms field).
func (p *icmpPinger) Echo(src, dst netip.Addr, timeout time.Duration) (time.Duration, error) {
	if !src.Is4() || !dst.Is4() {
		return 0, errors.New("icmp4 needs IPv4 addresses")
	}
	s4, d4 := src.As4(), dst.As4()
	// IPAddr is the 4 address bytes as they sit in memory (network order).
	srcIP := *(*uint32)(unsafe.Pointer(&s4[0]))
	dstIP := *(*uint32)(unsafe.Pointer(&d4[0]))
	reply := make([]byte, echoReplySize+len(icmpPayload)+8+16+64)

	start := time.Now()
	n, _, callErr := procIcmpSendEcho2Ex.Call(
		p.h, 0, 0, 0,
		uintptr(srcIP), uintptr(dstIP),
		uintptr(unsafe.Pointer(&icmpPayload[0])), uintptr(len(icmpPayload)),
		0,
		uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)),
		uintptr(timeout.Milliseconds()),
	)
	rtt := time.Since(start)
	if n == 0 {
		return 0, icmpError(callErr)
	}
	status := binary.LittleEndian.Uint32(reply[4:8])
	if status != 0 {
		return 0, icmpError(windows.Errno(status))
	}
	var from [4]byte
	copy(from[:], reply[0:4])
	if got := netip.AddrFrom4(from); got != dst {
		return 0, fmt.Errorf("reply from %s, expected %s", got, dst)
	}
	return rtt, nil
}

// Ping sends one ICMP echo to dst from src, which decides the network, and
// waits for the reply.
func Ping(src, dst netip.Addr, timeout time.Duration) (time.Duration, error) {
	p, err := newICMPPinger()
	if err != nil {
		return 0, err
	}
	defer p.Close()
	return p.Echo(src, dst, timeout)
}

func icmpError(err error) error {
	var errno windows.Errno
	if errors.As(err, &errno) {
		switch errno {
		case 11010:
			return errors.New("timed out")
		case 11003:
			return errors.New("destination host unreachable")
		case 11002:
			return errors.New("destination net unreachable")
		case 11050:
			return errors.New("general failure")
		}
		return fmt.Errorf("icmp error %d", uint32(errno))
	}
	return err
}

// tcpConnect times a TCP handshake to dst from src, pinned to ifIndex. It
// returns the RTT and the local address the connection actually used.
func tcpConnect(ctx context.Context, src netip.Addr, ifIndex uint32, dst netip.AddrPort, timeout time.Duration) (time.Duration, netip.Addr, error) {
	d := ifbind.Dialer(src, ifIndex)
	d.Timeout = timeout
	network := "tcp4"
	if dst.Addr().Is6() {
		network = "tcp6"
	}
	start := time.Now()
	c, err := d.DialContext(ctx, network, dst.String())
	rtt := time.Since(start)
	if err != nil {
		return 0, netip.Addr{}, err
	}
	defer c.Close()
	local := c.LocalAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	return rtt, local, nil
}
