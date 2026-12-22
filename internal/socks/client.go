package socks

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"
)

// ReplyError is a non-success reply from a SOCKS5 server.
type ReplyError struct{ Code byte }

func (e *ReplyError) Error() string { return "SOCKS5 server replied: " + RepText(e.Code) }

// handshake performs greeting and request on c and returns the bound
// address from the reply.
func handshake(c net.Conn, cmd byte, target Addr) (Addr, error) {
	if _, err := c.Write([]byte{Version5, 1, MethodNoAuth}); err != nil {
		return Addr{}, err
	}
	var m [2]byte
	if _, err := io.ReadFull(c, m[:]); err != nil {
		return Addr{}, err
	}
	if m[0] != Version5 {
		return Addr{}, ErrBadVersion
	}
	if m[1] != MethodNoAuth {
		return Addr{}, errors.New("SOCKS5 server refused no-authentication")
	}
	req := AppendAddr([]byte{Version5, cmd, 0}, target)
	if _, err := c.Write(req); err != nil {
		return Addr{}, err
	}
	var h [3]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return Addr{}, err
	}
	if h[0] != Version5 {
		return Addr{}, ErrBadVersion
	}
	bound, err := ReadAddr(c)
	if err != nil {
		return Addr{}, err
	}
	if h[1] != RepSucceeded {
		return bound, &ReplyError{Code: h[1]}
	}
	return bound, nil
}

// Dial opens a TCP connection to target through the proxy. It also returns
// the address the proxy bound its outbound socket to.
func Dial(ctx context.Context, proxy netip.AddrPort, target Addr) (net.Conn, Addr, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", proxy.String())
	if err != nil {
		return nil, Addr{}, err
	}
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	} else {
		c.SetDeadline(time.Now().Add(30 * time.Second))
	}
	bound, err := handshake(c, CmdConnect, target)
	if err != nil {
		c.Close()
		return nil, bound, err
	}
	c.SetDeadline(time.Time{})
	return c, bound, nil
}

// ParseTarget turns "host:port" into an Addr (IP or domain).
func ParseTarget(hostport string) (Addr, error) {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return Addr{}, err
	}
	var p uint16
	if _, err := fmt.Sscan(port, &p); err != nil {
		return Addr{}, fmt.Errorf("bad port in %q", hostport)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return Addr{IP: ip.Unmap(), Port: p}, nil
	}
	return Addr{Domain: host, Port: p}, nil
}

// UDPAssociation is a client-side UDP ASSOCIATE session.
type UDPAssociation struct {
	ctrl  net.Conn
	pc    *net.UDPConn
	relay netip.AddrPort
}

// Associate opens a UDP association through the proxy.
func Associate(ctx context.Context, proxy netip.AddrPort) (*UDPAssociation, error) {
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: proxy.Addr().AsSlice()})
	if err != nil {
		return nil, err
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", proxy.String())
	if err != nil {
		pc.Close()
		return nil, err
	}
	c.SetDeadline(time.Now().Add(15 * time.Second))
	local := AddrFrom(pc.LocalAddr().(*net.UDPAddr).AddrPort())
	bound, err := handshake(c, CmdUDPAssociate, local)
	if err != nil {
		c.Close()
		pc.Close()
		return nil, err
	}
	c.SetDeadline(time.Time{})
	relay := netip.AddrPortFrom(bound.IP, bound.Port)
	if !bound.IP.IsValid() || bound.IP.IsUnspecified() {
		relay = netip.AddrPortFrom(proxy.Addr(), bound.Port)
	}
	return &UDPAssociation{ctrl: c, pc: pc, relay: relay}, nil
}

// WriteTo sends p to dst through the proxy.
func (u *UDPAssociation) WriteTo(p []byte, dst Addr) error {
	b := AppendUDPHeader(make([]byte, 0, len(p)+32), dst)
	b = append(b, p...)
	_, err := u.pc.WriteToUDPAddrPort(b, u.relay)
	return err
}

// ReadFrom receives one datagram and the remote it came from.
func (u *UDPAssociation) ReadFrom(p []byte) (int, Addr, error) {
	buf := make([]byte, len(p)+300)
	for {
		n, from, err := u.pc.ReadFromUDPAddrPort(buf)
		if err != nil {
			return 0, Addr{}, err
		}
		if from.Addr().Unmap() != u.relay.Addr().Unmap() || from.Port() != u.relay.Port() {
			continue // not from the relay
		}
		src, payload, err := ParseUDP(buf[:n])
		if err != nil {
			continue
		}
		return copy(p, payload), src, nil
	}
}

// SetReadDeadline sets the deadline for ReadFrom.
func (u *UDPAssociation) SetReadDeadline(t time.Time) error { return u.pc.SetReadDeadline(t) }

// LocalAddr is the client's UDP address.
func (u *UDPAssociation) LocalAddr() netip.AddrPort {
	return u.pc.LocalAddr().(*net.UDPAddr).AddrPort()
}

// Relay is the proxy's UDP relay address.
func (u *UDPAssociation) Relay() netip.AddrPort { return u.relay }

// Wait blocks until the proxy ends the association (it closes the control
// connection) or Close is called.
func (u *UDPAssociation) Wait() { io.Copy(io.Discard, u.ctrl) }

// Close ends the association.
func (u *UDPAssociation) Close() error {
	u.ctrl.Close()
	return u.pc.Close()
}
