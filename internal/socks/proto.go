// Package socks implements the SOCKS5 server (RFC 1928) SplitLink runs once
// per managed app: TCP CONNECT and UDP ASSOCIATE, no authentication,
// listening on 127.0.0.1 only. Its outbound route can be switched live.
package socks

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
)

// Protocol constants.
const (
	Version5 = 0x05

	MethodNoAuth       = 0x00
	MethodNoAcceptable = 0xFF

	CmdConnect      = 0x01
	CmdBind         = 0x02
	CmdUDPAssociate = 0x03

	AtypIPv4   = 0x01
	AtypDomain = 0x03
	AtypIPv6   = 0x04
)

// Reply codes.
const (
	RepSucceeded           = 0x00
	RepGeneralFailure      = 0x01
	RepNotAllowed          = 0x02
	RepNetworkUnreachable  = 0x03
	RepHostUnreachable     = 0x04
	RepConnectionRefused   = 0x05
	RepTTLExpired          = 0x06
	RepCommandNotSupported = 0x07
	RepAddrNotSupported    = 0x08
)

// RepText names a reply code for logs.
func RepText(rep byte) string {
	switch rep {
	case RepSucceeded:
		return "succeeded"
	case RepGeneralFailure:
		return "general failure"
	case RepNotAllowed:
		return "not allowed"
	case RepNetworkUnreachable:
		return "network unreachable"
	case RepHostUnreachable:
		return "host unreachable"
	case RepConnectionRefused:
		return "connection refused"
	case RepTTLExpired:
		return "TTL expired"
	case RepCommandNotSupported:
		return "command not supported"
	case RepAddrNotSupported:
		return "address type not supported"
	}
	return fmt.Sprintf("code %d", rep)
}

// Addr is a SOCKS address: either an IP or a domain name, plus a port.
type Addr struct {
	IP     netip.Addr // valid for AtypIPv4/AtypIPv6
	Domain string     // set for AtypDomain
	Port   uint16
}

func (a Addr) String() string {
	if a.Domain != "" {
		return a.Domain + ":" + strconv.Itoa(int(a.Port))
	}
	return netip.AddrPortFrom(a.IP, a.Port).String()
}

// AddrFrom builds an Addr from an IP and port (IPv4-mapped addresses are
// unmapped so they encode as IPv4).
func AddrFrom(ap netip.AddrPort) Addr { return Addr{IP: ap.Addr().Unmap(), Port: ap.Port()} }

// ErrBadVersion is returned when a peer does not speak SOCKS5.
var ErrBadVersion = errors.New("not a SOCKS5 request")

// errAtyp marks an unsupported address type (reply 0x08).
type errAtyp byte

func (e errAtyp) Error() string { return fmt.Sprintf("unsupported address type %d", byte(e)) }

// ReadGreeting reads the method-selection message and returns the methods.
func ReadGreeting(r io.Reader) ([]byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	if h[0] != Version5 {
		return nil, ErrBadVersion
	}
	m := make([]byte, h[1])
	if _, err := io.ReadFull(r, m); err != nil {
		return nil, err
	}
	return m, nil
}

// ReadRequest reads a request and returns the command and address.
func ReadRequest(r io.Reader) (cmd byte, addr Addr, err error) {
	var h [3]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return
	}
	if h[0] != Version5 {
		return 0, addr, ErrBadVersion
	}
	addr, err = ReadAddr(r)
	return h[1], addr, err
}

// ReadAddr reads ATYP, address and port.
func ReadAddr(r io.Reader) (Addr, error) {
	var a Addr
	var t [1]byte
	if _, err := io.ReadFull(r, t[:]); err != nil {
		return a, err
	}
	switch t[0] {
	case AtypIPv4:
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return a, err
		}
		a.IP = netip.AddrFrom4(b)
	case AtypIPv6:
		var b [16]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return a, err
		}
		a.IP = netip.AddrFrom16(b).Unmap()
	case AtypDomain:
		var n [1]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return a, err
		}
		if n[0] == 0 {
			return a, errors.New("empty domain name")
		}
		b := make([]byte, n[0])
		if _, err := io.ReadFull(r, b); err != nil {
			return a, err
		}
		a.Domain = string(b)
	default:
		return a, errAtyp(t[0])
	}
	var p [2]byte
	if _, err := io.ReadFull(r, p[:]); err != nil {
		return a, err
	}
	a.Port = binary.BigEndian.Uint16(p[:])
	return a, nil
}

// AppendAddr appends the wire form (ATYP, address, port) of a.
func AppendAddr(b []byte, a Addr) []byte {
	switch {
	case a.Domain != "":
		d := a.Domain
		if len(d) > 255 {
			d = d[:255]
		}
		b = append(b, AtypDomain, byte(len(d)))
		b = append(b, d...)
	case a.IP.Is4():
		v := a.IP.As4()
		b = append(b, AtypIPv4)
		b = append(b, v[:]...)
	case a.IP.Is6():
		v := a.IP.As16()
		b = append(b, AtypIPv6)
		b = append(b, v[:]...)
	default:
		b = append(b, AtypIPv4, 0, 0, 0, 0)
	}
	return binary.BigEndian.AppendUint16(b, a.Port)
}

// WriteReply sends a reply with the given code and bound address.
func WriteReply(w io.Writer, rep byte, bound Addr) error {
	b := AppendAddr([]byte{Version5, rep, 0x00}, bound)
	_, err := w.Write(b)
	return err
}

// UDP datagram header: RSV(2) FRAG(1) ATYP ADDR PORT.

// ParseUDP splits a client datagram into its destination and payload.
// Fragmented datagrams (FRAG != 0) are rejected, as RFC 1928 allows.
func ParseUDP(p []byte) (Addr, []byte, error) {
	if len(p) < 4 {
		return Addr{}, nil, errors.New("datagram too short")
	}
	if p[2] != 0 {
		return Addr{}, nil, errors.New("fragmented datagram dropped")
	}
	r := &sliceReader{b: p[3:]}
	a, err := ReadAddr(r)
	if err != nil {
		return Addr{}, nil, err
	}
	return a, r.b, nil
}

// AppendUDPHeader appends the header for a datagram from src.
func AppendUDPHeader(b []byte, src Addr) []byte {
	return AppendAddr(append(b, 0, 0, 0), src)
}

type sliceReader struct{ b []byte }

func (s *sliceReader) Read(p []byte) (int, error) {
	if len(s.b) == 0 {
		return 0, io.ErrUnexpectedEOF
	}
	n := copy(p, s.b)
	s.b = s.b[n:]
	return n, nil
}
