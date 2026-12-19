package socks

import (
	"bytes"
	"net/netip"
	"testing"
)

func TestAddrRoundTrip(t *testing.T) {
	for _, a := range []Addr{
		{IP: netip.MustParseAddr("10.10.223.37"), Port: 443},
		{IP: netip.MustParseAddr("2409:40f4:411e:f1db::1"), Port: 53},
		{Domain: "example.com", Port: 80},
	} {
		b := AppendAddr(nil, a)
		got, err := ReadAddr(bytes.NewReader(b))
		if err != nil || got != a {
			t.Fatalf("%v: got %v, %v", a, got, err)
		}
	}
}

func TestAddrWireFormat(t *testing.T) {
	b := AppendAddr(nil, Addr{IP: netip.MustParseAddr("1.2.3.4"), Port: 0x1F90})
	want := []byte{AtypIPv4, 1, 2, 3, 4, 0x1F, 0x90} // port in network byte order
	if !bytes.Equal(b, want) {
		t.Fatalf("got % x want % x", b, want)
	}
	// IPv4-mapped IPv6 encodes as plain IPv4.
	m := AddrFrom(netip.MustParseAddrPort("[::ffff:1.2.3.4]:8080"))
	if b := AppendAddr(nil, m); b[0] != AtypIPv4 {
		t.Fatalf("mapped address encoded as type %d", b[0])
	}
}

func TestReadAddrErrors(t *testing.T) {
	if _, err := ReadAddr(bytes.NewReader([]byte{0x09, 1, 2})); err == nil {
		t.Fatal("unknown address type accepted")
	} else if _, ok := err.(errAtyp); !ok {
		t.Fatalf("wrong error type %T", err)
	}
	if _, err := ReadAddr(bytes.NewReader([]byte{AtypDomain, 0, 0, 80})); err == nil {
		t.Fatal("empty domain accepted")
	}
	if _, err := ReadAddr(bytes.NewReader([]byte{AtypIPv4, 1, 2})); err == nil {
		t.Fatal("truncated address accepted")
	}
}

func TestUDPHeader(t *testing.T) {
	src := Addr{IP: netip.MustParseAddr("1.1.1.1"), Port: 53}
	p := append(AppendUDPHeader(nil, src), "hello"...)
	if !bytes.Equal(p[:3], []byte{0, 0, 0}) {
		t.Fatalf("RSV/FRAG wrong: % x", p[:3])
	}
	a, payload, err := ParseUDP(p)
	if err != nil || a != src || string(payload) != "hello" {
		t.Fatalf("got %v %q %v", a, payload, err)
	}
	p[2] = 1 // fragment
	if _, _, err := ParseUDP(p); err == nil {
		t.Fatal("fragmented datagram accepted")
	}
	if _, _, err := ParseUDP([]byte{0, 0}); err == nil {
		t.Fatal("short datagram accepted")
	}
}

func TestReadRequest(t *testing.T) {
	req := AppendAddr([]byte{Version5, CmdConnect, 0}, Addr{Domain: "a.b", Port: 1})
	cmd, a, err := ReadRequest(bytes.NewReader(req))
	if err != nil || cmd != CmdConnect || a.Domain != "a.b" || a.Port != 1 {
		t.Fatalf("got %d %v %v", cmd, a, err)
	}
	if _, _, err := ReadRequest(bytes.NewReader([]byte{4, 1, 0})); err != ErrBadVersion {
		t.Fatalf("SOCKS4 request: %v", err)
	}
}
