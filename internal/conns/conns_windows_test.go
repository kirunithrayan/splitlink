//go:build windows

package conns

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"splitlink/internal/netinfo"
)

// connect opens a connection of this program over an adapter's own address:
// it never leaves the PC, but looks like any other connection.
func connect(t *testing.T, ip string) net.Conn {
	t.Helper()
	l, err := net.Listen("tcp4", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
		}
	}()
	c, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func myIP(t *testing.T) string {
	list, err := netinfo.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range list {
		if a.IPv4.Connected && len(a.IPv4.Addresses) > 0 {
			return a.IPv4.Addresses[0].IP.String()
		}
	}
	t.Skip("no network is connected")
	return ""
}

func TestCloseOldConnections(t *testing.T) {
	ip := myIP(t)
	me, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	inside := connect(t, "127.0.0.1")
	c := connect(t, ip)
	port := c.LocalAddr().(*net.TCPAddr).Port
	has := func() bool {
		rows, err := of([]string{strings.ToUpper(me)}, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			p := int(r.localPort&0xff)<<8 | int(r.localPort>>8&0xff)
			if p == inside.LocalAddr().(*net.TCPAddr).Port {
				t.Error("a connection within this PC is listed")
			}
			if p == port {
				return true
			}
		}
		return false
	}
	if !has() {
		t.Fatal("this program's connection was not found")
	}
	if rows, err := of([]string{`C:\elsewhere\` + me[strings.LastIndex(me, `\`)+1:]}, nil); err != nil || len(rows) != 0 {
		t.Errorf("a program with the same name in another folder: %d connections, %v", len(rows), err)
	}

	for from, want := range map[string]bool{ip: true, "192.0.2.77": false} {
		if rows, err := of([]string{me}, []netip.Addr{netip.MustParseAddr(from)}); err != nil || len(rows) > 0 != want {
			t.Errorf("only from %s: %d connections, %v", from, len(rows), err)
		}
	}

	n, err := Close([]string{me})
	if !windows.GetCurrentProcessToken().IsElevated() {
		if n != 0 || err == nil {
			t.Errorf("without administrator rights: closed %d, %v", n, err)
		}
		t.Skip("closing needs administrator rights; the rest passed")
	}
	if err != nil || n == 0 {
		t.Fatalf("closed %d, %v", n, err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("the connection is still open: %v", err)
	}
	if has() {
		t.Error("the connection is still listed")
	}
	inside.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := inside.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("a connection within this PC was closed: %v", err)
	}
}
