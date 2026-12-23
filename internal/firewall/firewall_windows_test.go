//go:build windows

package firewall

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The sizes and positions fwpmtypes.h has on 64-bit Windows.
func TestLayout(t *testing.T) {
	var f filter
	var c condition
	for what, v := range map[string][2]uintptr{
		"session":              {unsafe.Sizeof(session{}), 72},
		"sublayer":             {unsafe.Sizeof(subLayer{}), 72},
		"condition":            {unsafe.Sizeof(c), 40},
		"condition.value":      {unsafe.Offsetof(c.value), 24},
		"filter":               {unsafe.Sizeof(f), 200},
		"filter.layer":         {unsafe.Offsetof(f.layer), 64},
		"filter.weight":        {unsafe.Offsetof(f.weight), 96},
		"filter.numConditions": {unsafe.Offsetof(f.numConditions), 112},
		"filter.action":        {unsafe.Offsetof(f.action), 128},
		"filter.context":       {unsafe.Offsetof(f.context), 152},
		"filter.id":            {unsafe.Offsetof(f.id), 176},
	} {
		if v[0] != v[1] {
			t.Errorf("%s: %d, want %d", what, v[0], v[1])
		}
	}
}

// TestBlock blocks this test program itself. It needs administrator rights
// and the internet; run it with the other elevated tests.
func TestBlock(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated (administrator) process")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const far = "1.1.1.1:443"
	reach := func(addr string) error {
		c, err := net.DialTimeout("tcp", addr, 4*time.Second)
		if err == nil {
			c.Close()
		}
		return err
	}
	if err := reach(far); err != nil {
		t.Skip("no internet:", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	open, err := net.Dial("tcp", "1.1.1.1:80")
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	udp, err := net.Dial("udp", "1.1.1.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	// A question for the root name servers, which any DNS server answers.
	ask := func() error {
		udp.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := udp.Write([]byte("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01")); err != nil {
			return err
		}
		_, err := udp.Read(make([]byte, 1500))
		return err
	}
	if err := ask(); err != nil {
		t.Fatal("UDP before:", err)
	}

	g, err := Open()
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	other := filepath.Join(os.Getenv("SystemRoot"), "System32", "where.exe")
	if err := g.Block([]string{other}); err != nil {
		t.Fatal(err)
	}
	if err := reach(far); err != nil {
		t.Error("blocking another program blocked this one:", err)
	}
	began := time.Now()
	err = g.Block([]string{self, filepath.Join(t.TempDir(), "missing.exe")})
	t.Logf("blocked in %s; for the missing program it says: %v", time.Since(began), err)
	if err == nil {
		t.Error("a missing program was not reported")
	}
	if err := reach(far); err == nil {
		t.Error("a new connection went out while blocked")
	} else {
		t.Log("a new connection:", err)
	}
	t.Log("the open UDP session:", ask())
	open.SetDeadline(time.Now().Add(3 * time.Second))
	_, werr := io.WriteString(open, "HEAD / HTTP/1.0\r\nHost: 1.1.1.1\r\n\r\n")
	n, rerr := open.Read(make([]byte, 100))
	t.Logf("the open TCP connection: write %v, read %d %v", werr, n, rerr)
	if n > 0 {
		t.Error("an open connection was answered while blocked")
	}
	if err := reach(ln.Addr().String()); err != nil {
		t.Error("this computer is not reachable while blocked:", err)
	}
	if gw := gateway(); gw.IsValid() {
		c, err := net.Dial("udp", net.JoinHostPort(gw.String(), "53"))
		if err == nil {
			_, err = c.Write([]byte("x"))
			c.Close()
		}
		if errors.Is(err, windows.WSAEACCES) {
			t.Error("the local network is blocked:", err)
		}
	}
	began = time.Now()
	if err := g.Unblock(); err != nil {
		t.Fatal(err)
	}
	t.Logf("unblocked in %s", time.Since(began))
	if err := reach(far); err != nil {
		t.Error("still blocked afterwards:", err)
	}
	if err := ask(); err != nil {
		t.Error("the open UDP session did not recover:", err)
	}

	// A process that dies must not leave anything behind; Close does the
	// same to the session as Windows does then.
	if err := g.Block([]string{self}); err != nil {
		t.Fatal(err)
	}
	if err := reach(far); err == nil {
		t.Error("not blocked the second time")
	}
	g.Close()
	if err := reach(far); err != nil {
		t.Error("still blocked after closing:", err)
	}
}

func gateway() netip.Addr {
	c, err := net.Dial("udp", "1.1.1.1:53")
	if err != nil {
		return netip.Addr{}
	}
	defer c.Close()
	a := c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().As4()
	a[3] = 1
	return netip.AddrFrom4(a)
}
