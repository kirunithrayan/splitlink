//go:build windows

package firewall

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"splitlink/internal/netinfo"
)

// The sizes and positions fwpmtypes.h has on 64-bit Windows, as Microsoft's
// compiler says.
func TestLayout(t *testing.T) {
	var f filter
	var c condition
	var e netEvent
	var s subscription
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
		"event":                {unsafe.Sizeof(e), 120},
		"event.protocol":       {unsafe.Offsetof(e.protocol), 16},
		"event.local":          {unsafe.Offsetof(e.local), 20},
		"event.remotePort":     {unsafe.Offsetof(e.remotePort), 54},
		"event.app":            {unsafe.Offsetof(e.app), 64},
		"event.pkg":            {unsafe.Offsetof(e.pkg), 96},
		"event.kind":           {unsafe.Offsetof(e.kind), 104},
		"event.filter":         {unsafe.Offsetof(e.filter), 112},
		"subscription":         {unsafe.Sizeof(s), 32},
		"subscription.session": {unsafe.Offsetof(s.session), 12},
	} {
		if v[0] != v[1] {
			t.Errorf("%s: %d, want %d", what, v[0], v[1])
		}
	}
}

// What Windows reports about other filters and programs is not passed on,
// and nobody has to read what is.
func TestHeard(t *testing.T) {
	g := &Guard{attempts: make(chan Attempt, 2)}
	ours, theirs := uint64(7), uint64(8)
	drop := func(id *uint64, kind uint32, proto uint8) {
		g.heard(&netEvent{kind: kind, protocol: proto, filter: id})
	}
	drop(&ours, eventDrop, 6) // before anything was blocked
	g.programs.Store(&map[uint64]string{ours: `C:\a.exe`})
	drop(&theirs, eventDrop, 6)
	drop(&ours, eventDrop+1, 6)
	drop(nil, eventDrop, 6)
	if n := len(g.attempts); n != 0 {
		t.Fatalf("%d attempts are not ours", n)
	}
	for _, proto := range []uint8{6, 17, 1} { // one more than there is room for
		drop(&ours, eventDrop, proto)
	}
	heard, err := g.Attempts()
	if a, b := <-heard, <-heard; err != nil || a != (Attempt{`C:\a.exe`, "TCP"}) || b.Proto != "UDP" || len(heard) != 0 {
		t.Errorf("heard %v, %v and %d more; %v", a, b, len(heard), err)
	}
	drop(&ours, eventDrop, 1)
	if a := <-heard; a.Proto != "IP protocol 1" {
		t.Errorf("heard %v", a)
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
	if err := g.Block([]string{other}, []string{other}, nil); err != nil {
		t.Fatal(err)
	}
	if err := reach(far); err != nil {
		t.Error("blocking another program blocked this one:", err)
	}
	heard, err := g.Attempts()
	if err != nil {
		t.Error("Windows will not report what it blocks:", err)
	}
	if len(heard) > 0 {
		t.Errorf("reported before anything was blocked: %v", <-heard)
	}
	// told keeps trying to go online until Windows has reported that this
	// program was blocked, over both protocols.
	told := func(what string) {
		t.Helper()
		for len(heard) > 0 {
			<-heard
		}
		began, got := time.Now(), map[string]int{}
		again := time.NewTicker(100 * time.Millisecond)
		defer again.Stop()
		for end := time.After(5 * time.Second); got["TCP"] == 0 || got["UDP"] == 0; {
			select {
			case <-again.C:
				for _, network := range []string{"tcp4", "udp4"} {
					if c, err := net.DialTimeout(network, far, 50*time.Millisecond); err == nil {
						c.Write([]byte("x"))
						c.Close()
					}
				}
			case a := <-heard:
				if a.Program != self {
					t.Errorf("%s: reported for %s", what, a.Program)
				}
				got[a.Proto]++
			case <-end:
				t.Errorf("%s: Windows reported %v", what, got)
				return
			}
		}
		t.Logf("%s: Windows reported %v within %s", what, got, time.Since(began).Round(time.Millisecond))
	}
	began := time.Now()
	err = g.Block([]string{self, filepath.Join(t.TempDir(), "missing.exe")}, nil, nil)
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
	told("blocked")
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

	// Only the network in the list may be used, and by an offline program
	// not even that. Both connections stay open all the time.
	used, unused := networks(t, open)
	kept, err := net.Dial("tcp", "1.1.1.1:80")
	if err != nil {
		t.Fatal(err)
	}
	defer kept.Close()
	const far6 = "[2606:4700:4700::1111]:80"
	try6 := func() (err error) { // this may fail for other reasons too
		for range 4 {
			if err = reach(far6); err == nil || errors.Is(err, windows.WSAEACCES) {
				break
			}
		}
		return err
	}
	has6 := try6() == nil
	for _, c := range []struct {
		what    string
		offline []string
		covered []uint64
		ok      bool
	}{
		{"its own network", []string{other}, []uint64{used}, true},
		{"another network", nil, []uint64{unused}, false},
		{"both", nil, []uint64{unused, used}, true},
		{"none", nil, nil, false},
		{"its own network again", nil, []uint64{used}, true},
		{"it but offline", []string{other, self}, []uint64{unused, used}, false},
		{"it and online", []string{other}, []uint64{used}, true},
	} {
		began := time.Now()
		if err := g.Block(c.offline, []string{other, self}, c.covered); err != nil {
			t.Fatal(err)
		}
		took := time.Since(began)
		err, uerr := reach(far), ask()
		if (err == nil) != c.ok || (uerr == nil) != c.ok {
			t.Errorf("allowed on %s: TCP %v, UDP %v", c.what, err, uerr)
		}
		if err6 := try6(); has6 && (err6 == nil) != c.ok {
			t.Errorf("allowed on %s: IPv6 %v", c.what, err6)
		}
		if err := reach(ln.Addr().String()); err != nil {
			t.Errorf("allowed on %s: this computer is not reachable: %v", c.what, err)
		}
		t.Logf("allowed on %s, set in %s: %v (IPv6 tried: %v)", c.what, took, c.ok, has6)
		if !c.ok {
			told("allowed on " + c.what)
		}
	}
	kept.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(kept, "HEAD / HTTP/1.0\r\nHost: 1.1.1.1\r\n\r\n")
	if n, err := kept.Read(make([]byte, 100)); n == 0 {
		t.Error("a connection from before did not survive:", err)
	}

	// A process that dies must not leave anything behind; Close does the
	// same to the session as Windows does then.
	if err := g.Block([]string{self}, nil, nil); err != nil {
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

// networks returns the LUID of the network c uses, and one that is not used.
func networks(t *testing.T, c net.Conn) (used, unused uint64) {
	t.Helper()
	adapters, err := netinfo.List()
	if err != nil {
		t.Fatal(err)
	}
	ip := c.LocalAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	for _, a := range adapters {
		if slices.ContainsFunc(a.IPv4.Addresses, func(i netinfo.AddrInfo) bool { return i.IP == ip }) {
			used = a.LUID
		} else if a.Type != "loopback" {
			unused = a.LUID
		}
	}
	if used == 0 || unused == 0 {
		t.Fatalf("network of %s: %x, another: %x", ip, used, unused)
	}
	return used, unused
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
