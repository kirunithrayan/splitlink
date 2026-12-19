//go:build windows

package ifbind

import (
	"context"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"splitlink/internal/netinfo"
)

// Live test (needs internet; skipped with -short). It proves the byte order
// on this machine: the network-order value connects through the adapter,
// while the host-order value names a different (non-existent) interface
// and must not connect.
func TestLiveByteOrder(t *testing.T) {
	if testing.Short() {
		t.Skip("live network test")
	}
	adapters, err := netinfo.List()
	if err != nil {
		t.Fatal(err)
	}
	var a netinfo.Adapter
	found := false
	for _, x := range adapters {
		if _, ok := x.SourceIPv4(); ok && x.Up && len(x.IPv4.Gateways) > 0 {
			a, found = x, true
			break
		}
	}
	if !found {
		t.Skip("no adapter with an IPv4 default gateway")
	}
	if V4Value(a.IfIndex) == a.IfIndex {
		t.Skipf("ifIndex %d reads the same in both byte orders", a.IfIndex)
	}
	target := "1.1.1.1:443"

	dial := func(value uint32) (net.Conn, error) {
		d := net.Dialer{Timeout: 3 * time.Second, Control: func(_, _ string, c syscall.RawConn) error {
			var serr error
			if err := c.Control(func(fd uintptr) { serr = setRaw(windows.Handle(fd), false, value) }); err != nil {
				return err
			}
			return serr
		}}
		return d.DialContext(context.Background(), "tcp4", target)
	}

	// Correct (network order): must connect, from this adapter's address.
	c, err := dial(V4Value(a.IfIndex))
	if err != nil {
		t.Fatalf("network-order IP_UNICAST_IF for %s (if %d) failed: %v", a.Alias, a.IfIndex, err)
	}
	local := c.LocalAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	c.Close()
	src, _ := a.SourceIPv4()
	if local != src {
		t.Fatalf("connected from %s, want %s (%s)", local, src, a.Alias)
	}

	// Wrong (host order): names interface index V4Value^-1, which should not
	// exist, so either setsockopt or connect must fail.
	c, err = dial(a.IfIndex)
	if err == nil {
		got := c.LocalAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
		c.Close()
		t.Fatalf("host-order value unexpectedly connected (from %s); byte order is not what the docs say", got)
	}
	t.Logf("network order: connected from %s via %s; host order: %v", local, a.Alias, err)
}

func internetAdapters(t *testing.T) []netinfo.Adapter {
	t.Helper()
	adapters, err := netinfo.List()
	if err != nil {
		t.Fatal(err)
	}
	var out []netinfo.Adapter
	for _, a := range adapters {
		if _, ok := a.SourceIPv4(); ok && a.Up && len(a.IPv4.Gateways) > 0 {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		t.Skip("no IPv4 internet adapter")
	}
	return out
}

// Dialer (source bind + IP_UNICAST_IF) must leave from each adapter in turn,
// including ones that are not the default route.
func TestLiveDialerEveryAdapter(t *testing.T) {
	if testing.Short() {
		t.Skip("live network test")
	}
	for _, a := range internetAdapters(t) {
		src, _ := a.SourceIPv4()
		c, err := Dialer(src, a.IfIndex).DialContext(context.Background(), "tcp4", "8.8.8.8:443")
		if err != nil {
			t.Errorf("%s: %v", a.Alias, err)
			continue
		}
		got := c.LocalAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
		c.Close()
		if got != src {
			t.Errorf("%s: local %s, want %s", a.Alias, got, src)
		} else {
			t.Logf("%s (if %d): connected from %s", a.Alias, a.IfIndex, got)
		}
	}
}

// IP_UNICAST_IF alone (no source bind) must make Windows pick the pinned
// adapter's route and source address. On a non-default adapter this proves
// the option, not the default route, decides where traffic goes.
func TestLiveUnicastIfOnlyEveryAdapter(t *testing.T) {
	if testing.Short() {
		t.Skip("live network test")
	}
	for _, a := range internetAdapters(t) {
		src, _ := a.SourceIPv4()
		c, err := Dialer(netip.Addr{}, a.IfIndex).DialContext(context.Background(), "tcp4", "1.1.1.1:443")
		if err != nil {
			t.Errorf("%s: %v", a.Alias, err)
			continue
		}
		got := c.LocalAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
		c.Close()
		if got != src {
			t.Errorf("%s (if %d): option alone gave source %s, want %s", a.Alias, a.IfIndex, got, src)
		} else {
			t.Logf("%s (if %d): option alone -> source %s", a.Alias, a.IfIndex, got)
		}
	}
}
