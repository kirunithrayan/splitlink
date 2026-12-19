//go:build windows

package proxy

import (
	"context"
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
	"time"

	"splitlink/internal/netinfo"
	"splitlink/internal/socks"
)

func addr(s string) netinfo.AddrInfo {
	return netinfo.AddrInfo{IP: netip.MustParseAddr(s), State: "preferred"}
}

// Modelled on this machine: WiFi has IPv4 only (link-local IPv6), the
// phone tether has both.
func wifi() netinfo.Adapter {
	return netinfo.Adapter{
		GUID: "{W}", Alias: "WiFi", IfIndex: 11, IPv6IfIndex: 11, Up: true,
		IPv4: netinfo.FamilyInfo{Addresses: []netinfo.AddrInfo{addr("10.10.223.37")}, Gateways: []netip.Addr{netip.MustParseAddr("10.10.200.1")}},
		IPv6: netinfo.FamilyInfo{Addresses: []netinfo.AddrInfo{addr("fe80::b1c6:e3d3:cabe:cd58")}},
		DNS:  []netip.Addr{netip.MustParseAddr("172.168.16.20")},
	}
}

func tether() netinfo.Adapter {
	return netinfo.Adapter{
		GUID: "{E}", Alias: "Ethernet", IfIndex: 10, IPv6IfIndex: 10, Up: true,
		IPv4: netinfo.FamilyInfo{Addresses: []netinfo.AddrInfo{addr("10.14.231.148")}, Gateways: []netip.Addr{netip.MustParseAddr("10.14.231.163")}},
		IPv6: netinfo.FamilyInfo{Addresses: []netinfo.AddrInfo{addr("2409:40f4:411e:f1db::5"), addr("fe80::1")}, Gateways: []netip.Addr{netip.MustParseAddr("fe80::e05b:20ff:fe44:287b")}},
	}
}

func TestBindingFor(t *testing.T) {
	b := BindingFor(wifi(), "college")
	if !b.Has4() || b.Has6() || b.Src4.String() != "10.10.223.37" || b.IfIndex4 != 11 {
		t.Fatalf("wifi binding %+v", b)
	}
	if !strings.Contains(Describe(b), "no IPv6") {
		t.Fatalf("describe: %s", Describe(b))
	}
	b = BindingFor(tether(), "phone")
	if !b.Has4() || !b.Has6() || b.Src6.String() != "2409:40f4:411e:f1db::5" {
		t.Fatalf("tether binding %+v", b)
	}
	// An address without a gateway is not an internet path.
	a := tether()
	a.IPv6.Gateways = nil
	if BindingFor(a, "x").Has6() {
		t.Fatal("IPv6 usable without an IPv6 gateway")
	}
	// Deprecated (old privacy) addresses are not used as the source.
	a = tether()
	a.IPv4.Addresses[0].State = "deprecated"
	if BindingFor(a, "x").Has4() {
		t.Fatal("deprecated address used")
	}
	// IPv6 interface index falls back to the IPv4 one.
	a = wifi()
	a.IPv6IfIndex = 0
	if BindingFor(a, "x").IfIndex6 != 11 {
		t.Fatal("IPv6 ifIndex fallback")
	}
}

func TestRefreshEvents(t *testing.T) {
	var s Set
	if err := s.Start([]Network{{GUID: "{W}", Name: "college"}, {GUID: "{E}", Name: "phone"}}, []netinfo.Adapter{wifi(), tether()}); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if ev := s.Refresh([]netinfo.Adapter{wifi(), tether()}); len(ev) != 0 {
		t.Fatalf("no change gave events %v", ev)
	}
	// Phone unplugged.
	ev := s.Refresh([]netinfo.Adapter{wifi()})
	if len(ev) != 1 || !strings.Contains(ev[0], "phone disconnected") {
		t.Fatalf("unplug events %v", ev)
	}
	if s.Proxies()[1].Server.Binding().Up {
		t.Fatal("binding still up after unplug")
	}
	// Phone back with a new address.
	a := tether()
	a.IPv4.Addresses[0] = addr("10.14.231.200")
	ev = s.Refresh([]netinfo.Adapter{wifi(), a})
	if len(ev) != 1 || !strings.Contains(ev[0], "phone connected") || !strings.Contains(ev[0], "10.14.231.200") {
		t.Fatalf("replug events %v", ev)
	}
	// WiFi gets a new DHCP lease.
	w := wifi()
	w.IPv4.Addresses[0] = addr("10.10.223.99")
	ev = s.Refresh([]netinfo.Adapter{w, a})
	if len(ev) != 1 || !strings.Contains(ev[0], "college addresses changed") {
		t.Fatalf("IP change events %v", ev)
	}
	if got := s.Proxies()[0].Server.Binding().Src4.String(); got != "10.10.223.99" {
		t.Fatalf("binding not updated: %s", got)
	}
}

func TestStartFailsCleanlyOnBusyPort(t *testing.T) {
	var a Set
	if err := a.Start([]Network{{GUID: "{W}", Name: "college"}}, nil); err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	port := a.Proxies()[0].Addr.Port()
	if PortFree(port) {
		t.Fatal("PortFree true for a port in use")
	}
	var b Set
	err := b.Start([]Network{{GUID: "{E}", Name: "phone", Port: 0}, {GUID: "{W}", Name: "college", Port: port}}, nil)
	if err == nil {
		b.Close()
		t.Fatal("second listener on the same port accepted")
	}
	if len(b.Proxies()) != 0 {
		t.Fatal("proxies left running after a failed Start")
	}
}

func TestParseSTUN(t *testing.T) {
	var txid [12]byte
	copy(txid[:], "abcdefghijkl")
	// Binding success with XOR-MAPPED-ADDRESS 49.36.1.2:54321.
	resp := make([]byte, 20, 32)
	binary.BigEndian.PutUint16(resp[0:], 0x0101)
	binary.BigEndian.PutUint32(resp[4:], stunCookie)
	copy(resp[8:], txid[:])
	ip := [4]byte{49, 36, 1, 2}
	cookie := [4]byte{0x21, 0x12, 0xA4, 0x42}
	attr := []byte{0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0, 0}
	binary.BigEndian.PutUint16(attr[6:], 54321^0x2112)
	for i := range ip {
		attr = append(attr, ip[i]^cookie[i])
	}
	resp = append(resp, attr...)
	binary.BigEndian.PutUint16(resp[2:], uint16(len(attr)))
	got, ok := parseSTUN(resp, txid)
	if !ok || got.String() != "49.36.1.2:54321" {
		t.Fatalf("got %v %v", got, ok)
	}
	var other [12]byte
	if _, ok := parseSTUN(resp, other); ok {
		t.Fatal("answer for another transaction accepted")
	}
}

func TestDNSQueryFormat(t *testing.T) {
	q := dnsQuery(0x1234, "example.com")
	want := "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
	if string(q) != want {
		t.Fatalf("query % x", q)
	}
}

// ---- live tests (internet, both networks; skipped with -short) ----

func liveNetworks(t *testing.T) ([]Network, []netinfo.Adapter) {
	t.Helper()
	if testing.Short() {
		t.Skip("live network test")
	}
	adapters, err := netinfo.List()
	if err != nil {
		t.Fatal(err)
	}
	var nets []Network
	for _, a := range adapters {
		if a.Up && a.Type != "loopback" && a.HasInternetGateway() {
			nets = append(nets, Network{GUID: a.GUID, Name: a.Alias})
		}
	}
	if len(nets) == 0 {
		t.Skip("no connected network")
	}
	if len(nets) < 2 {
		t.Logf("only one network connected (%s): the 'not on the other adapter' half cannot be shown", nets[0].Name)
	}
	return nets, adapters
}

// TestLiveEveryNetwork proves, for every connected network, that its proxy:
// binds TCP to the network's own address, refuses IPv6 at once when the
// network has none (or uses the network's IPv6 when it has it), relays UDP
// to the internet, and that the traffic shows up in that adapter's own
// counters and not in the other adapters'.
func TestLiveEveryNetwork(t *testing.T) {
	nets, adapters := liveNetworks(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	results, err := RunCheck(ctx, nets, adapters, CheckOptions{DownloadBytes: 2_000_000, DNSQueries: 300})
	if err != nil {
		t.Fatal(err)
	}
	publics := map[netip.Addr]string{}
	for _, r := range results {
		t.Logf("%s (%s):", r.Name, Describe(r.Binding))
		for _, l := range r.OK {
			t.Logf("  OK        %s", l)
		}
		for _, l := range r.Network {
			t.Logf("  NETWORK   %s", l)
		}
		for _, l := range r.Unproven {
			t.Errorf("  UNPROVEN  %s: %s", r.Name, l)
		}
		for _, l := range r.Problems {
			t.Errorf("  PROBLEM   %s: %s", r.Name, l)
		}
		if ip := r.Trace4.PublicIP; ip.IsValid() {
			if other, dup := publics[ip]; dup {
				// Not a SplitLink fault: a phone sharing its own WiFi over
				// USB reaches the internet through that WiFi. The adapter
				// counters above are the proof of which adapter was used.
				t.Logf("NOTE: %s and %s reached the internet with the same public IP %s (they share an upstream)", other, r.Name, ip)
			}
			publics[ip] = r.Name
		}
	}
}

func TestJudge(t *testing.T) {
	m := meter{watch: map[string]netinfo.Adapter{"{W}": wifi(), "{E}": tether()}}
	win := func(w, e uint64) window {
		return window{dur: time.Second, d: map[string]netinfo.Counters{"{W}": {InOctets: w}, "{E}": {InOctets: e}}}
	}
	const mb = 2_000_000
	cases := []struct {
		name  string
		w, bg window
		want  verdict
	}{
		// WiFi quiet, tether busy with other apps (what was measured here).
		{"own quiet, other busy", win(2_008_865, 4_240_494), win(40_000, 1_400_000), proven},
		// Tether is the busy one, WiFi stays quiet: still proven.
		{"own busy, other quiet", win(3_500_000, 30_000), win(1_200_000, 40_000), proven},
		// Bytes never reached our adapter.
		{"not counted", win(60_000, 2_100_000), win(50_000, 100_000), notCounted},
		// Both busy: cannot tell.
		{"both busy", win(3_000_000, 3_000_000), win(1_500_000, 1_500_000), busy},
	}
	for _, c := range cases {
		v, lines := m.judge("{W}", c.w, c.bg, mb, inBytes)
		if v != c.want {
			t.Errorf("%s: verdict %d, want %d (%v)", c.name, v, c.want, lines)
		}
	}
}

// TestLiveDNSUsesNetworkResolver resolves a name through each proxy (the
// proxy looks it up with that network's own DNS servers, over that
// network) and connects to it.
func TestLiveDNSUsesNetworkResolver(t *testing.T) {
	nets, adapters := liveNetworks(t)
	var s Set
	for i := range nets {
		nets[i].Port = 0
	}
	if err := s.Start(nets, adapters); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, p := range s.Proxies() {
		b := p.Server.Binding()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		c, bound, err := socks.Dial(ctx, p.Addr, socks.Addr{Domain: "one.one.one.one", Port: 443})
		cancel()
		if err != nil {
			t.Errorf("%s: connect by name: %v (DNS servers %v)", p.Name, err, b.DNS)
			continue
		}
		c.Close()
		if bound.IP != b.Src4 && bound.IP != b.Src6 {
			t.Errorf("%s: left from %v, not the network's address", p.Name, bound.IP)
		}
		t.Logf("%s: one.one.one.one resolved with DNS %v, connected from %v", p.Name, b.DNS, bound.IP)
	}
}
