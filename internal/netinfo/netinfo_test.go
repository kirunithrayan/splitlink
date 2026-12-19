package netinfo

import (
	"net/netip"
	"testing"
)

func TestMarkActiveDefaults(t *testing.T) {
	r := []Route{
		{Family: "IPv4", Destination: netip.MustParsePrefix("0.0.0.0/0"), EffectiveMetric: 70},
		{Family: "IPv4", Destination: netip.MustParsePrefix("0.0.0.0/0"), EffectiveMetric: 45},
		{Family: "IPv4", Destination: netip.MustParsePrefix("10.0.0.0/8"), EffectiveMetric: 1},
		{Family: "IPv6", Destination: netip.MustParsePrefix("::/0"), EffectiveMetric: 300},
	}
	MarkActiveDefaults(r)
	want := []bool{false, true, false, true}
	for i := range r {
		if r[i].Active != want[i] {
			t.Errorf("route %d (%s metric %d): active=%v want %v", i, r[i].Destination, r[i].EffectiveMetric, r[i].Active, want[i])
		}
	}
}

func TestSourceSelection(t *testing.T) {
	a := Adapter{
		IPv4: FamilyInfo{Addresses: []AddrInfo{
			{IP: netip.MustParseAddr("169.254.1.2"), State: "preferred"},
			{IP: netip.MustParseAddr("10.10.223.37"), State: "preferred"},
		}},
		IPv6: FamilyInfo{Addresses: []AddrInfo{
			{IP: netip.MustParseAddr("fe80::1"), State: "preferred"},
			{IP: netip.MustParseAddr("fd00::5"), State: "preferred"},      // unique-local: no internet
			{IP: netip.MustParseAddr("2001:db8::9"), State: "deprecated"}, // not preferred
		}},
	}
	if ip, ok := a.SourceIPv4(); !ok || ip.String() != "10.10.223.37" {
		t.Fatalf("SourceIPv4 = %v %v", ip, ok)
	}
	if ip, ok := a.SourceIPv6(); ok {
		t.Fatalf("SourceIPv6 should be absent (fail fast), got %v", ip)
	}
	a.IPv6.Addresses = append(a.IPv6.Addresses, AddrInfo{IP: netip.MustParseAddr("2409:4072::abcd"), State: "preferred"})
	if ip, ok := a.SourceIPv6(); !ok || ip.String() != "2409:4072::abcd" {
		t.Fatalf("SourceIPv6 = %v %v", ip, ok)
	}
}
