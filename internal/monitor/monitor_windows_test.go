//go:build windows

package monitor

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"splitlink/internal/netinfo"
)

func adapter(guid string, luid uint64, ip string) netinfo.Adapter {
	return netinfo.Adapter{GUID: guid, LUID: luid, Up: true, Type: "ethernet", IPv4: netinfo.FamilyInfo{Enabled: true,
		Gateways:  []netip.Addr{netip.MustParseAddr("127.0.0.254")},
		Addresses: []netinfo.AddrInfo{{IP: netip.MustParseAddr(ip), Prefix: 8, State: "preferred"}}}}
}

func TestMonitor(t *testing.T) {
	var second atomic.Bool
	second.Store(true)
	began := time.Now()
	var sent atomic.Int32
	m := New()
	m.Every = 20 * time.Millisecond
	m.Adapters = func() ([]netinfo.Adapter, error) {
		out := []netinfo.Adapter{adapter("{a}", 1, "127.0.0.2")}
		if second.Load() {
			out = append(out, adapter("{b}", 2, "127.0.0.3"))
		}
		return out, nil
	}
	m.Counters = func(luid uint64) (netinfo.Counters, error) { // network 1 receives 1 MB/s, 2 nothing
		if luid == 2 {
			return netinfo.Counters{InOctets: 7}, nil
		}
		return netinfo.Counters{InOctets: uint64(time.Since(began).Seconds() * 1e6)}, nil
	}
	m.Ping = func(src, dst netip.Addr, _ time.Duration) (time.Duration, error) {
		if src.String() == "127.0.0.3" {
			return 0, errors.New("no reply")
		}
		if sent.Add(1)%4 == 0 {
			return 0, errors.New("lost")
		}
		return 30 * time.Millisecond, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	time.Sleep(900 * time.Millisecond)
	now := m.Now()
	a, b := now["{A}"], now["{B}"]
	if a.Down < 7e6 || a.Down > 9e6 || a.Up != 0 {
		t.Errorf("speed: %+v, want about 8 Mbit/s", a)
	}
	if a.Pings != keepPings || a.Ping != 30 || a.Loss < 20 || a.Loss > 30 {
		t.Errorf("ping: %+v, want 30 ms and 25 %% loss", a)
	}
	if b.Loss != 100 || b.Ping != 0 || b.Down != 0 {
		t.Errorf("the network without replies: %+v", b)
	}
	second.Store(false)
	time.Sleep(100 * time.Millisecond)
	if _, still := m.Now()["{B}"]; still {
		t.Error("a network that is gone is still listed")
	}
}

func TestLiveThisPC(t *testing.T) {
	if testing.Short() {
		t.Skip("needs the internet")
	}
	m := New()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	m.Run(ctx)
	if len(m.Now()) == 0 {
		t.Skip("no network is connected")
	}
	for g, l := range m.Now() {
		t.Logf("%s: %+v", g, l)
		if l.Pings < 3 {
			t.Errorf("%s: only %d pings in 5 s", g, l.Pings)
		}
	}
}
