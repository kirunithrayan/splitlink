//go:build windows

// Package monitor measures every connected network while someone looks:
// how much traffic it carries, how long a ping takes, and how many pings
// are lost. It needs no administrator rights.
package monitor

import (
	"context"
	"math"
	"net/netip"
	"strings"
	"sync"
	"time"

	"splitlink/internal/netinfo"
	"splitlink/internal/probe"
	"splitlink/internal/stats"
)

// Target is what is pinged: Cloudflare's public resolver.
var Target = netip.MustParseAddr("1.1.1.1")

const (
	keepPings = 30 // loss is measured over so many
	// WiFi drivers update their counters late, so a single second would
	// jump between nothing and twice the speed.
	speedOver = 3
	timeout   = 2 * time.Second
)

// Live is what one network does now.
type Live struct {
	GUID string  `json:"guid"`
	Down float64 `json:"down"` // bits per second, all of the PC's programs
	Up   float64 `json:"up"`
	// Ping is the average of the last replies in ms, or 0 if there was none.
	Ping float64 `json:"ping"`
	// Loss is in percent of Pings. A network may also block pings.
	Loss  float64 `json:"loss"`
	Pings int     `json:"pings"`
}

type reading struct {
	at time.Time
	netinfo.Counters
}

type network struct {
	guid     string
	readings []reading
	pings    []stats.Sample
}

// Monitor measures while Run runs. The functions may be replaced by tests.
type Monitor struct {
	Adapters func() ([]netinfo.Adapter, error)
	Counters func(luid uint64) (netinfo.Counters, error)
	Ping     func(src, dst netip.Addr, timeout time.Duration) (time.Duration, error)
	Every    time.Duration

	mu   sync.Mutex
	nets map[string]*network
}

// New returns a monitor of this PC's networks.
func New() *Monitor {
	return &Monitor{Adapters: netinfo.List, Counters: netinfo.ReadCounters, Ping: probe.Ping, Every: time.Second}
}

// Run measures until ctx ends. It starts from nothing each time.
func (m *Monitor) Run(ctx context.Context) {
	m.mu.Lock()
	m.nets = map[string]*network{}
	m.mu.Unlock()
	t := time.NewTicker(m.Every)
	defer t.Stop()
	for {
		m.look(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (m *Monitor) look(ctx context.Context) {
	adapters, err := m.Adapters()
	if err != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	seen := map[string]bool{}
	for _, a := range adapters {
		if !a.Up || a.Type == "loopback" || !a.HasInternetGateway() {
			continue
		}
		guid := strings.ToUpper(a.GUID)
		seen[guid] = true
		n := m.nets[guid]
		if n == nil {
			n = &network{guid: guid}
			m.nets[guid] = n
		}
		if c, err := m.Counters(a.LUID); err == nil {
			n.readings = append(n.readings, reading{time.Now(), c})
			n.readings = n.readings[max(0, len(n.readings)-speedOver-1):]
		}
		if src, ok := a.SourceIPv4(); ok {
			go m.ping(ctx, n, src)
		}
	}
	for g := range m.nets {
		if !seen[g] {
			delete(m.nets, g)
		}
	}
}

func (m *Monitor) ping(ctx context.Context, n *network, src netip.Addr) {
	rtt, err := m.Ping(src, Target, timeout)
	if ctx.Err() != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	n.pings = append(n.pings, stats.Sample{RTT: rtt, OK: err == nil})
	n.pings = n.pings[max(0, len(n.pings)-keepPings):]
}

// Now returns the last measurements by GUID.
func (m *Monitor) Now() map[string]Live {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]Live{}
	for g, n := range m.nets {
		out[g] = n.live()
	}
	return out
}

func (n *network) live() Live {
	l := Live{GUID: n.guid, Pings: len(n.pings)}
	if k := len(n.readings); k > 1 {
		first, last := n.readings[0], n.readings[k-1]
		over := last.at.Sub(first.at).Seconds()
		speed := func(from, to uint64) float64 {
			if to < from || over <= 0 { // the adapter was reset
				return 0
			}
			return math.Round(float64(to-from) * 8 / over)
		}
		l.Down, l.Up = speed(first.InOctets, last.InOctets), speed(first.OutOctets, last.OutOctets)
	}
	l.Loss = math.Round(stats.Summarize(n.pings).LossPct)
	if s := stats.Summarize(n.pings[max(0, len(n.pings)-5):]); s.Received > 0 {
		l.Ping = math.Round(float64(s.Avg)/float64(time.Millisecond)*10) / 10
	}
	return l
}
