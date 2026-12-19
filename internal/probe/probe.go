// Package probe measures latency, jitter and packet loss on one specific
// network adapter at a time, so networks can be compared side by side.
package probe

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"

	"splitlink/internal/netinfo"
	"splitlink/internal/stats"
)

// Options control a probe run.
type Options struct {
	Count    int           // probes per target
	Interval time.Duration // gap between probes to the same target
	Timeout  time.Duration // per-probe timeout
	// Public targets. Gateways are added automatically for ICMP.
	ICMPv4 []netip.Addr
	TCPv4  []netip.AddrPort
	TCPv6  []netip.AddrPort
}

// DefaultOptions returns the built-in target set (Cloudflare and Google
// public resolvers, which answer ICMP and accept TCP on 443).
func DefaultOptions() Options {
	return Options{
		Count:    20,
		Interval: 200 * time.Millisecond,
		Timeout:  2 * time.Second,
		ICMPv4:   []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")},
		TCPv4: []netip.AddrPort{
			netip.MustParseAddrPort("1.1.1.1:443"),
			netip.MustParseAddrPort("8.8.8.8:443"),
		},
		TCPv6: []netip.AddrPort{
			netip.MustParseAddrPort("[2606:4700:4700::1111]:443"),
			netip.MustParseAddrPort("[2001:4860:4860::8888]:443"),
		},
	}
}

// Result is the outcome of one probe series (one adapter, one method,
// one target).
type Result struct {
	GUID    string        `json:"guid"`
	Alias   string        `json:"alias"`
	Method  string        `json:"method"` // icmp4, tcp4, tcp6
	Target  string        `json:"target"`
	Label   string        `json:"label"` // e.g. "gateway"
	Source  string        `json:"source"`
	Summary stats.Summary `json:"summary"`
	// Skipped is set when the series was not run (e.g. no IPv6 on this
	// network); Note says why.
	Skipped bool   `json:"skipped"`
	Note    string `json:"note,omitempty"`
	// LastError is the most recent per-probe error, if any probe failed.
	LastError string `json:"lastError,omitempty"`
	// WrongSource counts TCP connections whose local address was not the
	// adapter's address, which would mean the binding did not hold.
	WrongSource int `json:"wrongSource"`
}

// AdapterVerdict summarizes whether an adapter reached the internet.
type AdapterVerdict struct {
	GUID     string `json:"guid"`
	Alias    string `json:"alias"`
	Internet bool   `json:"internet"`
	IPv6     bool   `json:"ipv6Internet"`
	Reason   string `json:"reason"`
}

type series struct {
	a      netinfo.Adapter
	method string
	label  string
	src    netip.Addr
	icmp   netip.Addr
	tcp    netip.AddrPort
	skip   string
}

// Candidates returns the adapters worth probing: up, not loopback, with a
// default gateway.
func Candidates(adapters []netinfo.Adapter) []netinfo.Adapter {
	var out []netinfo.Adapter
	for _, a := range adapters {
		if a.Up && a.Type != "loopback" && a.HasInternetGateway() {
			out = append(out, a)
		}
	}
	return out
}

// Run probes every given adapter in parallel and returns per-series results
// plus a per-adapter internet verdict.
func Run(ctx context.Context, adapters []netinfo.Adapter, o Options) ([]Result, []AdapterVerdict) {
	var plan []series
	for _, a := range adapters {
		src4, has4 := a.SourceIPv4()
		src6, has6 := a.SourceIPv6()
		if has4 {
			for _, gw := range a.IPv4.Gateways {
				plan = append(plan, series{a: a, method: "icmp4", label: "gateway", src: src4, icmp: gw})
			}
			for _, t := range o.ICMPv4 {
				plan = append(plan, series{a: a, method: "icmp4", src: src4, icmp: t})
			}
			for _, t := range o.TCPv4 {
				plan = append(plan, series{a: a, method: "tcp4", src: src4, tcp: t})
			}
		} else {
			plan = append(plan, series{a: a, method: "ipv4", skip: "no usable IPv4 address"})
		}
		for _, t := range o.TCPv6 {
			s := series{a: a, method: "tcp6", src: src6, tcp: t}
			if !has6 {
				s.skip = "no global IPv6 address on this network: IPv6 fails fast, apps fall back to IPv4"
			}
			plan = append(plan, s)
		}
	}

	results := make([]Result, len(plan))
	var wg sync.WaitGroup
	for i, s := range plan {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = runSeries(ctx, s, o)
		}()
	}
	wg.Wait()

	sort.SliceStable(results, func(i, j int) bool {
		if results[i].Alias != results[j].Alias {
			return results[i].Alias < results[j].Alias
		}
		return results[i].Method < results[j].Method
	})
	return results, verdicts(adapters, results)
}

func runSeries(ctx context.Context, s series, o Options) Result {
	r := Result{GUID: s.a.GUID, Alias: s.a.Alias, Method: s.method, Label: s.label}
	if s.src.IsValid() {
		r.Source = s.src.String()
	}
	switch {
	case s.icmp.IsValid():
		r.Target = s.icmp.String()
	case s.tcp.IsValid():
		r.Target = s.tcp.String()
	}
	if s.skip != "" {
		r.Skipped, r.Note = true, s.skip
		// Show the fast-fail cost: zero, because nothing is sent.
		return r
	}

	var pinger *icmpPinger
	if s.method == "icmp4" {
		p, err := newICMPPinger()
		if err != nil {
			r.Skipped, r.Note = true, "ICMP unavailable: "+err.Error()
			return r
		}
		defer p.Close()
		pinger = p
	}

	samples := make([]stats.Sample, 0, o.Count)
	ifIndex := s.a.IfIndex
	if s.method == "tcp6" && s.a.IPv6IfIndex != 0 {
		ifIndex = s.a.IPv6IfIndex
	}
	for n := 0; n < o.Count; n++ {
		if ctx.Err() != nil {
			break
		}
		start := time.Now()
		var rtt time.Duration
		var err error
		switch s.method {
		case "icmp4":
			rtt, err = pinger.Echo(s.src, s.icmp, o.Timeout)
		case "tcp4", "tcp6":
			var local netip.Addr
			rtt, local, err = tcpConnect(ctx, s.src, ifIndex, s.tcp, o.Timeout)
			if err == nil && local != s.src {
				r.WrongSource++
				err = fmt.Errorf("connected from %s, expected %s", local, s.src)
			}
		}
		if err != nil {
			r.LastError = err.Error()
			samples = append(samples, stats.Sample{OK: false})
		} else {
			samples = append(samples, stats.Sample{RTT: rtt, OK: true})
		}
		if wait := o.Interval - time.Since(start); wait > 0 && n < o.Count-1 {
			select {
			case <-ctx.Done():
			case <-time.After(wait):
			}
		}
	}
	r.Summary = stats.Summarize(samples)
	return r
}

func verdicts(adapters []netinfo.Adapter, results []Result) []AdapterVerdict {
	var out []AdapterVerdict
	for _, a := range adapters {
		v := AdapterVerdict{GUID: a.GUID, Alias: a.Alias}
		var tcp4ok, icmpPublicOK, tcp6ok bool
		for _, r := range results {
			if r.GUID != a.GUID || r.Skipped || r.Summary.Received == 0 {
				continue
			}
			switch {
			case r.Method == "tcp4":
				tcp4ok = true
			case r.Method == "tcp6":
				tcp6ok = true
			case r.Method == "icmp4" && r.Label != "gateway":
				icmpPublicOK = true
			}
		}
		v.IPv6 = tcp6ok
		switch {
		case tcp4ok || tcp6ok:
			v.Internet, v.Reason = true, "TCP 443 to public hosts succeeded through this adapter"
		case icmpPublicOK:
			v.Internet, v.Reason = true, "public hosts answer ping, but TCP 443 failed (filtered network?)"
		default:
			v.Reason = "no public host reachable through this adapter"
		}
		out = append(out, v)
	}
	return out
}
