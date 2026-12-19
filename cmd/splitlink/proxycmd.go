package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/sys/windows"

	"splitlink/internal/config"
	"splitlink/internal/netinfo"
	"splitlink/internal/proxy"
)

// pickNetworks resolves the named networks, or every connected network
// with an internet gateway when none are named.
func pickNetworks(names []string, adapters []netinfo.Adapter, cfg *config.Config) ([]netinfo.Adapter, error) {
	if len(names) == 0 {
		var out []netinfo.Adapter
		for _, a := range adapters {
			if a.Up && a.Type != "loopback" && a.HasInternetGateway() {
				out = append(out, a)
			}
		}
		if len(out) == 0 {
			return nil, proxy.ErrNoNetworks
		}
		return out, nil
	}
	var out []netinfo.Adapter
	seen := map[string]bool{}
	for _, n := range names {
		a, err := resolveNetwork(n, adapters, cfg)
		if err != nil {
			known, ok := resolveKnown(n, cfg)
			if !ok {
				return nil, err
			}
			a = known
		}
		if !seen[a.GUID] {
			seen[a.GUID] = true
			out = append(out, a)
		}
	}
	return out, nil
}

// resolveKnown finds a network that is not connected now (a phone tether's
// adapter disappears when unplugged) among networks SplitLink has seen
// before, by nickname, last adapter name or GUID.
func resolveKnown(arg string, cfg *config.Config) (netinfo.Adapter, bool) {
	norm := strings.ToUpper(strings.Trim(strings.TrimSpace(arg), "{}"))
	var found []netinfo.Adapter
	for g, n := range cfg.Networks {
		if strings.Trim(g, "{}") == norm || (n.Nickname != "" && strings.EqualFold(n.Nickname, arg)) || strings.EqualFold(n.LastAlias, arg) {
			found = append(found, netinfo.Adapter{GUID: g, Alias: n.LastAlias, Description: n.LastDescription})
		}
	}
	if len(found) == 1 {
		return found[0], true
	}
	// A GUID names exactly one adapter even if SplitLink has never seen it.
	if g, err := windows.GUIDFromString("{" + norm + "}"); err == nil && len(found) == 0 {
		guid := strings.ToUpper(g.String())
		return netinfo.Adapter{GUID: guid, Alias: guid}, true
	}
	return netinfo.Adapter{}, false
}

func cmdProxy(args []string) int {
	if len(args) > 0 && args[0] == "check" {
		return cmdProxyCheck(args[1:])
	}
	flags, pos := splitArgs(args, map[string]bool{"for": true, "stats": true})
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	verbose := fs.Bool("verbose", false, "log every connection")
	dur := fs.Duration("for", 0, "stop after this long")
	statsEvery := fs.Duration("stats", 0, "print traffic statistics this often, e.g. 10s")
	if err := fs.Parse(flags); err != nil {
		return 2
	}

	adapters, err := netinfo.List()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	cfg := loadConfig()
	picked, err := pickNetworks(pos, adapters, cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	var nets []proxy.Network
	changed := false
	for _, a := range picked {
		port, ch := cfg.ProxyPort(a.GUID, a.Alias, a.Description, proxy.PortFree)
		changed = changed || ch
		nets = append(nets, proxy.Network{GUID: a.GUID, Name: displayName(a.GUID, a.Alias, cfg), Port: port})
	}
	if changed {
		if err := cfg.Save(configPath()); err != nil {
			fmt.Fprintln(os.Stderr, "warning: could not save proxy ports:", err)
		}
	}

	logf := func(f string, a ...any) {
		fmt.Printf("[%s] %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(f, a...))
	}
	set := &proxy.Set{Logf: logf, Verbose: *verbose}
	if err := set.Start(nets, adapters); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	defer set.Close()

	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	for _, p := range set.Proxies() {
		fmt.Fprintf(tw, "SOCKS5 proxy for %s\t%s\t%s\n", p.Name, p.Addr, proxy.Describe(p.Server.Binding()))
	}
	tw.Flush()
	fmt.Println("Only programs on this PC can use these addresses (127.0.0.1).")
	fmt.Println("Host names sent to a proxy are looked up with that network's own DNS servers.")
	if *dur > 0 {
		fmt.Printf("Stopping automatically in %s (or press Ctrl+C).\n", *dur)
	} else {
		fmt.Println("Press Ctrl+C to stop.")
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)
	var deadline <-chan time.Time
	if *dur > 0 {
		deadline = time.After(*dur)
	}
	watch := time.NewTicker(2 * time.Second)
	defer watch.Stop()
	var statsC <-chan time.Time
	if *statsEvery > 0 {
		t := time.NewTicker(*statsEvery)
		defer t.Stop()
		statsC = t.C
	}
	started := time.Now()
	prev := counterSnap(picked)
	prevAt := time.Now()

loop:
	for {
		select {
		case <-sig:
			fmt.Println("\nReceived interrupt.")
			break loop
		case <-deadline:
			fmt.Println("Time is up.")
			break loop
		case err := <-set.Errors():
			fmt.Fprintln(os.Stderr, "error:", err)
			break loop
		case <-watch.C:
			if now, err := netinfo.List(); err == nil {
				for _, ev := range set.Refresh(now) {
					logf("%s", ev)
				}
				picked = refreshAdapters(picked, now)
			}
		case <-statsC:
			cur := counterSnap(picked)
			printStats(set, picked, prev, cur, time.Since(prevAt))
			prev, prevAt = cur, time.Now()
		}
	}
	proxies := set.Proxies()
	set.Close()
	fmt.Printf("Stopped after %s. Totals:\n", time.Since(started).Round(time.Second))
	for _, p := range proxies {
		s := &p.Server.Stats
		fmt.Printf("  %s: %d TCP connections (%d failed), %s up / %s down; %d UDP sessions, %s up / %s down\n",
			p.Name, s.TCPTotal.Load(), s.TCPFailed.Load(),
			bytesHuman(float64(s.TCPUp.Load())), bytesHuman(float64(s.TCPDown.Load())),
			s.UDPTotal.Load(), bytesHuman(float64(s.UDPUp.Load())), bytesHuman(float64(s.UDPDown.Load())))
	}
	return 0
}

// refreshAdapters keeps the picked adapters' LUIDs current (an adapter that
// was unplugged and plugged back in can get a new LUID).
func refreshAdapters(picked, now []netinfo.Adapter) []netinfo.Adapter {
	out := make([]netinfo.Adapter, len(picked))
	for i, p := range picked {
		out[i] = p
		for _, a := range now {
			if strings.EqualFold(a.GUID, p.GUID) {
				out[i] = a
			}
		}
	}
	return out
}

func counterSnap(adapters []netinfo.Adapter) map[string]netinfo.Counters {
	m := map[string]netinfo.Counters{}
	for _, a := range adapters {
		if c, err := netinfo.ReadCounters(a.LUID); err == nil {
			m[a.GUID] = c
		}
	}
	return m
}

func printStats(set *proxy.Set, adapters []netinfo.Adapter, prev, cur map[string]netinfo.Counters, span time.Duration) {
	fmt.Printf("[%s] traffic:\n", time.Now().Format("15:04:05"))
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  proxy\tTCP open/total/failed\tTCP up/down\tUDP sessions\tUDP up/down\tadapter now (all apps)")
	for _, p := range set.Proxies() {
		s := &p.Server.Stats
		rate := "-"
		if c, ok := cur[p.GUID]; ok {
			if pc, ok := prev[p.GUID]; ok && span > 0 {
				d := c.Sub(pc)
				rate = fmt.Sprintf("down %s/s, up %s/s", bytesHuman(float64(d.InOctets)/span.Seconds()), bytesHuman(float64(d.OutOctets)/span.Seconds()))
			}
		}
		fmt.Fprintf(tw, "  %s\t%d/%d/%d\t%s/%s\t%d active, %d total\t%s/%s\t%s\n", p.Name,
			s.TCPActive.Load(), s.TCPTotal.Load(), s.TCPFailed.Load(),
			bytesHuman(float64(s.TCPUp.Load())), bytesHuman(float64(s.TCPDown.Load())),
			s.UDPActive.Load(), s.UDPTotal.Load(),
			bytesHuman(float64(s.UDPUp.Load())), bytesHuman(float64(s.UDPDown.Load())), rate)
	}
	tw.Flush()
}

func bytesHuman(b float64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GB", b/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MB", b/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KB", b/(1<<10))
	}
	return fmt.Sprintf("%.0f B", b)
}

// ---- splitlink proxy check ----

func cmdProxyCheck(args []string) int {
	flags, pos := splitArgs(args, map[string]bool{"download": true, "udp": true})
	fs := flag.NewFlagSet("proxy check", flag.ContinueOnError)
	dlMB := fs.Float64("download", 2, "megabytes to download through each network (0 to skip)")
	udpN := fs.Int("udp", 300, "DNS queries to send over UDP through each network")
	if err := fs.Parse(flags); err != nil {
		return 2
	}
	adapters, err := netinfo.List()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	cfg := loadConfig()
	picked, err := pickNetworks(pos, adapters, cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	var nets []proxy.Network
	for _, a := range picked {
		nets = append(nets, proxy.Network{GUID: a.GUID, Name: displayName(a.GUID, a.Alias, cfg)})
	}
	fmt.Println("Checking each network's proxy in turn (temporary proxies on free ports).")
	fmt.Printf("Uses Cloudflare only: %s, %s, %s", proxy.TraceURL, proxy.STUNServer, proxy.DNSServer)
	if *dlMB > 0 {
		fmt.Printf(", and a %.1f MB download per network (counts against mobile data on a phone network)", *dlMB)
	}
	fmt.Println(".")
	fmt.Println()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	results, err := proxy.RunCheck(ctx, nets, adapters, proxy.CheckOptions{
		DownloadBytes: int(*dlMB * 1e6),
		DNSQueries:    *udpN,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	failed, unproven := 0, 0
	publics := map[string][]string{}
	for _, r := range results {
		fmt.Printf("%s  (%s)\n", r.Name, proxy.Describe(r.Binding))
		for _, l := range r.OK {
			fmt.Println("  OK        " + l)
		}
		for _, l := range r.Network {
			fmt.Println("  NETWORK   " + l)
		}
		for _, l := range r.Unproven {
			fmt.Println("  UNPROVEN  " + l)
		}
		for _, l := range r.Problems {
			fmt.Println("  PROBLEM   " + l)
		}
		if ip := r.Trace4.PublicIP; ip.IsValid() {
			publics[ip.String()] = append(publics[ip.String()], r.Name)
		}
		if len(r.Problems) > 0 {
			failed++
		}
		if len(r.Unproven) > 0 {
			unproven++
		}
		fmt.Println()
	}
	keys := make([]string, 0, len(publics))
	for k := range publics {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if len(publics[k]) > 1 {
			fmt.Printf("NOTE: %s all reached the internet as %s; they may share an upstream connection.\n", strings.Join(publics[k], " and "), k)
		}
	}
	fmt.Println("NETWORK lines are limits of the network itself (they also happen without SplitLink).")
	fmt.Println("SplitLink reports them and does not work around them.")
	switch {
	case failed > 0:
		fmt.Printf("%d network(s) had SplitLink problems.\n", failed)
		return 1
	case unproven > 0:
		fmt.Println("Some results could not be proven (busy networks). Run the check again when fewer apps are using the network.")
		return 1
	}
	fmt.Println("Each proxy's traffic was shown to leave through its own network.")
	return 0
}
