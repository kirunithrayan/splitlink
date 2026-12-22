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

	"golang.org/x/sys/windows"

	"splitlink/internal/config"
	"splitlink/internal/engine"
	"splitlink/internal/netinfo"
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
			return nil, engine.ErrNoNetworks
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

// cmdCheck proves that traffic sent to an app port routed to each network
// leaves through that network.
func cmdCheck(args []string) int {
	flags, pos := splitArgs(args, map[string]bool{"download": true, "udp": true})
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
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
	var nets []engine.Network
	for _, a := range picked {
		nets = append(nets, engine.Network{GUID: a.GUID, Name: displayName(a.GUID, a.Alias, cfg)})
	}
	fmt.Println("Checking each network in turn through a temporary app port routed to it.")
	fmt.Printf("Uses Cloudflare only: %s, %s, %s", engine.TraceURL, engine.STUNServer, engine.DNSServer)
	if *dlMB > 0 {
		fmt.Printf(", and a %.1f MB download per network (counts against mobile data on a phone network)", *dlMB)
	}
	fmt.Println(".")
	fmt.Println()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	results, err := engine.RunCheck(ctx, nets, adapters, engine.CheckOptions{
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
		fmt.Printf("%s  (%s)\n", r.Name, engine.Describe(r.Binding))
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
