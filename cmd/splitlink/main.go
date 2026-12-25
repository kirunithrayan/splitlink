// Command splitlink is a per-app network router for Windows.
//
// Commands so far: diag (Phase 0), default/restore/status/network (Phase 1),
// app/engine/check (Phase 2), engine --redirect (Phase 3), protect/rules
// (Phase 4), service/start/stop/switch/log (Phase 5).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"text/tabwriter"
	"time"

	"splitlink/internal/netinfo"
	"splitlink/internal/probe"
)

func main() {
	// Windows' permission prompt drops the environment, so the app names a
	// test installation here instead of in SPLITLINK_INSTANCE.
	if len(os.Args) > 2 && os.Args[1] == "--instance" {
		os.Setenv("SPLITLINK_INSTANCE", os.Args[2])
		os.Args = append(os.Args[:1], os.Args[3:]...)
	}
	if len(os.Args) < 2 {
		usage(os.Stderr)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "diag":
		os.Exit(diag(os.Args[2:]))
	case "default":
		os.Exit(cmdDefault(os.Args[2:]))
	case "restore":
		os.Exit(cmdRestore(os.Args[2:]))
	case "status":
		os.Exit(cmdStatus(os.Args[2:]))
	case "network", "networks":
		os.Exit(cmdNetwork(os.Args[2:]))
	case "setup":
		os.Exit(cmdSetup(os.Args[2:]))
	case "app", "apps":
		os.Exit(cmdApp(os.Args[2:]))
	case "protect":
		os.Exit(cmdProtect(os.Args[2:]))
	case "rules", "rule":
		os.Exit(cmdRules(os.Args[2:]))
	case "switch", "move":
		os.Exit(cmdSwitch(os.Args[2:]))
	case "service":
		os.Exit(cmdService(os.Args[2:]))
	case "start", "stop":
		os.Exit(cmdRouting(os.Args[1], os.Args[2:]))
	case "log":
		os.Exit(cmdLog(os.Args[2:]))
	case "engine":
		os.Exit(cmdEngine(os.Args[2:]))
	case "check":
		os.Exit(cmdCheck(os.Args[2:]))
	case "proxy":
		if len(os.Args) > 2 && os.Args[2] == "check" { // earlier name
			os.Exit(cmdCheck(os.Args[3:]))
		}
		fmt.Fprintln(os.Stderr, `"splitlink proxy" is now "splitlink engine": one port per app (see "splitlink app").`)
		os.Exit(2)
	case "help", "-h", "--help":
		usage(os.Stdout)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage(os.Stderr)
		os.Exit(2)
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `SplitLink - per-app network router

Usage:
  splitlink diag [flags]              List adapters, metrics and routes (read-only)
  splitlink network [list]            List networks and their nicknames
  splitlink network name <net> <nick> Give a network a nickname (stored by GUID)
  splitlink network unname <net>      Remove a nickname
  splitlink default set <net> [--for 30s] [--keep-other-ipv6]
                                      Make <net> the default network until Ctrl+C
                                      (or --for), then restore. Needs admin.
  splitlink default clear             With the service: let Windows choose again
  splitlink restore                   Restore settings left by a crashed session. Needs admin.
  splitlink status                    Show the session and where new connections go
  splitlink setup [--status|--undo]   Let Windows keep several networks connected at once
                                      (records the original policy first). Needs admin.
  splitlink app [list]                List managed apps, their ports and routes
  splitlink app add <name> <exe> [--route <net|default|block>] [--on-down block|fallback]
                                      Manage an app: it gets its own 127.0.0.1 port for good
  splitlink app route <name> <net|default|block> [--on-down block|fallback]
                                      Save an app's rule
  splitlink app remove <name>         Stop managing an app
  splitlink switch [--temporary] <app>[,<app>...] <net|default|block>
                                      Move apps to another network and save it
  splitlink protect [list]            Show the programs that are never redirected
  splitlink protect add <exe>         Protect a program: it only follows the default network
  splitlink protect remove <exe>      Take a program off the list
  splitlink protect check <exe>       Say whether a program is protected, and why
  splitlink rules [check]             Check the rules file after editing it by hand
  splitlink rules export <file>       Write your rules to a file for another PC
  splitlink rules import <file> [--replace] [--map "WiFi=Wi-Fi 2"]
                                      Add a file's rules to yours. --replace also removes
                                      the apps it does not have; --map renames networks
  splitlink service install           Install SplitLink as a Windows service, so that it
                                      works in the background and starts with Windows.
                                      Needs admin; so do uninstall, start and stop
  splitlink service uninstall [--delete-rules] | start | stop | status
  splitlink start | stop              With the service: use your rules, or put everything
                                      back and leave Windows alone until "start"
  splitlink log [--follow]            With the service: what happened
  splitlink engine [--redirect] [--verbose] [--for 1m]
                                      Run every managed app's port. Type "switch <app>
                                      <net>" to move an app live; only that app is
                                      touched. With --redirect (needs admin, ProxiFyre
                                      installed) the apps' traffic is sent to their
                                      ports; without it, only programs set to use the
                                      port themselves are routed. Rules changed with the
                                      commands above, or in the file, are used right away.
  splitlink check [<net> ...] [--download MB] [--udp N]
                                      Prove traffic routed to each network leaves through
                                      it (adapter counters, public IP).

<net> is a nickname, adapter name, interface index or GUID.

diag flags:
  --probe          Measure ping, jitter and loss on every internet adapter
  --count N        Probes per target (default 20)
  --interval D     Gap between probes, e.g. 200ms (default 200ms)
  --routes         Print the full routing table, not only default routes
  --all            Include adapters that are down or have no gateway
  --json           Machine-readable output
`)
}

type report struct {
	Time     time.Time              `json:"time"`
	Adapters []netinfo.Adapter      `json:"adapters"`
	Routes   []netinfo.Route        `json:"routes"`
	Probes   []probe.Result         `json:"probes,omitempty"`
	Verdicts []probe.AdapterVerdict `json:"verdicts,omitempty"`
	Options  *probeOptionsForReport `json:"probeOptions,omitempty"`
}

type probeOptionsForReport struct {
	Count      int   `json:"count"`
	IntervalMs int64 `json:"intervalMs"`
	TimeoutMs  int64 `json:"timeoutMs"`
}

func diag(args []string) int {
	fs := flag.NewFlagSet("diag", flag.ContinueOnError)
	doProbe := fs.Bool("probe", false, "")
	count := fs.Int("count", 20, "")
	interval := fs.Duration("interval", 200*time.Millisecond, "")
	allRoutes := fs.Bool("routes", false, "")
	all := fs.Bool("all", false, "")
	asJSON := fs.Bool("json", false, "")
	fs.Usage = func() { usage(os.Stderr) }
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *count < 1 {
		fmt.Fprintln(os.Stderr, "--count must be at least 1")
		return 2
	}

	adapters, err := netinfo.List()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	routes, err := netinfo.Routes(adapters)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	if err := netinfo.OverlayIgnoreDefaultRoutes(adapters); err != nil {
		fmt.Fprintln(os.Stderr, "note: could not read 'ignore default routes' flags:", err)
	}

	shown := adapters
	if !*all {
		shown = nil
		for _, a := range adapters {
			if a.Up && a.Type != "loopback" {
				shown = append(shown, a)
			}
		}
	}
	rep := report{Time: time.Now(), Adapters: shown, Routes: routes}

	if *doProbe {
		o := probe.DefaultOptions()
		o.Count, o.Interval = *count, *interval
		rep.Options = &probeOptionsForReport{o.Count, o.Interval.Milliseconds(), o.Timeout.Milliseconds()}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		cands := probe.Candidates(adapters)
		if !*asJSON {
			fmt.Fprintf(os.Stderr, "Probing %d network(s): %d probes per target, %s apart (about %s)...\n",
				len(cands), o.Count, o.Interval, (time.Duration(o.Count) * o.Interval).Round(time.Second))
		}
		rep.Probes, rep.Verdicts = probe.Run(ctx, cands, o)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		return 0
	}
	warnLeftoverSession(os.Stdout)
	printText(os.Stdout, rep, *allRoutes)
	return 0
}

func printText(w io.Writer, rep report, allRoutes bool) {
	fmt.Fprintf(w, "SplitLink diagnostics (read-only)  %s\n\n", rep.Time.Format("2006-01-02 15:04:05"))

	fmt.Fprintln(w, "ADAPTERS")
	if len(rep.Adapters) == 0 {
		fmt.Fprintln(w, "  (none up)")
	}
	for _, a := range rep.Adapters {
		state := "down"
		if a.Up {
			state = "up"
		}
		fmt.Fprintf(w, "  %s  [%s, %s]  %s\n", a.Alias, a.Type, state, a.Description)
		fmt.Fprintf(w, "    GUID      %s\n", a.GUID)
		fmt.Fprintf(w, "    ifIndex   %d   MTU %d   link %s   MAC %s\n", a.IfIndex, a.MTU, speed(a.RxSpeed), a.MAC)
		printFamily(w, "IPv4", a.IPv4, false)
		printFamily(w, "IPv6", a.IPv6, true)
		fmt.Fprintf(w, "    DNS       %s\n", joinAddrs(a.DNS))
		fmt.Fprintln(w)
	}

	fmt.Fprintln(w, "ROUTES")
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  FAMILY\tDESTINATION\tNEXT HOP\tINTERFACE\tROUTE\t+IF\t=EFFECTIVE\tPROTO\t")
	n := 0
	for _, r := range rep.Routes {
		if !allRoutes && !r.IsDefault() {
			continue
		}
		n++
		mark := ""
		if r.Active {
			mark = "<- in use"
		}
		alias := r.Alias
		if alias == "" {
			alias = fmt.Sprintf("if %d", r.IfIndex)
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%d\t%d\t%d\t%s\t%s\n", r.Family, r.Destination, addrOr(r.NextHop, "on-link"),
			alias, r.RouteMetric, r.InterfaceMetric, r.EffectiveMetric, r.Protocol, mark)
	}
	tw.Flush()
	if n == 0 {
		fmt.Fprintln(w, "  (no default routes)")
	}
	if !allRoutes {
		fmt.Fprintln(w, "  (default routes only; --routes shows the full table)")
	}
	hasV6Default := false
	for _, r := range rep.Routes {
		if r.IsDefault() && r.Family == "IPv6" {
			hasV6Default = true
		}
	}
	if !hasV6Default {
		fmt.Fprintln(w, "  No IPv6 default route on any adapter.")
	}
	fmt.Fprintln(w)

	if rep.Probes == nil && rep.Verdicts == nil {
		fmt.Fprintln(w, "Run with --probe to compare ping, jitter and packet loss per network.")
		return
	}
	fmt.Fprintf(w, "PROBES  (%d per target, %dms apart, %dms timeout; ICMP and TCP-connect RTT)\n",
		rep.Options.Count, rep.Options.IntervalMs, rep.Options.TimeoutMs)
	tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintln(tw, "NETWORK\tMETHOD\tTARGET\tSOURCE\tSENT\tLOSS\tMIN\tAVG\tMAX\tJITTER\t")
	var notes []string
	for _, r := range rep.Probes {
		target := r.Target
		if r.Label != "" {
			target += " (" + r.Label + ")"
		}
		if r.Skipped {
			fmt.Fprintf(tw, "%s\t%s\t%s\t-\t-\t-\t-\t-\t-\tskipped\t\n", r.Alias, r.Method, target)
			notes = append(notes, fmt.Sprintf("%s %s %s: %s", r.Alias, r.Method, r.Target, r.Note))
			continue
		}
		s := r.Summary
		if s.Received == 0 {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%.0f%%\t-\t-\t-\t-\t\n", r.Alias, r.Method, target, r.Source, s.Sent, s.LossPct)
		} else {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%.0f%%\t%s\t%s\t%s\t%s\t\n", r.Alias, r.Method, target, r.Source, s.Sent, s.LossPct,
				ms(s.Min), ms(s.Avg), ms(s.Max), ms(s.Jitter))
		}
		if r.LastError != "" {
			notes = append(notes, fmt.Sprintf("%s %s %s: last error: %s", r.Alias, r.Method, r.Target, r.LastError))
		}
		if r.WrongSource > 0 {
			notes = append(notes, fmt.Sprintf("%s %s %s: %d connection(s) left from the WRONG source address", r.Alias, r.Method, r.Target, r.WrongSource))
		}
	}
	tw.Flush()
	if len(notes) > 0 {
		fmt.Fprintln(w, "\nNotes:")
		for _, n := range dedupe(notes) {
			fmt.Fprintln(w, "  -", n)
		}
	}
	fmt.Fprintln(w, "\nINTERNET ACCESS PER NETWORK")
	for _, v := range rep.Verdicts {
		yes := "NO "
		if v.Internet {
			yes = "yes"
		}
		v6 := "no"
		if v.IPv6 {
			v6 = "yes"
		}
		fmt.Fprintf(w, "  %-20s internet: %s  IPv6: %-3s  %s\n", v.Alias, yes, v6, v.Reason)
	}
	if len(rep.Verdicts) < 2 {
		fmt.Fprintln(w, "\nOnly one internet network found. Connect another (e.g. phone USB tethering) to compare.")
	}
}

func printFamily(w io.Writer, name string, f netinfo.FamilyInfo, v6 bool) {
	if !f.Enabled {
		fmt.Fprintf(w, "    %s      disabled on this adapter\n", name)
		return
	}
	metric := fmt.Sprintf("metric %d (%s)", f.InterfaceMetric, map[bool]string{true: "automatic", false: "manual"}[f.AutomaticMetric])
	if f.DisableDefaultRoutes {
		metric += ", default routes ignored"
	}
	var addrs []string
	for _, a := range f.Addresses {
		tag := a.Origin
		if a.State != "preferred" {
			tag += ", " + a.State
		}
		if v6 && a.IP.IsLinkLocalUnicast() {
			tag += ", link-local"
		}
		addrs = append(addrs, fmt.Sprintf("%s/%d (%s)", a.IP, a.Prefix, tag))
	}
	if len(addrs) == 0 {
		addrs = []string{"no address"}
	}
	fmt.Fprintf(w, "    %s      %s   %s\n", name, metric, strings.Join(addrs, ", "))
	if len(f.Gateways) > 0 {
		fmt.Fprintf(w, "              gateway %s\n", joinAddrs(f.Gateways))
	}
}

func joinAddrs(as []netip.Addr) string {
	if len(as) == 0 {
		return "none"
	}
	s := make([]string, len(as))
	for i, a := range as {
		s[i] = a.String()
	}
	return strings.Join(s, ", ")
}

func addrOr(a netip.Addr, alt string) string {
	if !a.IsValid() || a.IsUnspecified() {
		return alt
	}
	return a.String()
}

func speed(bps uint64) string {
	switch {
	case bps == 0 || bps == ^uint64(0):
		return "unknown"
	case bps >= 1e9:
		return fmt.Sprintf("%.1f Gbps", float64(bps)/1e9)
	default:
		return fmt.Sprintf("%.0f Mbps", float64(bps)/1e6)
	}
}

func ms(d time.Duration) string { return fmt.Sprintf("%.1fms", float64(d)/float64(time.Millisecond)) }

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
