package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"splitlink/internal/config"
	"splitlink/internal/netinfo"
	"splitlink/internal/netmgr"
	"splitlink/internal/redirect"
)

// homeDir is where SplitLink keeps config.json and state\. It is the
// "data" folder next to the executable, or SPLITLINK_HOME if set.
func homeDir() string {
	if h := os.Getenv("SPLITLINK_HOME"); h != "" {
		return h
	}
	exe, err := os.Executable()
	if err == nil {
		if real, err := filepath.EvalSymlinks(exe); err == nil {
			exe = real
		}
		return filepath.Join(filepath.Dir(exe), "data")
	}
	return "data"
}

func stateDir() string   { return filepath.Join(homeDir(), "state") }
func configPath() string { return filepath.Join(homeDir(), "config.json") }

func loadConfig() *config.Config {
	c, err := config.Load(configPath())
	if err != nil {
		fmt.Fprintln(os.Stderr, "warning:", err)
		c, _ = config.Load(filepath.Join(os.TempDir(), "splitlink-missing-config.json"))
	}
	return c
}

func displayName(guid, alias string, cfg *config.Config) string {
	if n := cfg.Nickname(guid); n != "" {
		return fmt.Sprintf("%s (%s)", n, alias)
	}
	return alias
}

// resolveNetwork finds an adapter by GUID, nickname, alias or ifIndex.
func resolveNetwork(arg string, adapters []netinfo.Adapter, cfg *config.Config) (netinfo.Adapter, error) {
	norm := strings.ToUpper(strings.Trim(strings.TrimSpace(arg), "{}"))
	var matches []netinfo.Adapter
	for _, a := range adapters {
		if a.Type == "loopback" {
			continue
		}
		if strings.Trim(a.GUID, "{}") == norm {
			return a, nil
		}
	}
	for _, by := range []func(a netinfo.Adapter) bool{
		func(a netinfo.Adapter) bool { return strings.EqualFold(cfg.Nickname(a.GUID), arg) && arg != "" },
		func(a netinfo.Adapter) bool { return strings.EqualFold(a.Alias, arg) },
		func(a netinfo.Adapter) bool { return strconv.FormatUint(uint64(a.IfIndex), 10) == arg },
	} {
		for _, a := range adapters {
			if a.Type != "loopback" && by(a) {
				matches = append(matches, a)
			}
		}
		if len(matches) == 1 {
			return matches[0], nil
		}
		if len(matches) > 1 {
			return netinfo.Adapter{}, fmt.Errorf("%q matches more than one adapter; use its GUID", arg)
		}
	}
	var names []string
	for _, a := range adapters {
		if a.Up && a.HasInternetGateway() {
			names = append(names, fmt.Sprintf("%s [%s]", displayName(a.GUID, a.Alias, cfg), a.GUID))
		}
	}
	return netinfo.Adapter{}, fmt.Errorf("no network called %q. Connected networks: %s", arg, strings.Join(names, ", "))
}

// splitArgs separates --flags (with their values) from positional
// arguments, so flags may come before or after the network name.
func splitArgs(args []string, valued map[string]bool) (flags, pos []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if valued[name] && !strings.Contains(a, "=") && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	return flags, pos
}

func needAdmin(what string) bool {
	if netmgr.IsElevated() {
		return true
	}
	fmt.Fprintf(os.Stderr, "%s needs administrator rights. Open an admin terminal (right-click Terminal > Run as administrator) and run it there.\n", what)
	return false
}

func printRecovery(w io.Writer, rep *netmgr.RestoreReport) {
	fmt.Fprintln(w, "Found settings left by a SplitLink session that did not stop cleanly. Restoring them first:")
	for _, l := range rep.Describe() {
		fmt.Fprintln(w, "  "+l)
	}
	fmt.Fprintln(w)
}

// ---- splitlink default set ----

func cmdDefault(args []string) int {
	if len(args) == 0 || args[0] != "set" {
		fmt.Fprintln(os.Stderr, "usage: splitlink default set <network> [--for 30s] [--keep-other-ipv6]")
		return 2
	}
	flagArgs, pos := splitArgs(args[1:], map[string]bool{"for": true})
	fs := flag.NewFlagSet("default set", flag.ContinueOnError)
	dur := fs.Duration("for", 0, "stop and restore automatically after this long")
	keepV6 := fs.Bool("keep-other-ipv6", false, "leave other networks' IPv6 alone when the default network has none")
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	if len(pos) != 1 {
		fmt.Fprintln(os.Stderr, "usage: splitlink default set <network> [--for 30s] [--keep-other-ipv6]")
		return 2
	}
	if !needAdmin("Changing the default network") {
		return 1
	}
	cfg := loadConfig()
	logf := func(format string, a ...any) {
		fmt.Printf("[%s] %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, a...))
	}

	// Catch Ctrl+C, Ctrl+Break and console close before changing anything.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)

	m, rec, err := netmgr.Open(stateDir(), logf)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	if rec != nil {
		printRecovery(os.Stdout, rec)
	}
	m.Opts.KeepOtherFamilies = *keepV6

	snap, err := netmgr.Read()
	if err != nil {
		m.Close()
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	a, err := resolveNetwork(pos[0], snap.Adapters, cfg)
	if err != nil {
		m.Close()
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	name := displayName(a.GUID, a.Alias, cfg)

	changes, notes, err := m.Start(a.GUID)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		if m.Session() != nil {
			fmt.Println("Restoring whatever was changed:")
			printRestore(os.Stdout, m.Stop())
		} else {
			m.Close()
		}
		return 1
	}
	fmt.Printf("Saved original settings to %s before changing anything.\n", netmgr.SavePath(stateDir()))
	if len(changes) == 0 {
		fmt.Printf("%s already wins as default; its settings are now held for this session.\n", name)
	}
	for _, c := range changes {
		fmt.Println("  changed", c.String())
	}
	for _, n := range notes {
		fmt.Println("  note:", n)
	}
	t, _ := snap.Find(a.GUID)
	ok := reportChecks(os.Stdout, a.GUID, t, *keepV6)
	fmt.Printf("Default network is now %s.\n", name)
	if !ok {
		fmt.Println("WARNING: the connection check above did not match. Settings stay applied so you can inspect them; stop to restore.")
	}
	fmt.Println("Existing connections keep their current network until they reconnect.")
	var timer <-chan time.Time
	if *dur > 0 {
		fmt.Printf("Restoring automatically in %s (or press Ctrl+C).\n", *dur)
		timer = time.After(*dur)
	} else {
		fmt.Println("Press Ctrl+C to stop and restore the original settings.")
	}
	fmt.Println(`Type "set <network>" to make another network the default now, or "stop" to restore.`)

	lines := make(chan string)
	go func() {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
loop:
	for {
		select {
		case s := <-sig:
			fmt.Printf("\nReceived %v.\n", s)
			break loop
		case <-timer:
			fmt.Println("Time is up.")
			break loop
		case line, ok := <-lines:
			if !ok {
				lines = nil // no console input: keep running until Ctrl+C or --for
				continue
			}
			f := strings.Fields(line)
			if len(f) == 0 {
				continue
			}
			switch strings.ToLower(f[0]) {
			case "stop", "quit", "restore", "q":
				break loop
			case "set", "default":
				if len(f) < 2 {
					fmt.Println("usage: set <network>")
					continue
				}
				retarget(m, strings.Join(f[1:], " "), cfg, *keepV6)
			case "status":
				if sess := m.Session(); sess != nil {
					fmt.Printf("Default network: %s.\n", displayName(sess.Target, sess.TargetAlias, cfg))
				}
			default:
				fmt.Println(`unknown command; type "set <network>" or "stop"`)
			}
		case <-tick.C:
			applied, err := m.Reconcile()
			if err != nil {
				logf("watch: %v", err)
			}
			for _, c := range applied {
				logf("re-applied %s", c.String())
			}
		}
	}
	fmt.Println("Restoring original settings...")
	rep := m.Stop()
	printRestore(os.Stdout, rep)
	if !rep.Complete {
		return 1
	}
	return 0
}

// retarget moves the session's default network and reports it.
func retarget(m *netmgr.Manager, arg string, cfg *config.Config, keepV6 bool) {
	snap, err := netmgr.Read()
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	a, err := resolveNetwork(arg, snap.Adapters, cfg)
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	name := displayName(a.GUID, a.Alias, cfg)
	changes, notes, err := m.Retarget(a.GUID)
	if err != nil {
		fmt.Println("WARNING:", err)
		return
	}
	for _, c := range changes {
		fmt.Println("  changed", c.String())
	}
	for _, n := range notes {
		fmt.Println("  note:", n)
	}
	t, _ := snap.Find(a.GUID)
	if !reportChecks(os.Stdout, a.GUID, t, keepV6) {
		fmt.Println("WARNING: the connection check above did not match.")
	}
	fmt.Printf("Default network is now %s.\n", name)
	fmt.Println("Existing connections of apps without a rule keep their network until they reconnect.")
}

// reportChecks opens real connections the way an app without a rule would
// and says which network they used. Returns false if anything is off.
func reportChecks(w io.Writer, target string, t *netmgr.Iface, keepV6 bool) bool {
	var checks []netmgr.ConnCheck
	ok := false
	for try := 0; try < 4; try++ {
		if try > 0 {
			time.Sleep(700 * time.Millisecond)
		}
		snap, err := netmgr.Read()
		if err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		checks = netmgr.CheckConnections(ctx, snap)
		cancel()
		ok = checksMatch(checks, target, t, keepV6)
		if ok {
			break
		}
	}
	for _, c := range checks {
		has := t != nil && t.Fam(c.Family).HasDefault
		switch {
		case c.OK && c.GUID == target:
			fmt.Fprintf(w, "  check %s: a new connection left from %s (%s)  OK\n", c.Family, c.Local, c.Alias)
		case c.OK:
			fmt.Fprintf(w, "  check %s: a new connection left from %s (%s)  NOT the default network\n", c.Family, c.Local, c.Alias)
		case !has && !keepV6:
			fmt.Fprintf(w, "  check %s: no route (%s); apps fall back to IPv4  OK\n", c.Family, c.Err)
		default:
			fmt.Fprintf(w, "  check %s: failed (%s)\n", c.Family, c.Err)
		}
	}
	return ok
}

func checksMatch(checks []netmgr.ConnCheck, target string, t *netmgr.Iface, keepV6 bool) bool {
	for _, c := range checks {
		has := t != nil && t.Fam(c.Family).HasDefault
		switch {
		case has && !(c.OK && c.GUID == target):
			return false
		case !has && !keepV6 && c.OK:
			return false // that family still leaves through another network
		}
	}
	return true
}

func printRestore(w io.Writer, rep netmgr.RestoreReport) {
	for _, l := range rep.Describe() {
		fmt.Fprintln(w, "  "+l)
	}
}

// ---- splitlink restore ----

func cmdRestore(args []string) int {
	if len(args) != 0 {
		fmt.Fprintln(os.Stderr, "usage: splitlink restore")
		return 2
	}
	if !needAdmin("Restoring network settings") {
		return 1
	}
	cleaned, err := restoreRedirector()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	if cleaned {
		fmt.Println("Stopped the redirector left by an earlier session and put its settings back.")
	}
	m, rec, err := netmgr.Open(stateDir(), nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	defer m.Close()
	if rec == nil && cleaned {
		return 0
	}
	if rec == nil {
		fmt.Println("Nothing to restore: no saved session in", stateDir())
		return 0
	}
	fmt.Println("Restoring settings saved by an earlier session:")
	printRestore(os.Stdout, *rec)
	if !rec.Complete {
		return 1
	}
	return 0
}

// ---- splitlink status ----

func cmdStatus(args []string) int {
	cfg := loadConfig()
	sess, err := netmgr.ReadSession(stateDir())
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	busy := netmgr.LockBusy(stateDir())
	switch {
	case sess == nil && busy:
		fmt.Println("A SplitLink process is running but has not changed any setting yet.")
	case sess == nil:
		fmt.Println("No SplitLink session: Windows chooses the default network by itself.")
	case busy:
		fmt.Printf("Session active since %s (pid %d): default network %s.\n",
			sess.Started.Format("15:04:05"), sess.PID, displayName(sess.Target, sess.TargetAlias, cfg))
	default:
		fmt.Printf("A session from %s (pid %d) did not stop cleanly. Its original settings are saved.\n",
			sess.Started.Format("2006-01-02 15:04:05"), sess.PID)
		fmt.Println("Run `splitlink restore` (or any `splitlink default` command) as administrator to put them back.")
	}
	if sess != nil {
		for _, sv := range sess.SavedList() {
			for _, f := range netmgr.Families {
				if s := sv.Fam(f); s != nil {
					fmt.Printf("  saved original: %s %s %s\n", sv.Alias, f, s)
				}
			}
		}
	}

	if redirect.Leftover(redirectDir()) {
		fmt.Println("A session that redirected apps did not stop cleanly: those apps may have no internet.")
		fmt.Println("Run `splitlink restore` as administrator to put things back.")
	}

	adapters, err := netinfo.List()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	byIdx := map[uint32]netinfo.Adapter{}
	for _, a := range adapters {
		byIdx[a.IfIndex] = a
		if a.IPv6IfIndex != 0 {
			byIdx[a.IPv6IfIndex] = a
		}
	}
	fmt.Println("Windows sends new connections without a rule through:")
	for _, d := range []netip.Addr{netmgr.CheckTargetV4.Addr(), netmgr.CheckTargetV6.Addr()} {
		fam := "IPv4"
		if d.Is6() {
			fam = "IPv6"
		}
		idx, src, ok := netmgr.BestRoute(d)
		if !ok {
			fmt.Printf("  %s: no route\n", fam)
			continue
		}
		a := byIdx[idx]
		fmt.Printf("  %s: %s (source %s)\n", fam, displayName(a.GUID, a.Alias, cfg), src)
	}
	return 0
}

// ---- splitlink network ----

func cmdNetwork(args []string) int {
	if len(args) == 0 {
		args = []string{"list"}
	}
	cfg := loadConfig()
	adapters, err := netinfo.List()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	switch args[0] {
	case "list":
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "NICKNAME\tADAPTER\tTYPE\tSTATUS\tGATEWAY\tGUID")
		for _, a := range adapters {
			if a.Type == "loopback" || (!a.Up && cfg.Nickname(a.GUID) == "") {
				continue
			}
			st := "down"
			if a.Up {
				st = "up"
			}
			gw := "no"
			if a.HasInternetGateway() {
				gw = "yes"
			}
			nick := cfg.Nickname(a.GUID)
			if nick == "" {
				nick = "-"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", nick, a.Alias, a.Type, st, gw, a.GUID)
		}
		tw.Flush()
		fmt.Println("Name a network:  splitlink network name <adapter|GUID|index> <nickname>")
		return 0
	case "name", "unname":
		want := 3
		if args[0] == "unname" {
			want = 2
		}
		if len(args) != want {
			fmt.Fprintln(os.Stderr, "usage: splitlink network name <network> <nickname> | splitlink network unname <network>")
			return 2
		}
		a, err := resolveNetwork(args[1], adapters, cfg)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		nick := ""
		if args[0] == "name" {
			nick = args[2]
		}
		if err := cfg.SetNickname(a.GUID, a.Alias, a.Description, nick); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		if err := cfg.Save(configPath()); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		if nick == "" {
			fmt.Printf("Removed the nickname of %s.\n", a.Alias)
		} else {
			fmt.Printf("%s (%s) is now called %q. Stored by GUID in %s.\n", a.Alias, a.GUID, nick, configPath())
		}
		return 0
	default:
		fmt.Fprintln(os.Stderr, "usage: splitlink network [list | name <network> <nickname> | unname <network>]")
		return 2
	}
}

// warnLeftoverSession prints a hint when a crashed session is waiting.
func warnLeftoverSession(w io.Writer) {
	sess, err := netmgr.ReadSession(stateDir())
	if err != nil || sess == nil || netmgr.LockBusy(stateDir()) {
		return
	}
	fmt.Fprintf(w, "NOTE: a SplitLink session from %s did not stop cleanly; run `splitlink restore` as administrator.\n\n",
		sess.Started.Format("2006-01-02 15:04"))
}
