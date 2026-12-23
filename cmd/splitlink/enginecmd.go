package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"splitlink/internal/config"
	"splitlink/internal/engine"
	"splitlink/internal/netinfo"
)

// resolveRoute turns "default", "block" or a network name into a route.
// Networks not connected now are found among those SplitLink has seen.
func resolveRoute(arg string, adapters []netinfo.Adapter, cfg *config.Config) (engine.Route, error) {
	switch strings.ToLower(arg) {
	case "default":
		return engine.DefaultRoute(), nil
	case "block", "blocked":
		return engine.BlockRoute(), nil
	}
	a, err := resolveNetwork(arg, adapters, cfg)
	if err != nil {
		known, ok := resolveKnown(arg, cfg)
		if !ok {
			return engine.Route{}, err
		}
		a = known
	}
	return engine.Via(a.GUID), nil
}

// routeName words a stored route for people.
func routeName(stored string, cfg *config.Config) string {
	r, err := engine.ParseRoute(stored)
	if err != nil {
		return stored + " (invalid)"
	}
	switch r.Kind {
	case engine.RouteDefault:
		return "default network"
	case engine.RouteBlock:
		return "blocked"
	}
	if n, ok := cfg.Networks[r.Network]; ok {
		if n.Nickname != "" {
			return n.Nickname
		}
		if n.LastAlias != "" {
			return n.LastAlias
		}
	}
	return r.Network
}

// rememberNetworks records every connected internet adapter's name in the
// config, so routes to it can be named while it is unplugged.
func rememberNetworks(cfg *config.Config, adapters []netinfo.Adapter) {
	changed := false
	for _, a := range adapters {
		if a.Up && a.Type != "loopback" && a.HasInternetGateway() {
			changed = cfg.Remember(a.GUID, a.Alias, a.Description) || changed
		}
	}
	if changed {
		if err := cfg.Save(configPath()); err != nil {
			fmt.Fprintln(os.Stderr, "warning: could not save", configPath()+":", err)
		}
	}
}

// fields splits a typed line on spaces, keeping "quoted parts" together.
func fields(line string) []string {
	var out []string
	var cur strings.Builder
	quoted, have := false, false
	for _, r := range line {
		switch {
		case r == '"':
			quoted, have = !quoted, true
		case (r == ' ' || r == '\t') && !quoted:
			if have {
				out = append(out, cur.String())
				cur.Reset()
				have = false
			}
		default:
			cur.WriteRune(r)
			have = true
		}
	}
	if have {
		out = append(out, cur.String())
	}
	return out
}

// saveRule reloads the config (another command may have changed it), sets
// one app's rule and saves.
func saveRule(key string, set func(a *config.App)) error {
	cfg, err := config.Load(configPath())
	if err != nil {
		return err
	}
	a, ok := cfg.Apps[key]
	if !ok {
		return fmt.Errorf("app %q is no longer in %s", key, configPath())
	}
	set(a)
	return cfg.Save(configPath())
}

// ---- splitlink app ----

func cmdApp(args []string) int {
	if len(args) == 0 {
		args = []string{"list"}
	}
	cfg := loadConfig()
	adapters, _ := netinfo.List()
	rememberNetworks(cfg, adapters)
	flags, pos := splitArgs(args[1:], map[string]bool{"route": true, "on-down": true})
	fs := flag.NewFlagSet("app", flag.ContinueOnError)
	routeArg := fs.String("route", "", "default, block or a network")
	onDown := fs.String("on-down", "", "block or fallback")
	if err := fs.Parse(flags); err != nil {
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(os.Stderr, "error:", err); return 1 }
	setRule := func(a *config.App) error {
		if *routeArg != "" {
			r, err := resolveRoute(*routeArg, adapters, cfg)
			if err != nil {
				return err
			}
			a.Route = r.String()
		}
		if *onDown != "" {
			d, err := engine.ParseOnDrop(*onDown)
			if err != nil {
				return err
			}
			a.OnNetworkDown = d.String()
		}
		return nil
	}

	switch args[0] {
	case "list", "ls":
		if len(cfg.Apps) == 0 {
			fmt.Println("No managed apps. Add one with: splitlink app add <name> <program.exe or full path>")
			return 0
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "APP\tPROGRAM\tPORT\tROUTE\tIF ITS NETWORK DROPS")
		for _, k := range cfg.AppKeys() {
			a := cfg.Apps[k]
			fmt.Fprintf(tw, "%s\t%s\t127.0.0.1:%d\t%s\t%s\n", a.Name, a.Match, a.Port, routeName(a.Route, cfg), orDefault(a.OnNetworkDown, "block"))
		}
		tw.Flush()
	case "add":
		if len(pos) != 2 {
			fmt.Fprintln(os.Stderr, "usage: splitlink app add <name> <program.exe or full path> [--route <network|default|block>] [--on-down block|fallback]")
			return 2
		}
		if err := refuseProtected(pos[0], pos[1]); err != nil {
			return fail(err)
		}
		a, err := cfg.AddApp(pos[0], pos[1], engine.PortFree)
		if err != nil {
			return fail(err)
		}
		if err := setRule(a); err != nil {
			cfg.RemoveApp(pos[0])
			return fail(err)
		}
		if err := cfg.Save(configPath()); err != nil {
			return fail(err)
		}
		fmt.Printf("Added %s (%s) on port 127.0.0.1:%d, route %s.\n", a.Name, a.Match, a.Port, routeName(a.Route, cfg))
		fmt.Println("The port is the app's for good; switching its network later never changes it.")
		fmt.Println(detectionNote)
	case "remove", "rm":
		if len(pos) != 1 {
			fmt.Fprintln(os.Stderr, "usage: splitlink app remove <name>")
			return 2
		}
		if !cfg.RemoveApp(pos[0]) {
			return fail(fmt.Errorf("no managed app called %q", pos[0]))
		}
		if err := cfg.Save(configPath()); err != nil {
			return fail(err)
		}
		fmt.Printf("Removed %s.\n", pos[0])
	case "route":
		if len(pos) != 2 {
			fmt.Fprintln(os.Stderr, "usage: splitlink app route <name> <network|default|block> [--on-down block|fallback]")
			return 2
		}
		a, ok := cfg.App(pos[0])
		if !ok {
			return fail(fmt.Errorf("no managed app called %q", pos[0]))
		}
		*routeArg = pos[1]
		if err := setRule(a); err != nil {
			return fail(err)
		}
		if err := cfg.Save(configPath()); err != nil {
			return fail(err)
		}
		fmt.Printf("Saved: %s -> %s. A running engine applies it when you type \"switch %s %s\" in its window.\n", a.Name, routeName(a.Route, cfg), a.Name, pos[1])
	default:
		fmt.Fprintf(os.Stderr, "unknown app command %q (list, add, remove, route)\n", args[0])
		return 2
	}
	return 0
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// ---- splitlink engine ----

func cmdEngine(args []string) int {
	flags, _ := splitArgs(args, map[string]bool{"for": true})
	fs := flag.NewFlagSet("engine", flag.ContinueOnError)
	verbose := fs.Bool("verbose", false, "log every connection")
	redir := fs.Bool("redirect", false, "send the apps' traffic to their ports (needs administrator rights)")
	dur := fs.Duration("for", 0, "stop after this long")
	if err := fs.Parse(flags); err != nil {
		return 2
	}
	if *redir && !needAdmin("Redirecting apps") {
		return 1
	}
	cfg := loadConfig()
	if len(cfg.Apps) == 0 {
		fmt.Fprintln(os.Stderr, "No managed apps. Add one with: splitlink app add <name> <program.exe or full path>")
		return 1
	}
	adapters, err := netinfo.List()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	rememberNetworks(cfg, adapters)

	logf := func(f string, a ...any) {
		fmt.Printf("[%s] %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(f, a...))
	}
	eng := engine.New()
	eng.Logf, eng.Verbose = logf, *verbose
	eng.OnEvent = func(ev engine.Event) { logf("%s", ev.Text) }
	eng.NetworkName = func(guid, alias string) string {
		if n := cfg.Nickname(guid); n != "" {
			return n
		}
		if n, ok := cfg.Networks[strings.ToUpper(guid)]; ok && alias == guid && n.LastAlias != "" {
			return n.LastAlias
		}
		return alias
	}
	eng.RefreshIPv6Internet()
	eng.SetAdapters(adapters)
	for _, k := range cfg.AppKeys() {
		a := cfg.Apps[k]
		r, err := engine.ParseRoute(a.Route)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %s: %v\n", a.Name, err)
			eng.Close()
			return 1
		}
		d, _ := engine.ParseOnDrop(a.OnNetworkDown)
		if err := eng.Add(engine.App{ID: k, Name: a.Name, Port: a.Port, Route: r, OnDrop: d}); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			eng.Close()
			return 1
		}
	}
	defer eng.Close()
	stopRedirect := func() {}
	if *redir {
		stop, err := startRedirect(cfg, logf)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		stopRedirect = stop
		fmt.Println("An app that is already running keeps its open connections as they are; restart it to move everything.")
	}
	printApps(eng)
	fmt.Println("Only programs on this PC can use these ports (127.0.0.1). Each app keeps its port on every route.")
	fmt.Println(`Type "switch <app>[,<app>...] <network|default|block>", "ondown <app> block|fallback", "status" or "quit".`)
	if *dur > 0 {
		fmt.Printf("Stopping automatically in %s.\n", *dur)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go eng.Run(ctx, 2*time.Second)

	lines := make(chan string)
	go func() {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)
	var deadline <-chan time.Time
	if *dur > 0 {
		deadline = time.After(*dur)
	}
	started := time.Now()
loop:
	for {
		select {
		case <-sig:
			fmt.Println("\nReceived interrupt.")
			break loop
		case <-deadline:
			fmt.Println("Time is up.")
			break loop
		case line, ok := <-lines:
			if !ok {
				lines = nil // stdin closed: keep running until a signal or --for
				continue
			}
			if consoleCommand(eng, line) {
				break loop
			}
		}
	}
	apps := eng.Apps()
	stopRedirect() // before the ports close, so no app is sent to a closed port
	eng.Close()
	fmt.Printf("Stopped after %s. Totals:\n", time.Since(started).Round(time.Second))
	for _, s := range apps {
		st := s.Stats
		fmt.Printf("  %s: %d TCP connections (%d failed), %s down / %s up; %d UDP sessions, %s down / %s up\n",
			s.Name, st.TCPTotal.Load(), st.TCPFailed.Load(),
			bytesHuman(float64(st.TCPDown.Load())), bytesHuman(float64(st.TCPUp.Load())),
			st.UDPTotal.Load(), bytesHuman(float64(st.UDPDown.Load())), bytesHuman(float64(st.UDPUp.Load())))
	}
	return 0
}

func printApps(eng *engine.Engine) {
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "APP\tPORT\tTRAFFIC GOES TO\tOPEN TCP/UDP\tTCP DOWN/UP\tUDP DOWN/UP")
	for _, s := range eng.Apps() {
		// Kept apart: a call is UDP, and one that receives nothing must
		// not hide behind the app's TCP traffic.
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d/%d\t%s/%s\t%s/%s\n", s.Name, s.Addr, s.Effective, s.TCP, s.UDP,
			bytesHuman(float64(s.Stats.TCPDown.Load())), bytesHuman(float64(s.Stats.TCPUp.Load())),
			bytesHuman(float64(s.Stats.UDPDown.Load())), bytesHuman(float64(s.Stats.UDPUp.Load())))
	}
	tw.Flush()
}

// consoleCommand runs one typed command; true means quit.
func consoleCommand(eng *engine.Engine, line string) bool {
	f := fields(line)
	if len(f) > 3 && (strings.EqualFold(f[0], "switch") || strings.EqualFold(f[0], "move") || strings.EqualFold(f[0], "ondown")) {
		// switch Curl Test WiFi: the last word is the route, the rest the app.
		f = []string{f[0], strings.Join(f[1:len(f)-1], " "), f[len(f)-1]}
	}
	if len(f) == 0 {
		return false
	}
	cfg := loadConfig()
	switch strings.ToLower(f[0]) {
	case "quit", "exit", "q":
		return true
	case "status", "s":
		printApps(eng)
	case "help", "?":
		fmt.Println(`switch <app>[,<app>...] <network|default|block>   move apps now (their connections reconnect);`)
		fmt.Println(`                                                 quote names with spaces: switch "My App" "Wi-Fi 2"`)
		fmt.Println(`ondown <app> block|fallback                      what happens when the app's network drops`)
		fmt.Println(`status                                           where each app's traffic goes now`)
		fmt.Println(`quit                                             stop the engine`)
	case "switch", "move":
		if len(f) != 3 {
			fmt.Println("usage: switch <app>[,<app>...] <network|default|block>")
			return false
		}
		adapters, _ := netinfo.List()
		to, err := resolveRoute(f[2], adapters, cfg)
		if err != nil {
			fmt.Println("error:", err)
			return false
		}
		for _, name := range strings.Split(f[1], ",") {
			key := config.AppKey(name)
			if _, ok := cfg.Apps[key]; !ok {
				fmt.Printf("error: no managed app called %q\n", name)
				continue
			}
			res, err := eng.Switch(key, to)
			switch {
			case errors.Is(err, engine.ErrNetworkDown):
				fmt.Printf("WARNING: %v\n", err)
			case err != nil:
				fmt.Println("error:", err)
			case res.Unchanged:
				fmt.Printf("%s is already on %s.\n", cfg.Apps[key].Name, res.Effective)
			default:
				if err := saveRule(key, func(a *config.App) { a.Route = to.String() }); err != nil {
					fmt.Printf("%s moved to %s, but the rule could not be saved: %v\n", cfg.Apps[key].Name, res.Effective, err)
				} else {
					fmt.Printf("%s -> %s (rule saved).\n", cfg.Apps[key].Name, res.Effective)
				}
			}
		}
	case "ondown":
		if len(f) != 3 {
			fmt.Println("usage: ondown <app> block|fallback")
			return false
		}
		key := config.AppKey(f[1])
		d, err := engine.ParseOnDrop(f[2])
		if err == nil {
			err = eng.SetOnDrop(key, d)
		}
		if err == nil {
			err = saveRule(key, func(a *config.App) { a.OnNetworkDown = d.String() })
		}
		if err != nil {
			fmt.Println("error:", err)
		} else {
			fmt.Printf("If its network drops, %s will %s (rule saved).\n", f[1], map[engine.OnDrop]string{engine.DropBlock: "be blocked until it returns", engine.DropFallback: "use the default network meanwhile"}[d])
		}
	default:
		fmt.Printf("unknown command %q; type help\n", f[0])
	}
	return false
}
