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

	"splitlink/internal/engine"
	"splitlink/internal/firewall"
	"splitlink/internal/netinfo"
	"splitlink/internal/rules"
)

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
	if refuseNextToService("engine", `splitlink switch <app> <network>`) || *redir && !needAdmin("Redirecting apps") {
		return 1
	}
	logf := func(f string, a ...any) {
		fmt.Printf("[%s] %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(f, a...))
	}
	adapters, err := netinfo.List()
	if err != nil {
		return failed(err)
	}
	eng := engine.New()
	eng.Logf, eng.Verbose = logf, *verbose
	eng.OnEvent = func(ev engine.Event) { logf("%s", ev.Text) }
	eng.RefreshIPv6Internet()
	eng.SetAdapters(adapters)
	run := rules.NewRunner(configPath(), eng)
	run.Logf = logf
	if *redir {
		if g, err := firewall.Open(); err != nil {
			logf("WARNING: managed apps cannot be blocked while the redirector restarts, so they can use the default network for those seconds: %v", err)
		} else {
			defer g.Close()
			run.Guard = g
		}
		run.OpenRedirector = func() (rules.Redirector, error) {
			r, err := openRedirector(logf)
			if err != nil {
				return nil, err
			}
			return r, nil
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := run.Start(ctx); err != nil {
		return failed(err)
	}
	if len(run.Config().Apps) == 0 {
		fmt.Println("No managed apps yet. Add one from another window: splitlink app add <name> <program.exe or full path>")
	} else if *redir {
		fmt.Println("An app that is already running keeps its open connections as they are; restart it to move everything.")
	}
	printApps(run)
	fmt.Println("Only programs on this PC can use these ports (127.0.0.1). Each app keeps its port on every route.")
	fmt.Println(`Type "switch <app>[,<app>...] <network|default|block>", "ondown <app> block|fallback", "status" or "quit".`)
	if *dur > 0 {
		fmt.Printf("Stopping automatically in %s.\n", *dur)
	}

	fmt.Println("Rules you change from another window or in", configPath(), "are used right away.")
	go run.Run(ctx)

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
			if consoleCommand(run, line) {
				break loop
			}
		}
	}
	apps := eng.Apps()
	cancel()
	stopErr := run.Stop()
	if stopErr != nil {
		fmt.Fprintln(os.Stderr, "error: stopping the redirector:", stopErr)
		fmt.Fprintln(os.Stderr, "Run `splitlink restore` as administrator to try again.")
	} else if *redir {
		logf("redirector stopped; managed apps use the default network again")
	}
	fmt.Printf("Stopped after %s. Totals:\n", time.Since(started).Round(time.Second))
	for _, s := range apps {
		st := s.Stats
		fmt.Printf("  %s: %d TCP connections (%d failed), %s down / %s up; %d UDP sessions, %s down / %s up\n",
			s.Name, st.TCPTotal.Load(), st.TCPFailed.Load(),
			bytesHuman(float64(st.TCPDown.Load())), bytesHuman(float64(st.TCPUp.Load())),
			st.UDPTotal.Load(), bytesHuman(float64(st.UDPDown.Load())), bytesHuman(float64(st.UDPUp.Load())))
	}
	if stopErr != nil {
		return 1
	}
	return 0
}

func printApps(run *rules.Runner) {
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "APP\tPORT\tTRAFFIC GOES TO\tOPEN TCP/UDP\tTCP DOWN/UP\tUDP DOWN/UP")
	for _, s := range run.Engine.Apps() {
		// Kept apart: a call is UDP, and one that receives nothing must
		// not hide behind the app's TCP traffic.
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d/%d\t%s/%s\t%s/%s\n", s.Name, s.Addr, s.Effective, s.TCP, s.UDP,
			bytesHuman(float64(s.Stats.TCPDown.Load())), bytesHuman(float64(s.Stats.TCPUp.Load())),
			bytesHuman(float64(s.Stats.UDPDown.Load())), bytesHuman(float64(s.Stats.UDPUp.Load())))
	}
	missing := run.Missing()
	protected := run.Protected()
	for _, k := range run.Config().AppKeys() {
		if protected[k] != "" {
			fmt.Fprintf(tw, "%s\t-\tdefault network (protected)\t-\t-\t-\n", run.Config().Apps[k].Name)
		}
	}
	tw.Flush()
	for _, k := range run.Config().AppKeys() {
		if missing[k] && run.OpenRedirector != nil {
			fmt.Printf("%s is not redirected yet: %s was not found. It uses the default network until SplitLink sees it running.\n", run.Config().Apps[k].Name, run.Config().Apps[k].Match)
		}
	}
}

// consoleCommand runs one typed command; true means quit.
func consoleCommand(run *rules.Runner, line string) bool {
	f := fields(line)
	if len(f) > 3 && (strings.EqualFold(f[0], "switch") || strings.EqualFold(f[0], "move") || strings.EqualFold(f[0], "ondown")) {
		// switch Curl Test WiFi: the last word is the route, the rest the app.
		f = []string{f[0], strings.Join(f[1:len(f)-1], " "), f[len(f)-1]}
	}
	if len(f) == 0 {
		return false
	}
	switch strings.ToLower(f[0]) {
	case "quit", "exit", "q":
		return true
	case "status", "s":
		printApps(run)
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
		to, err := rules.ResolveRoute(f[2], adapters, run.Config())
		if err != nil {
			fmt.Println("error:", err)
			return false
		}
		for _, name := range strings.Split(f[1], ",") {
			res, err := run.Switch(name, to)
			switch {
			case errors.Is(err, engine.ErrNetworkDown):
				fmt.Printf("WARNING: %v\n", err)
			case errors.Is(err, rules.ErrNotSaved):
				fmt.Printf("%s -> %s, but only until the engine stops: %v\n", name, res.Effective, err)
			case err != nil:
				fmt.Println("error:", err)
			case res.Unchanged:
				fmt.Printf("%s is already on %s.\n", name, res.Effective)
			default:
				fmt.Printf("%s -> %s (rule saved).\n", name, res.Effective)
			}
		}
	case "ondown":
		if len(f) != 3 {
			fmt.Println("usage: ondown <app> block|fallback")
			return false
		}
		d, err := engine.ParseOnDrop(f[2])
		if err == nil {
			err = run.SetOnDrop(f[1], d)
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
