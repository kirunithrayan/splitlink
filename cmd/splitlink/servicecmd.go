package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"splitlink/internal/api"
	"splitlink/internal/brand"
	"splitlink/internal/netmgr"
	"splitlink/internal/pipe"
	"splitlink/internal/redirect"
	"splitlink/internal/service"
	"splitlink/internal/setup"
	"splitlink/internal/winpolicy"
)

// ---- splitlink service ----

func cmdService(args []string) int {
	usage := func() int {
		fmt.Fprintln(os.Stderr, "usage: splitlink service install | uninstall [--delete-rules] | start | stop | status")
		return 2
	}
	if len(args) == 0 {
		return usage()
	}
	fs := flag.NewFlagSet("service", flag.ContinueOnError)
	deleteRules := fs.Bool("delete-rules", false, "with uninstall: delete the rules too")
	user := fs.String("user", "", "") // with run, which only Windows uses
	name := fs.String("instance", "", "")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		return usage()
	}
	i := instance()
	say := func(f string, a ...any) { fmt.Printf(f+"\n", a...) }
	switch args[0] {
	case "run":
		if *name != "" {
			var err error
			if i, err = service.NewInstance(*name); err != nil {
				return failed(err)
			}
		}
		if err := i.RunService(*user, brand.Version); err != nil {
			return failed(err)
		}
	case "install":
		if !needAdmin("Installing the service") {
			return 1
		}
		if !instance().Installed() && (redirectorLeftHere() || sessionLeftHere()) {
			return failed(errors.New("an earlier SplitLink did not stop properly. Run this first: splitlink restore"))
		}
		sid, who, err := service.SessionUser()
		if err != nil {
			return failed(err)
		}
		files, err := i.Self()
		if err != nil {
			return failed(err)
		}
		say("Installing the SplitLink service for %s. Only this Windows account can control it.", who)
		s := service.Setup{User: sid, Files: files, Logf: say,
			Rules:   filepath.Join(homeDir(), "config.json"),
			Changes: filepath.Join(homeDir(), winpolicy.ChangesFile)}
		if err := i.Install(s); err != nil {
			return failed(err)
		}
		say("The service runs and starts with Windows. You can close this window.")
		say("Your rules are now in %s", i.RulesFile())
		say("See what it does with: splitlink status")
	case "uninstall":
		if !needAdmin("Removing the service") {
			return 1
		}
		remover := filepath.Join(i.ProgramDir(), setup.Remover)
		if _, err := os.Stat(remover); err == nil {
			return failed(fmt.Errorf("SplitLink was installed with its setup. Remove it in Windows' Settings under Apps, Installed apps, or run: & \"%s\"", remover))
		}
		if err := i.Uninstall(*deleteRules, say); err != nil {
			return failed(err)
		}
		say("Your own network settings are back.")
	case "start", "stop":
		if !i.Installed() {
			return failed(errors.New("the service is not installed. Install it with: splitlink service install"))
		}
		if !needAdmin("Starting or stopping the service") {
			return 1
		}
		if err := i.Control(args[0] == "start"); err != nil {
			return failed(err)
		}
		if args[0] == "start" {
			say("The service runs.")
		} else {
			say("The service has stopped and put everything back. It starts again with Windows, or with: splitlink service start")
		}
	case "status":
		switch {
		case !i.Installed():
			say("The service is not installed.")
		case i.Running() == 0:
			say("The service is installed but not running.")
		default:
			say("The service is running (pid %d).", i.Running())
		}
	default:
		return usage()
	}
	return 0
}

// ---- splitlink start and stop ----

func cmdRouting(cmd string, args []string) int {
	if len(args) != 0 {
		fmt.Fprintf(os.Stderr, "usage: splitlink %s\n", cmd)
		return 2
	}
	r, err := request(api.Request{Cmd: cmd})
	if err != nil {
		return failed(err)
	}
	if cmd == api.CmdStop {
		fmt.Println("Stopped. Every app uses Windows' own settings again. It stays like this until: splitlink start")
	} else if r.Status.Problem != "" {
		return failed(errors.New(r.Status.Problem))
	} else {
		fmt.Println("Started. Your rules are in use.")
	}
	printNotes(r)
	return 0
}

// ---- splitlink default, with the service ----

func serviceDefault(args []string) int {
	q := api.Request{Cmd: api.CmdSetDefault}
	switch {
	case args[0] == "clear" && len(args) == 1:
		q.Cmd = api.CmdClearDefault
	case args[0] == "set" && len(args) == 2:
		q.Network = args[1]
	default:
		fmt.Fprintln(os.Stderr, "usage: splitlink default set <network> | splitlink default clear")
		return 2
	}
	r, err := request(q)
	if err != nil {
		return failed(err)
	}
	if q.Cmd == api.CmdClearDefault {
		fmt.Println("Windows chooses the default network again; its own settings are back.")
	} else {
		fmt.Printf("The default network is now %s, also after a restart. Undo with: splitlink default clear\n", r.Network.Name)
		fmt.Println("Every app without a rule and every protected game uses it for new connections.")
	}
	printNotes(r)
	printDefault(r.Status)
	return 0
}

// ---- splitlink status, with the service ----

func printDefault(s *api.Status) {
	or := func(n string) string {
		if n == "" {
			return "no route"
		}
		return n
	}
	how := "Windows chooses"
	if s.Default.Chosen != "" {
		how = "chosen by you: " + s.Default.Chosen
		if s.Default.Waiting {
			how += ", which is not connected now"
		}
	}
	fmt.Printf("Default network (%s): IPv4 %s, IPv6 %s\n", how, or(s.Default.IPv4), or(s.Default.IPv6))
}

func serviceStatus() int {
	r, err := request(api.Request{Cmd: api.CmdStatus})
	if errors.Is(err, pipe.ErrNotRunning) {
		fmt.Println("The SplitLink service is installed but not running: Windows' own settings apply.")
		if redirectorLeftHere() || sessionLeftHere() {
			fmt.Println("It did not stop properly. Starting it, or `splitlink restore`, puts things back.")
		}
		fmt.Println("Start it from an admin terminal with: splitlink service start")
		return 1
	}
	if err != nil {
		return failed(err)
	}
	s := r.Status
	fmt.Printf("SplitLink service %s, running since %s (pid %d).\n", s.Version, s.Since.Local().Format("2006-01-02 15:04:05"), s.PID)
	switch {
	case s.Paused:
		fmt.Println("Routing is stopped: every app uses Windows' own settings. Start it with: splitlink start")
	case s.Problem != "":
		fmt.Println("NOT ROUTING:", s.Problem)
	}
	if s.RulesMistake != "" {
		fmt.Println("The rules file has a mistake in it; the rules from before stay in use:", s.RulesMistake)
	}
	if s.Held {
		fmt.Println("The redirector is not running right now. Managed apps are blocked meanwhile, unless their rule lets them use the default network.")
	}
	if s.Unseen != "" {
		fmt.Printf("Managed apps are blocked on %s, the network Windows uses now, because the redirector does not see it. Apps whose rule allows the default network still work there.\n", s.Unseen)
	}
	printDefault(s)
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "\nNETWORK\tADAPTER\tSTATUS\tIPV4")
	for _, n := range s.Networks {
		st := "not connected"
		if n.Connected {
			st = "connected"
		}
		if n.Default {
			st += ", default"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", n.Name, n.Adapter, st, n.IPv4)
	}
	if len(s.Apps) == 0 {
		tw.Flush()
		fmt.Println("\nNo managed apps. Add one with: splitlink app add <name> <program.exe or full path>")
		return 0
	}
	fmt.Fprintln(tw, "\nAPP\tTRAFFIC GOES TO\tRULE\tIF ITS NETWORK DROPS\tOPEN TCP/UDP\tTCP DOWN/UP\tUDP DOWN/UP")
	for _, a := range s.Apps {
		rule := a.RouteName
		if a.Waiting {
			rule += " (when it connects)"
		}
		b := func(n int64) string { return bytesHuman(float64(n)) }
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d/%d\t%s/%s\t%s/%s\n", a.Name, whereNow(a, s), rule, a.OnDrop, a.TCP, a.UDP,
			b(a.TCPDown), b(a.TCPUp), b(a.UDPDown), b(a.UDPUp))
	}
	tw.Flush()
	return 0
}

// whereNow words where an app's traffic goes at this moment.
func whereNow(a api.App, s *api.Status) string {
	switch {
	case a.Protected != "":
		return "default network (protected)"
	case a.Now != "" && !s.Paused && a.NotFound:
		return "default network (program not found yet)"
	case a.Now != "" && !s.Paused:
		return a.Now
	case s.Paused || !s.Held:
		return "default network"
	case a.Route == "block":
		return "blocked by its rule"
	case a.Route == "default" || a.OnDrop == "fallback":
		return "default network"
	}
	return "blocked for the moment"
}

// ---- splitlink log ----

func cmdLog(args []string) int {
	fs := flag.NewFlagSet("log", flag.ContinueOnError)
	follow := fs.Bool("follow", false, "keep printing new events until Ctrl+C")
	all := fs.Bool("connections", false, "also show single refused or failed connections")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: splitlink log [--follow] [--connections]")
		return 2
	}
	if !withService() {
		return failed(errors.New("the service is not installed. Install it with: splitlink service install"))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	q := api.Request{Cmd: api.CmdEvents}
	for {
		r, err := instance().Call(ctx, q)
		if ctx.Err() != nil {
			return 0
		}
		if err != nil {
			return failed(err)
		}
		for _, ev := range r.Events {
			q.After = ev.Seq
			if ev.Kind == "connection" && !*all {
				continue
			}
			kind := ""
			if ev.Kind == "warning" || ev.Kind == "error" || ev.Kind == "protected" {
				kind = strings.ToUpper(ev.Kind) + ": "
			}
			fmt.Printf("%s %s%s\n", ev.Time.Local().Format("2006-01-02 15:04:05"), kind, ev.Text)
		}
		if !*follow {
			return 0
		}
		q.WaitMs = 25000
	}
}

// What a SplitLink that did not stop properly left for restore.
func redirectorLeftHere() bool { return redirect.Leftover(redirectDir()) }
func sessionLeftHere() bool {
	left, err := netmgr.ReadSession(stateDir())
	return err == nil && left != nil && !netmgr.LockBusy(stateDir())
}
