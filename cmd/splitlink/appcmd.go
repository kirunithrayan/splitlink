package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"splitlink/internal/api"
	"splitlink/internal/protect"
	"splitlink/internal/rules"
)

// ---- splitlink app ----

func cmdApp(args []string) int {
	if len(args) == 0 {
		args = []string{"list"}
	}
	flags, pos := splitArgs(args[1:], map[string]bool{"route": true, "on-down": true})
	fs := flag.NewFlagSet("app", flag.ContinueOnError)
	route := fs.String("route", "", "default, block or a network")
	onDown := fs.String("on-down", "", "block or fallback")
	if err := fs.Parse(flags); err != nil {
		return 2
	}
	switch args[0] {
	case "list", "ls":
		apps, err := savedApps()
		if err != nil {
			return failed(err)
		}
		if len(apps) == 0 {
			fmt.Println("No managed apps. Add one with: splitlink app add <name> <program.exe or full path>")
			return 0
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "APP\tPROGRAM\tPORT\tROUTE\tIF ITS NETWORK DROPS")
		for _, a := range apps {
			if a.Protected != "" {
				fmt.Fprintf(tw, "%s\t%s\t-\tdefault network\tPROTECTED: %s\n", a.Name, a.Program, a.Protected)
				continue
			}
			fmt.Fprintf(tw, "%s\t%s\t127.0.0.1:%d\t%s\t%s\n", a.Name, a.Program, a.Port, a.RouteName, a.OnDrop)
		}
		tw.Flush()
	case "add":
		if len(pos) != 2 {
			fmt.Fprintln(os.Stderr, "usage: splitlink app add <name> <program.exe or full path> [--route <network|default|block>] [--on-down block|fallback]")
			return 2
		}
		r, err := request(api.Request{Cmd: api.CmdAddApp, App: pos[0], Program: pos[1], Route: *route, OnDrop: *onDown})
		if err != nil {
			return failed(err)
		}
		a := r.App
		fmt.Printf("Added %s (%s) on port 127.0.0.1:%d, route %s.\n", a.Name, a.Program, a.Port, a.RouteName)
		if !strings.EqualFold(a.Program, strings.TrimSpace(pos[1])) {
			fmt.Println("Updates put it in a new folder, so its rule covers every version.")
		}
		fmt.Println("The port is the app's for good; switching its network later never changes it.")
		fmt.Println(liveNote(), addNote())
		switch {
		case r.Missing && !filepath.IsAbs(a.Program):
			fmt.Printf("%s was not found on disk or running. It uses the default network until SplitLink sees it running and has looked for an anti-cheat in its folder. Its full path works at once.\n", a.Program)
		case r.Missing:
			fmt.Printf("note: there is no such file now: %s. The rule is used once there is.\n", a.Program)
		case !filepath.IsAbs(a.Program):
			fmt.Printf("Found: %s. A copy somewhere else is added when SplitLink sees it running.\n", strings.Join(r.Found, ", "))
		}
		printNotes(r)
		fmt.Println(detectionNote)
	case "remove", "rm":
		if len(pos) != 1 {
			fmt.Fprintln(os.Stderr, "usage: splitlink app remove <name>")
			return 2
		}
		r, err := request(api.Request{Cmd: api.CmdRemoveApp, App: pos[0]})
		if err != nil {
			return failed(err)
		}
		fmt.Printf("Removed %s. %s %s\n", r.App.Name, liveNote(), addNote())
		printNotes(r)
	case "route":
		if len(pos) != 2 {
			fmt.Fprintln(os.Stderr, "usage: splitlink app route <name> <network|default|block> [--on-down block|fallback]")
			return 2
		}
		if *onDown != "" {
			if _, err := request(api.Request{Cmd: api.CmdOnDrop, App: pos[0], OnDrop: *onDown}); err != nil {
				return failed(err)
			}
		}
		return switchApps([]string{pos[0]}, pos[1], false)
	default:
		fmt.Fprintf(os.Stderr, "unknown app command %q (list, add, remove, route)\n", args[0])
		return 2
	}
	return 0
}

// savedApps lists the managed apps as they are saved.
func savedApps() ([]api.App, error) {
	if withService() {
		r, err := request(api.Request{Cmd: api.CmdStatus})
		if err != nil {
			return nil, err
		}
		return r.Status.Apps, nil
	}
	cfg, _, err := loadRules()
	if err != nil {
		return nil, err
	}
	var out []api.App
	list := rules.ProtectedList(protect.Shipped(), cfg)
	for _, k := range cfg.AppKeys() {
		a := rules.AppInfo(cfg.Apps[k], cfg)
		a.Protected = list.Check(cfg.Apps[k].Match, cfg.Apps[k].FoundAt).Reason
		out = append(out, *a)
	}
	return out, nil
}

// ---- splitlink switch ----

func cmdSwitch(args []string) int {
	temporary := len(args) > 0 && args[0] == "--temporary"
	if temporary {
		args = args[1:]
	}
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, `usage: splitlink switch [--temporary] <app>[,<app>...] <network|default|block>`)
		return 2
	}
	return switchApps(strings.Split(strings.Join(args[:len(args)-1], " "), ","), args[len(args)-1], temporary)
}

func switchApps(apps []string, route string, temporary bool) int {
	for i := range apps {
		apps[i] = strings.TrimSpace(apps[i])
	}
	r, err := request(api.Request{Cmd: api.CmdSwitch, Apps: apps, Route: route, Temporary: temporary})
	if err != nil {
		return failed(err)
	}
	code := 0
	for _, m := range r.Moves {
		switch {
		case m.Error != nil && m.Now != "": // moved, but not saved
			fmt.Printf("%s -> %s, but only until SplitLink stops: %s\n", m.App, m.Now, m.Error.Text)
			code = 1
		case m.Error != nil:
			fmt.Fprintf(os.Stderr, "error: %s\n", m.Error.Text)
			code = 1
		case m.Unchanged:
			fmt.Printf("%s is already on %s.\n", m.App, m.Now)
		case m.Now != "" && temporary:
			fmt.Printf("%s -> %s until it is closed (the saved rule stays). %d connections reconnect, %d calls or streams moved.\n", m.App, m.Now, m.TCP, m.UDP)
		case m.Now != "":
			fmt.Printf("%s -> %s (rule saved). %d connections reconnect, %d calls or streams moved.\n", m.App, m.Now, m.TCP, m.UDP)
		default:
			fmt.Printf("Saved: %s -> %s. ", m.App, route)
			if !withService() {
				fmt.Print(liveNote())
			}
			fmt.Println()
		}
	}
	printNotes(r)
	return code
}
