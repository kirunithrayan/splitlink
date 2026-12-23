package main

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"splitlink/internal/config"
	"splitlink/internal/engine"
	"splitlink/internal/protect"
	"splitlink/internal/rules"
)

// ---- splitlink protect ----

func cmdProtect(args []string) int {
	if len(args) == 0 {
		args = []string{"list"}
	}
	cfg, _, err := loadRules()
	if err != nil {
		return failed(err)
	}
	shipped := protect.Shipped()
	if args[0] != "list" && len(args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: splitlink protect [list] | add <game.exe or full path> | remove <game.exe> | check <program.exe or full path>")
		return 2
	}
	switch args[0] {
	case "list":
		show := func(what string, list []string) {
			if len(list) > 0 {
				fmt.Printf("%s (%d):\n  %s\n", what, len(list), strings.Join(list, "\n  "))
			}
		}
		show("Protected by SplitLink's own list", shipped.With(nil, cfg.Protected.Remove).Programs)
		show("Protected by you", cfg.Protected.Add)
		show("Taken off the list by you", cfg.Protected.Remove)
		fmt.Println("Any program with files of a known anti-cheat near it is protected too.")
		fmt.Println(detectionNote)
	case "add":
		added, err := rules.Protect(shipped, cfg, args[1])
		if err != nil {
			return failed(err)
		}
		if !added {
			fmt.Printf("%s is already on the protected list.\n", args[1])
			return 0
		}
		if err := cfg.Save(configPath()); err != nil {
			return failed(err)
		}
		fmt.Printf("Protected: %s. SplitLink never redirects it; it only follows the default network. %s\n", args[1], liveNote)
		list := rules.ProtectedList(shipped, cfg)
		for _, k := range cfg.AppKeys() {
			if why, _ := list.App(cfg.Apps[k].Match); why != "" {
				fmt.Printf("The rule of %s is not used any more. If it is running, restart it.\n", cfg.Apps[k].Name)
			}
		}
	case "remove", "rm":
		ours, err := rules.Unprotect(shipped, cfg, args[1])
		if err != nil {
			return failed(err)
		}
		if err := cfg.Save(configPath()); err != nil {
			return failed(err)
		}
		fmt.Printf("Taken off the protected list: %s. %s\n", args[1], liveNote)
		if ours {
			fmt.Println("WARNING: SplitLink lists it because it is known to use an anti-cheat. Redirecting it could get you banned.")
			fmt.Printf("To protect it again: splitlink protect add %s\n", args[1])
		}
		fmt.Println("If anti-cheat files are found near a program, it stays protected whatever this list says.")
	case "check":
		if err := config.CheckMatch(args[1]); err != nil {
			return failed(err)
		}
		why, located := rules.ProtectedList(shipped, cfg).App(args[1])
		switch {
		case why != "":
			fmt.Printf("%s is protected: %s.\n", args[1], why)
		case located:
			fmt.Printf("%s is not protected: it is not on the list and no known anti-cheat files are near it.\n", args[1])
		default:
			fmt.Printf("%s is not on the list. It was not found on disk or running, so its folder could not be checked; give the full path.\n", args[1])
		}
		fmt.Println(detectionNote)
	default:
		fmt.Fprintf(os.Stderr, "unknown protect command %q (list, add, remove, check)\n", args[0])
		return 2
	}
	return 0
}

// ---- splitlink rules ----

var userFolder = regexp.MustCompile(`(?i)^[a-z]:\\users\\([^\\*?]+)\\`)

func cmdRules(args []string) int {
	if len(args) == 0 {
		args = []string{"check"}
	}
	cfg, adapters, err := loadRules()
	if err != nil {
		return failed(err)
	}
	flags, pos := splitArgs(args[1:], map[string]bool{"map": true})
	fset := flag.NewFlagSet("rules", flag.ContinueOnError)
	replace := fset.Bool("replace", false, "also remove the managed apps the file does not have")
	force := fset.Bool("force", false, "write over an existing file")
	networks := map[string]string{}
	fset.Func("map", `"name in the file=name here"`, func(s string) error {
		from, to, ok := strings.Cut(s, "=")
		if !ok || strings.TrimSpace(from) == "" || strings.TrimSpace(to) == "" {
			return errors.New(`write it as "name in the file=name here"`)
		}
		networks[strings.TrimSpace(from)] = strings.TrimSpace(to)
		return nil
	})
	if err := fset.Parse(flags); err != nil {
		return 2
	}

	switch args[0] {
	case "check":
		fmt.Printf("%s is fine: %d managed app(s).\n", configPath(), len(cfg.Apps))
		fmt.Println("You can edit it in any text editor. A running engine uses your changes about a second after you save,")
		fmt.Println("and keeps the old rules if there is a mistake in it.")
	case "export":
		if len(pos) != 1 {
			fmt.Fprintln(os.Stderr, "usage: splitlink rules export <file.json> [--force]")
			return 2
		}
		b, err := rules.Export(cfg)
		if err != nil {
			return failed(err)
		}
		how := os.O_WRONLY | os.O_CREATE | os.O_EXCL
		if *force {
			how = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
		}
		f, err := os.OpenFile(pos[0], how, 0o644)
		if errors.Is(err, fs.ErrExist) {
			return failed(fmt.Errorf("%s already exists; add --force to write over it", pos[0]))
		}
		if err == nil {
			_, err = f.Write(b)
			err = errors.Join(err, f.Close())
		}
		if err != nil {
			return failed(err)
		}
		fmt.Printf("Wrote %d rule(s) and %d program(s) you protected to %s.\n", len(cfg.Apps), len(cfg.Protected.Add), pos[0])
		if len(cfg.Protected.Remove) > 0 {
			fmt.Println("Names you took off the protected list are not in it; that has to be done on each PC.")
		}
		for _, k := range cfg.AppKeys() {
			if m := userFolder.FindStringSubmatch(cfg.Apps[k].Match); m != nil {
				fmt.Printf("note: the path of %s has your Windows user name (%s) in it. For another PC, write * there instead.\n", cfg.Apps[k].Name, m[1])
			}
		}
	case "import":
		if len(pos) != 1 {
			fmt.Fprintln(os.Stderr, `usage: splitlink rules import <file.json> [--replace] [--map "name in the file=name here"]...`)
			return 2
		}
		data, err := os.ReadFile(pos[0])
		if err != nil {
			return failed(err)
		}
		out, rep, err := rules.Import(cfg, protect.Shipped(), data, rules.ImportOptions{
			Adapters: adapters, Networks: networks, Replace: *replace, Free: engine.PortFree})
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: nothing was imported from %s:\n  %s\n", pos[0], strings.ReplaceAll(err.Error(), "\n", "\n  "))
			if strings.Contains(err.Error(), "no network called") {
				fmt.Fprintln(os.Stderr, `If a network has another name here, add: --map "name in the file=name here"`)
			}
			return 1
		}
		for name, why := range rep.Refused {
			fmt.Printf("NOT imported: %s is protected (%s). It only follows the default network.\n", name, why)
		}
		if len(rep.Added)+len(rep.Changed)+len(rep.Removed)+len(rep.Protected) == 0 {
			fmt.Println("Nothing to change: these rules are already in use.")
			return 0
		}
		backup := filepath.Join(homeDir(), "config-before-import.json")
		if err := cfg.Save(backup); err != nil {
			return failed(err)
		}
		if err := out.Save(configPath()); err != nil {
			return failed(err)
		}
		for _, l := range []struct {
			what  string
			names []string
		}{{"Added", rep.Added}, {"Changed", rep.Changed}, {"Removed", rep.Removed}, {"Unchanged", rep.Same}, {"Protected", rep.Protected}} {
			if len(l.names) > 0 {
				fmt.Printf("%s: %s\n", l.what, strings.Join(l.names, ", "))
			}
		}
		fmt.Println(liveNote, "Your earlier rules are in", backup)
	default:
		fmt.Fprintf(os.Stderr, "unknown rules command %q (check, export, import)\n", args[0])
		return 2
	}
	return 0
}
