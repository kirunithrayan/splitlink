package main

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"strings"

	"splitlink/internal/api"
	"splitlink/internal/config"
	"splitlink/internal/protect"
	"splitlink/internal/rules"
)

// ---- splitlink protect ----

func cmdProtect(args []string) int {
	if len(args) == 0 {
		args = []string{"list"}
	}
	if args[0] != "list" && len(args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: splitlink protect [list] | add <game.exe or full path> | remove <game.exe> | check <program.exe or full path>")
		return 2
	}
	switch args[0] {
	case "list":
		cfg, _, err := loadRules()
		if err != nil {
			return failed(err)
		}
		show := func(what string, list []string) {
			if len(list) > 0 {
				fmt.Printf("%s (%d):\n  %s\n", what, len(list), strings.Join(list, "\n  "))
			}
		}
		show("Protected by SplitLink's own list", protect.Shipped().With(nil, cfg.Protected.Remove).Programs)
		show("Protected by you", cfg.Protected.Add)
		show("Taken off the list by you", cfg.Protected.Remove)
		fmt.Println("Any program with files of a known anti-cheat near it is protected too.")
		fmt.Println(detectionNote)
	case "add":
		r, err := request(api.Request{Cmd: api.CmdProtect, Program: args[1]})
		if err != nil {
			return failed(err)
		}
		if r.Unchanged {
			fmt.Printf("%s is already on the protected list.\n", args[1])
			return 0
		}
		fmt.Printf("Protected: %s. SplitLink never redirects it; it only follows the default network. %s\n", args[1], liveNote())
		for _, name := range r.Affected {
			fmt.Printf("The rule of %s is not used any more. If it is running, restart it.\n", name)
		}
		printNotes(r)
	case "remove", "rm":
		r, err := request(api.Request{Cmd: api.CmdUnprotect, Program: args[1]})
		if err != nil {
			return failed(err)
		}
		fmt.Printf("Taken off the protected list: %s. %s\n", args[1], liveNote())
		if r.Shipped {
			fmt.Println("WARNING: SplitLink lists it because it is known to use an anti-cheat. Redirecting it could get you banned.")
			fmt.Printf("To protect it again: splitlink protect add %s\n", args[1])
		}
		fmt.Println("If anti-cheat files are found near a program, it stays protected whatever this list says.")
		printNotes(r)
	case "check":
		if err := config.CheckMatch(args[1]); err != nil {
			return failed(err)
		}
		cfg, _, err := loadRules()
		if err != nil {
			return failed(err)
		}
		why, located := rules.ProtectedList(protect.Shipped(), cfg).App(args[1])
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

var userFolder = regexp.MustCompile(`(?i)"name": "([^"]*)",\s*"match": "[a-z]:\\\\users\\\\([^\\*?"]+)\\\\`)

func cmdRules(args []string) int {
	if len(args) == 0 {
		args = []string{"check"}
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
		r, err := request(api.Request{Cmd: api.CmdCheckRules})
		if err != nil {
			return failed(err)
		}
		fmt.Printf("%s is fine: %d managed app(s).\n", r.RulesFile, r.Count)
		fmt.Println("You can edit it in any text editor. A running SplitLink uses your changes about a second after you save,")
		fmt.Println("and keeps the old rules if there is a mistake in it.")
	case "export":
		if len(pos) != 1 {
			fmt.Fprintln(os.Stderr, "usage: splitlink rules export <file.json> [--force]")
			return 2
		}
		r, err := request(api.Request{Cmd: api.CmdExport})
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
			_, err = f.WriteString(r.Rules)
			err = errors.Join(err, f.Close())
		}
		if err != nil {
			return failed(err)
		}
		fmt.Printf("Wrote %d rule(s) and the programs you protected to %s.\n", r.Count, pos[0])
		fmt.Println("Names you took off the protected list are never in it; that has to be done on each PC.")
		for _, m := range userFolder.FindAllStringSubmatch(r.Rules, -1) {
			fmt.Printf("note: the path of %s has your Windows user name (%s) in it. For another PC, write * there instead.\n", m[1], m[2])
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
		r, err := request(api.Request{Cmd: api.CmdImport, Rules: string(data), Networks: networks, Replace: *replace})
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: nothing was imported from %s:\n  %s\n", pos[0], strings.ReplaceAll(err.Error(), "\n", "\n  "))
			if strings.Contains(err.Error(), "no network called") {
				fmt.Fprintln(os.Stderr, `If a network has another name here, add: --map "name in the file=name here"`)
			}
			return 1
		}
		for name, why := range r.Imported.Refused {
			fmt.Printf("NOT imported: %s is protected (%s). It only follows the default network.\n", name, why)
		}
		if r.Unchanged {
			fmt.Println("Nothing to change: these rules are already in use.")
			return 0
		}
		for _, l := range []struct {
			what  string
			names []string
		}{{"Added", r.Imported.Added}, {"Changed", r.Imported.Changed}, {"Removed", r.Imported.Removed},
			{"Unchanged", r.Imported.Same}, {"Protected", r.Imported.Protected}} {
			if len(l.names) > 0 {
				fmt.Printf("%s: %s\n", l.what, strings.Join(l.names, ", "))
			}
		}
		fmt.Println(liveNote())
		printNotes(r)
	default:
		fmt.Fprintf(os.Stderr, "unknown rules command %q (check, export, import)\n", args[0])
		return 2
	}
	return 0
}
