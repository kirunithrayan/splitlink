package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"splitlink/internal/api"
	"splitlink/internal/config"
	"splitlink/internal/engine"
	"splitlink/internal/netinfo"
	"splitlink/internal/pipe"
	"splitlink/internal/protect"
	"splitlink/internal/rules"
	"splitlink/internal/service"
)

// Commands that read or change the rules are carried out by the service if
// it is installed, and otherwise on the rules file next to this program.
// Both use the same code, rules.Editor.

// instance is the installation this command talks to. Tests have their own.
var instance = sync.OnceValue(func() service.Instance {
	name := os.Getenv("SPLITLINK_INSTANCE")
	if name == "" {
		return service.Main
	}
	i, err := service.NewInstance(name)
	if err != nil {
		os.Exit(failed(err))
	}
	return i
})

// withService reports whether the service is installed and meant. A folder
// given with SPLITLINK_HOME is always used without it.
var withService = sync.OnceValue(func() bool {
	return os.Getenv("SPLITLINK_HOME") == "" && instance().Installed()
})

func request(q api.Request) (*api.Response, error) {
	if withService() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		return instance().Call(ctx, q)
	}
	if err := q.Validate(); err != nil {
		return nil, err
	}
	if !rules.Edits(q.Cmd) {
		return nil, errors.New("this needs the SplitLink service. Install it with: splitlink service install")
	}
	adapters, err := netinfo.List()
	if err != nil {
		return nil, err
	}
	e := rules.Editor{Shipped: protect.Shipped(), Adapters: adapters, Free: engine.PortFree}
	var out *api.Response
	if rules.Reads(q.Cmd) {
		cfg, _, err := loadRules()
		if err != nil {
			return nil, err
		}
		if out, err = e.Do(cfg, q); err == nil {
			out.RulesFile = configPath()
		}
		return out, err
	}
	_, err = rules.EditFile(configPath(), adapters, func(cfg *config.Config) (err error) {
		out, err = rules.DoWithBackup(e, cfg, q, configPath())
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// loadRules reads and checks the rules for commands that show them. A file
// with a mistake is an error, never something to write over.
func loadRules() (*config.Config, []netinfo.Adapter, error) {
	adapters, err := netinfo.List()
	if err != nil {
		return nil, nil, err
	}
	cfg, changed, err := rules.Load(configPath(), adapters, engine.PortFree)
	if err != nil {
		return nil, nil, err
	}
	if (rules.Remember(cfg, adapters) || changed) && !withService() { // the service looks after its own file
		if err := cfg.Save(configPath()); err != nil {
			return nil, nil, err
		}
	}
	return cfg, adapters, nil
}

func failed(err error) int {
	fmt.Fprintln(os.Stderr, "error:", err)
	if errors.Is(err, pipe.ErrNotRunning) {
		fmt.Fprintln(os.Stderr, "Start it from an admin terminal with: splitlink service start")
	}
	return 1
}

// liveNote ends every command that changes the rules.
func liveNote() string {
	if withService() {
		return "It is in use now."
	}
	return "A running engine uses it within about a second."
}

func printNotes(r *api.Response) {
	for _, n := range r.Notes {
		fmt.Println(n)
	}
}

// refuseNextToService keeps two SplitLinks from working against each other.
func refuseNextToService(what, instead string) bool {
	if instance().Running() == 0 {
		return false
	}
	fmt.Fprintf(os.Stderr, "error: the SplitLink service is running and does this already, so \"splitlink %s\" would get in its way.\nUse: %s\nTo stop the service (admin terminal): splitlink service stop\n", what, instead)
	return true
}
