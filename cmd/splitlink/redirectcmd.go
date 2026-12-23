package main

import (
	"fmt"
	"path/filepath"

	"splitlink/internal/config"
	"splitlink/internal/protect"
	"splitlink/internal/redirect"
	"splitlink/internal/rules"
)

const detectionNote = "Detection is by a list of known games and by anti-cheat files near the program. It is not perfect: do not add a game that uses an anti-cheat, and protect one it misses with: splitlink protect add <game.exe>"

// addNote goes with every change to which programs are managed.
const addNote = "With --redirect that restarts the redirector, so the other managed apps reconnect too."

func redirectDir() string { return filepath.Join(stateDir(), "redirector") }

// refuseProtected explains why an app cannot be managed, or returns nil.
func refuseProtected(cfg *config.Config, name, match string) error {
	why, _ := rules.ProtectedList(protect.Shipped(), cfg).App(match)
	if why == "" {
		return nil
	}
	return fmt.Errorf("%s is protected and is never redirected: %s.\n"+
		"It always uses the default network. To move it, change the default network (splitlink default set <net>);\n"+
		"that also moves every app without a rule and may disconnect a running match", name, why)
}

func openRedirector(logf func(string, ...any)) (*redirect.Redirector, error) {
	r, recovered, err := redirect.Open(redirectDir())
	if err != nil {
		return nil, err
	}
	r.Logf = logf
	if recovered {
		logf("cleaned up the redirector left by a session that did not stop properly")
	}
	return r, nil
}

// restoreRedirector cleans up after a crashed session. It reports whether
// there was anything to do.
func restoreRedirector() (bool, error) {
	if !redirect.Leftover(redirectDir()) {
		return false, nil
	}
	r, recovered, err := redirect.Open(redirectDir())
	if err != nil {
		return true, err
	}
	return recovered, r.Close()
}
