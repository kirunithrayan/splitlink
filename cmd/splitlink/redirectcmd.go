package main

import (
	"path/filepath"

	"splitlink/internal/redirect"
)

const detectionNote = "Detection is by a list of known games and by anti-cheat files near the program. It is not perfect: do not add a game that uses an anti-cheat, and protect one it misses with: splitlink protect add <game.exe>"

// addNote goes with every change to which programs are managed.
func addNote() string {
	if withService() {
		return "The redirector restarted for it, so the other managed apps reconnect."
	}
	return "With --redirect that restarts the redirector, so the other managed apps reconnect too."
}

func redirectDir() string { return filepath.Join(stateDir(), "redirector") }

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
