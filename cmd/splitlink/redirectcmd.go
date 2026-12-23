package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"splitlink/internal/config"
	"splitlink/internal/protect"
	"splitlink/internal/redirect"
)

const detectionNote = "Detection is by a list of known games and by anti-cheat files near the program. It is not perfect: do not add a game that uses an anti-cheat."

func redirectDir() string { return filepath.Join(stateDir(), "redirector") }

// refuseProtected explains why an app cannot be managed, or returns nil.
func refuseProtected(name, match string) error {
	why, _ := protect.Shipped().App(match)
	if why == "" {
		return nil
	}
	return fmt.Errorf("%s is protected and is never redirected: %s.\n"+
		"It always uses the default network. To move it, change the default network (splitlink default set <net>);\n"+
		"that also moves every app without a rule and may disconnect a running match", name, why)
}

// startRedirect sends every managed app to its port. The ports must be
// open. The returned function undoes everything.
func startRedirect(cfg *config.Config, logf func(string, ...any)) (stop func(), err error) {
	list := protect.Shipped()
	var apps []redirect.App
	for _, k := range cfg.AppKeys() {
		a := cfg.Apps[k]
		// Checked at every start: an update can add an anti-cheat.
		why, located := list.App(a.Match)
		if why != "" {
			return nil, refuseProtected(a.Name, a.Match)
		}
		if !located {
			logf("note: %s was not found on disk or running, so it could only be checked for anti-cheat by name", a.Match)
		}
		apps = append(apps, redirect.App{Name: a.Name, Match: a.Match, Port: a.Port})
	}
	never := append([]string{}, list.Programs...)
	if self, err := os.Executable(); err == nil {
		never = append(never, self) // our own connections must not come back to us
	}
	pf, err := redirect.BuildConfig(apps, never, "Warning")
	if err != nil {
		return nil, err
	}
	r, recovered, err := redirect.Open(redirectDir())
	if err != nil {
		return nil, err
	}
	r.Logf = logf
	if recovered {
		logf("cleaned up the redirector left by a session that did not stop properly")
	}
	if games := list.Running(); len(games) > 0 {
		logf("WARNING: running now: %s. SplitLink does not touch protected games, but the redirector's driver sees the whole PC's traffic, and no anti-cheat maker has said it accepts that", strings.Join(games, ", "))
	}
	began := time.Now()
	if err := r.Start(context.Background(), pf); err != nil {
		r.Close()
		return nil, err
	}
	logf("redirecting %d app(s) (redirector ready in %d ms)", len(apps), time.Since(began).Milliseconds())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Watch(ctx, 250*time.Millisecond, func() {
			logf("WARNING: the redirector stopped by itself. Until it runs again, managed apps use the default network whatever their rules say. Restarting it")
		}, func(gap time.Duration) {
			logf("the redirector runs again after %.1f s; apps are back on their rules when they reconnect", gap.Seconds())
		})
	}()
	return func() {
		cancel()
		<-done
		if err := r.Close(); err != nil {
			fmt.Fprintln(os.Stderr, "error: stopping the redirector:", err)
			fmt.Fprintln(os.Stderr, "Run `splitlink restore` as administrator to try again.")
			return
		}
		logf("redirector stopped; managed apps use the default network again")
	}, nil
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
