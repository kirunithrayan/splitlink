//go:build windows

package engine

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func (r *recorder) await(t *testing.T, kind EventKind) string {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		for _, s := range r.texts() {
			if strings.HasPrefix(s, string(kind)+": ") {
				return s
			}
		}
	}
	t.Fatalf("no %q event in %q", kind, r.texts())
	return ""
}

func TestReconnectIsReported(t *testing.T) {
	srv := sourceServer(t)
	e, rec := newEngine(t, App{ID: "x", Name: "X", Route: Via(lo1)}, App{ID: "idle", Name: "Idle", Route: Via(lo1)})
	e.mu.Lock()
	e.reconnectWait = 400 * time.Millisecond
	e.mu.Unlock()

	// The app reconnects 100 ms after the switch.
	c, _, err := connect(t, e, "x", srv)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := e.Switch("x", Via(lo2)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	c2, _, err := connect(t, e, "x", srv)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if s := rec.await(t, EventReconnected); !strings.Contains(s, "over LO2 again: TCP after 0.1") {
		t.Errorf("event %q", s)
	}

	// It does not come back after the next switch.
	if _, err := e.Switch("x", Via(lo1)); err != nil {
		t.Fatal(err)
	}
	if s := rec.await(t, EventNotReconnected); !strings.Contains(s, "X has received nothing over LO1") {
		t.Errorf("event %q", s)
	}

	// An app that was not in use, or is switched to Block, gives no verdict.
	before := len(rec.texts())
	e.Switch("idle", Via(lo2))
	e.Switch("x", BlockRoute())
	time.Sleep(600 * time.Millisecond)
	if after := rec.texts()[before:]; slices.ContainsFunc(after, func(s string) bool { return strings.Contains(s, "reconnected: ") }) {
		t.Errorf("unexpected events %q", after)
	}
}
