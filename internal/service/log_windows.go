//go:build windows

package service

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"splitlink/internal/api"
	"splitlink/internal/engine"
)

const (
	keepEvents = 500
	maxLogSize = 1 << 20
)

// journal keeps the last events for the app and writes them to a file.
// Single connections are not written to disk: the file says what SplitLink
// did, not where the user's programs connect to.
type journal struct {
	path string // "" writes no file

	mu     sync.Mutex
	events []api.Event
	seq    uint64
	fresh  chan struct{} // closed when an event arrives
}

func newJournal(path string) *journal { return &journal{path: path, fresh: make(chan struct{})} }

// kinds are the words SplitLink's packages begin a message with.
var kinds = []struct{ word, kind string }{
	{"WARNING: ", "warning"}, {"error: ", "error"}, {"PROTECTED: ", "protected"}, {"note: ", "info"},
	{"restart: ", api.EventRestart},
}

func (j *journal) logf(format string, a ...any) {
	text, kind := fmt.Sprintf(format, a...), "info"
	for _, k := range kinds {
		if rest, ok := strings.CutPrefix(text, k.word); ok {
			text, kind = rest, k.kind
			break
		}
	}
	j.add(api.Event{Time: time.Now(), Kind: kind, Text: text})
}

func (j *journal) connection(format string, a ...any) {
	j.add(api.Event{Time: time.Now(), Kind: "connection", Text: fmt.Sprintf(format, a...)})
}

func (j *journal) engine(ev engine.Event) {
	j.add(api.Event{Time: ev.Time, Kind: string(ev.Kind), App: ev.App, Text: ev.Text})
}

func (j *journal) add(ev api.Event) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.seq++
	ev.Seq = j.seq
	j.events = append(j.events, ev)
	if extra := len(j.events) - keepEvents; extra > 0 {
		j.events = append([]api.Event(nil), j.events[extra:]...)
	}
	close(j.fresh)
	j.fresh = make(chan struct{})
	if ev.Kind != "connection" {
		j.write(ev)
	}
}

func (j *journal) write(ev api.Event) {
	if j.path == "" {
		return
	}
	if st, err := os.Stat(j.path); err == nil && st.Size() > maxLogSize {
		os.Rename(j.path, j.path+".old")
	}
	os.MkdirAll(filepath.Dir(j.path), 0o755)
	f, err := os.OpenFile(j.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return // there is nowhere to report it
	}
	defer f.Close()
	fmt.Fprintf(f, "%s [%s] %s\r\n", ev.Time.Format("2006-01-02 15:04:05"), ev.Kind, strings.ReplaceAll(ev.Text, "\n", " "))
}

// after returns the events after seq, and waits up to wait for the first.
func (j *journal) after(ctx context.Context, seq uint64, wait time.Duration) []api.Event {
	t := time.NewTimer(wait)
	defer t.Stop()
	for {
		j.mu.Lock()
		if seq > j.seq { // from before the service restarted
			seq = 0
		}
		var out []api.Event
		for _, ev := range j.events {
			if ev.Seq > seq {
				out = append(out, ev)
			}
		}
		fresh := j.fresh
		j.mu.Unlock()
		if len(out) > 0 || wait == 0 {
			return out
		}
		select {
		case <-fresh:
		case <-t.C:
			return nil
		case <-ctx.Done():
			return nil
		}
	}
}
