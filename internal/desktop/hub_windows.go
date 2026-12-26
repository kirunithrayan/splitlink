//go:build windows

// Package desktop is the SplitLink app without its window: it keeps in
// touch with the service, measures the networks while someone looks, and
// decides what is worth a notification. It runs as a normal user and
// changes nothing by itself: everything goes through the service.
package desktop

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"splitlink/internal/api"
	"splitlink/internal/monitor"
	"splitlink/internal/pipe"
)

// Service is where commands go. service.Instance is the real one.
type Service interface {
	Call(ctx context.Context, q api.Request) (*api.Response, error)
	Installed() bool
}

// What State.Service can be.
const (
	Running = "running"
	Stopped = "stopped" // installed, but not running
	Missing = "missing" // not installed
	Silent  = "silent"  // running, but it gives no answer; Error says why
)

// Traffic is what one app does now, in bits per second.
type Traffic struct {
	Down float64 `json:"down"`
	Up   float64 `json:"up"`
}

// State is everything the window and the tray show.
type State struct {
	Service string                  `json:"service"`
	Error   string                  `json:"error,omitempty"`
	Status  *api.Status             `json:"status,omitempty"`
	Live    map[string]monitor.Live `json:"live"`    // by GUID, only while someone looks
	Traffic map[string]Traffic      `json:"traffic"` // by app name
}

// Hub follows the service.
type Hub struct {
	Service Service
	Monitor *monitor.Monitor
	// The callbacks must not block, and may be called from any goroutine.
	OnState  func(State)
	OnEvent  func(api.Event)
	OnNotice func(Notice)
	OnLost   func(programs []string)

	// Lost are the programs the user was told are not where their rules say.
	// Whoever is told of a change by OnLost keeps it for the next start.
	Lost []string

	// How often the service is asked: while someone looks, and otherwise.
	// It is also asked whenever it reports an event.
	Often, Seldom time.Duration
	// Settle is how long a network must stay lost or connected before that
	// is worth a notification.
	Settle time.Duration

	poke chan struct{}

	mu       sync.Mutex
	state    State
	at       time.Time // when state.Status was read
	looking  bool
	stopLive context.CancelFunc
	ctx      context.Context
	notified string // the last problem a notification was shown for
}

// NewHub returns a hub for the service.
func NewHub(s Service) *Hub {
	return &Hub{Service: s, Monitor: monitor.New(), Often: time.Second, Seldom: 15 * time.Second, Settle: 2500 * time.Millisecond,
		OnState: func(State) {}, OnEvent: func(api.Event) {}, OnNotice: func(Notice) {}, OnLost: func([]string) {},
		poke: make(chan struct{}, 1), state: State{Service: Stopped}, ctx: context.Background()}
}

// Run follows the service until ctx ends.
func (h *Hub) Run(ctx context.Context) {
	h.mu.Lock()
	h.ctx = ctx
	looking := h.looking
	h.looking = false
	h.mu.Unlock()
	h.Look(looking)
	go h.follow(ctx)
	for ctx.Err() == nil {
		h.refresh(ctx)
		wait := h.Seldom
		h.mu.Lock()
		if h.looking || h.state.Service != Running {
			wait = h.Often
		}
		h.mu.Unlock()
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
		case <-t.C:
		case <-h.poke:
		}
		t.Stop()
	}
}

// Look says whether someone looks at the window. The networks are only
// measured then.
func (h *Hub) Look(on bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if on == h.looking {
		return
	}
	h.looking = on
	if h.stopLive != nil {
		h.stopLive()
		h.stopLive = nil
	}
	if on {
		ctx, cancel := context.WithCancel(h.ctx)
		h.stopLive = cancel
		go h.Monitor.Run(ctx)
	}
	h.Refresh()
}

// Refresh asks the service again soon.
func (h *Hub) Refresh() {
	select {
	case h.poke <- struct{}{}:
	default:
	}
}

// State returns the last state.
func (h *Hub) State() State {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.state
}

// Ask sends the service one command. It always returns an answer: if the
// service cannot be reached, one with an error.
func (h *Hub) Ask(ctx context.Context, q api.Request) *api.Response {
	r, err := h.Service.Call(ctx, q)
	if r == nil {
		r = &api.Response{}
	}
	var e *api.Error
	switch {
	case err == nil:
	case errors.As(err, &e):
		r.Error = e
	case errors.Is(err, pipe.ErrNotRunning):
		r.Error = &api.Error{Code: api.CodeFailed, Text: "The SplitLink service is not running."}
	default:
		r.Error = &api.Error{Code: api.CodeFailed, Text: err.Error()}
	}
	h.Refresh()
	return r
}

func (h *Hub) refresh(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	r, err := h.Service.Call(ctx, api.Request{Cmd: api.CmdStatus})
	now := time.Now()
	h.mu.Lock()
	next := State{Service: Running, Live: map[string]monitor.Live{}, Traffic: map[string]Traffic{}}
	switch {
	case err == nil && r.Status != nil:
		next.Status = r.Status
		next.Traffic = traffic(h.state.Status, r.Status, now.Sub(h.at))
		h.at = now
	case errors.Is(err, pipe.ErrNotRunning):
		next.Service = Stopped
		if !h.Service.Installed() {
			next.Service = Missing
		}
	case ctx.Err() != nil && h.ctx.Err() != nil:
		h.mu.Unlock()
		return // the app ends
	default:
		next.Service, next.Error = Silent, "it gave no answer"
		if err != nil {
			next.Error = err.Error()
		}
	}
	if h.looking {
		next.Live = h.Monitor.Now()
	}
	h.state = next
	n, tell := h.problem(next)
	h.mu.Unlock()
	h.OnState(next)
	if tell {
		h.OnNotice(n)
	}
	if next.Status == nil {
		return
	}
	n, tell, lost := lostNotice(next.Status, h.Lost)
	if tell {
		h.OnNotice(n)
	}
	if !slices.Equal(lost, h.Lost) {
		h.Lost = lost
		h.OnLost(lost)
	}
}

// problem words a new problem that keeps apps from being routed.
func (h *Hub) problem(s State) (Notice, bool) {
	p := ""
	if s.Status != nil && !s.Status.Paused {
		p = s.Status.Problem
	}
	if p == h.notified {
		return Notice{}, false
	}
	h.notified = p
	return Notice{Title: "Apps are not routed", Text: "SplitLink cannot route right now, so managed apps are blocked unless their rule allows the default network. Open SplitLink to see why."}, p != ""
}

// traffic compares two statuses. Counters that went back belong to another
// run of the service.
func traffic(was, now *api.Status, over time.Duration) map[string]Traffic {
	out := map[string]Traffic{}
	if was == nil || was.PID != now.PID || over <= 0 {
		return out
	}
	before := map[string]api.App{}
	for _, a := range was.Apps {
		before[a.Name] = a
	}
	speed := func(from, to int64) float64 { return float64(max(0, to-from)) * 8 / over.Seconds() }
	for _, a := range now.Apps {
		if b, ok := before[a.Name]; ok && b.Port == a.Port {
			out[a.Name] = Traffic{Down: speed(b.TCPDown+b.UDPDown, a.TCPDown+a.UDPDown), Up: speed(b.TCPUp+b.UDPUp, a.TCPUp+a.UDPUp)}
		}
	}
	return out
}

// follow waits for events. What happened before the app started is not
// news.
func (h *Hub) follow(ctx context.Context) {
	last, fresh := uint64(0), false
	for ctx.Err() == nil {
		q := api.Request{Cmd: api.CmdEvents, After: last}
		if fresh {
			q.WaitMs = 25000
		}
		cctx, cancel := context.WithTimeout(ctx, 40*time.Second)
		r, err := h.Service.Call(cctx, q)
		cancel()
		if err != nil {
			select {
			case <-ctx.Done():
			case <-time.After(2 * time.Second):
			}
			continue
		}
		for _, ev := range r.Events {
			last = ev.Seq
			if !fresh {
				continue
			}
			h.OnEvent(ev)
			if ev.Kind != "connection" {
				h.Refresh()
			}
			h.consider(ctx, ev)
		}
		fresh = true
	}
}

// consider turns an event into a notification if it is worth one.
func (h *Hub) consider(ctx context.Context, ev api.Event) {
	if ev.Kind != api.EventNetworkLost && ev.Kind != api.EventNetworkReturned {
		if n, ok := appNotice(ev); ok {
			h.OnNotice(n)
		}
		return
	}
	// A network that comes and goes is not news, and the apps need a moment
	// to follow.
	time.AfterFunc(h.Settle, func() {
		if ctx.Err() != nil {
			return
		}
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		r, err := h.Service.Call(cctx, api.Request{Cmd: api.CmdStatus})
		if err != nil {
			return
		}
		if n, ok := networkNotice(ev, r.Status); ok {
			h.OnNotice(n)
		}
	})
}
