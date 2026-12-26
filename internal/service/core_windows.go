//go:build windows

// Package service is the part of SplitLink that runs in the background
// with administrator rights: it routes by the rules, holds the default
// network and answers the app. It keeps working when the app is closed.
package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"splitlink/internal/api"
	"splitlink/internal/config"
	"splitlink/internal/conns"
	"splitlink/internal/engine"
	"splitlink/internal/firewall"
	"splitlink/internal/netinfo"
	"splitlink/internal/netmgr"
	"splitlink/internal/protect"
	"splitlink/internal/redirect"
	"splitlink/internal/rules"
)

// Networks holds the default network. *netmgr.Manager is the real one.
type Networks interface {
	Session() *netmgr.Session
	Retarget(guid string) ([]netmgr.Change, []string, error)
	Reconcile() ([]netmgr.Change, error)
	Restore() netmgr.RestoreReport
	RestoreAtShutdown() netmgr.RestoreReport
	RestorePending() (netmgr.RestoreReport, bool)
	Close()
}

// Guard is what blocks managed apps while the redirector does not run.
type Guard interface {
	rules.Guard
	Close() error
}

// Core is the service without Windows' service control around it.
type Core struct {
	RulesFile string
	StateDir  string
	Version   string

	// Tests replace these.
	OpenNetworks   func(dir string, logf func(string, ...any)) (Networks, *netmgr.RestoreReport, error)
	OpenGuard      func() (Guard, error)
	OpenRedirector func(logf func(string, ...any)) (rules.Redirector, error)
	Adapters       func() []netinfo.Adapter
	Free           func(port uint16) bool
	CloseOld       func(programs []string, from ...netip.Addr) (int, error) // see rules.Runner
	Every          time.Duration                                            // how often the networks are looked at
	Retry          time.Duration                                            // when to try again after routing could not start

	log     *journal
	shipped *protect.List
	since   time.Time

	// op is held for as long as something is being changed, which can take
	// seconds. mu protects the fields below it for a moment only, so that a
	// status never has to wait.
	op      sync.Mutex
	ctx     context.Context
	nets    Networks
	guard   Guard
	cancel  context.CancelFunc // ends run's goroutine
	retryAt time.Time
	tried   string            // the rules file's state at the last start that failed
	said    map[string]string // the last problem reported, by topic
	links   map[string]bool   // the networks connected at the last look

	mu      sync.Mutex
	run     *rules.Runner // nil while nothing is routed
	paused  bool
	problem string
	held    bool // routing starts or could not start, and managed apps are blocked
	waiting bool // the chosen default network is not connected
}

// NewCore returns the real thing. logFile may be "".
func NewCore(rulesFile, stateDir, logFile, version string) *Core {
	return &Core{
		RulesFile: rulesFile, StateDir: stateDir, Version: version,
		OpenNetworks: func(dir string, logf func(string, ...any)) (Networks, *netmgr.RestoreReport, error) {
			m, rep, err := netmgr.Open(dir, logf)
			if err != nil {
				return nil, nil, err
			}
			return m, rep, nil
		},
		OpenGuard: func() (Guard, error) {
			g, err := firewall.Open()
			if err != nil {
				return nil, err
			}
			return g, nil
		},
		OpenRedirector: func(logf func(string, ...any)) (rules.Redirector, error) {
			r, recovered, err := redirect.Open(filepath.Join(stateDir, "redirector"))
			if err != nil {
				return nil, err
			}
			r.Logf = logf
			if recovered {
				logf("cleaned up the redirector left by a session that did not stop properly")
			}
			return r, nil
		},
		Adapters: func() []netinfo.Adapter { a, _ := netinfo.List(); return a },
		Free:     engine.PortFree,
		CloseOld: conns.Close,
		Every:    2 * time.Second,
		Retry:    10 * time.Second,
		log:      newJournal(logFile),
		shipped:  protect.Shipped(),
		said:     map[string]string{},
	}
}

// ErrShutdown is why Run's context ends when Windows shuts down.
var ErrShutdown = errors.New("Windows is shutting down")

// Run does the service's work until ctx ends, then puts everything back.
// ready is called once commands can be answered, before anything is routed.
func (c *Core) Run(ctx context.Context, ready func() error) (err error) {
	c.since = time.Now()
	c.log.logf("SplitLink service %s started (pid %d)", c.Version, os.Getpid())
	defer func() {
		if err != nil {
			c.log.logf("error: the service ends: %v", err)
		} else {
			c.log.logf("SplitLink service stopped")
		}
	}()
	c.op.Lock()
	locked := true
	defer func() {
		if locked {
			c.op.Unlock()
		}
	}()
	c.ctx = ctx
	nets, rep, err := c.OpenNetworks(c.StateDir, c.log.logf)
	if err != nil {
		return err
	}
	c.nets = nets
	defer nets.Close()
	if rep != nil {
		c.log.logf("the last session did not stop properly; putting its network settings back first")
		c.report(*rep)
	}
	if c.guard, err = c.OpenGuard(); err != nil {
		c.guard = nil
		c.log.logf("WARNING: managed apps cannot be blocked while the redirector restarts, so they can use the default network for those seconds: %v", err)
	} else {
		defer c.guard.Close()
	}
	if err := ready(); err != nil {
		return err
	}
	c.look()
	c.op.Unlock()
	locked = false

	t := time.NewTicker(c.Every)
	defer t.Stop()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case <-t.C:
			c.op.Lock()
			if ctx.Err() == nil {
				c.look()
			}
			c.op.Unlock()
		}
	}
	c.op.Lock()
	defer c.op.Unlock()
	if context.Cause(ctx) == ErrShutdown {
		c.log.logf("%v", ErrShutdown)
	}
	c.stopRouting()
	c.restoreDefault()
	return nil
}

// rules are those in force, or if nothing is routed those in the file. nil
// if there are none because of a mistake in it.
func (c *Core) rules() *config.Config {
	c.mu.Lock()
	run := c.run
	c.mu.Unlock()
	if run != nil {
		return run.Config()
	}
	cfg, _, err := rules.Load(c.RulesFile, c.Adapters(), c.Free)
	if err != nil {
		return nil
	}
	return cfg
}

// look brings everything in line with the rules and the networks. The
// caller holds op.
func (c *Core) look() {
	cfg := c.rules()
	c.noteNetworks(cfg)
	if cfg != nil && cfg.Paused != c.isPaused() {
		c.mu.Lock()
		c.paused = cfg.Paused
		c.mu.Unlock()
		if cfg.Paused {
			c.stopRouting()
			c.log.logf("routing is stopped; Windows' own settings apply")
		} else {
			c.retryAt = time.Time{}
		}
	}
	if !c.isPaused() && c.runner() == nil && (time.Now().After(c.retryAt) || c.tried != rules.FileState(c.RulesFile)) {
		c.startRouting()
		cfg = c.rules()
	}
	if c.ctx.Err() == nil { // starting takes seconds, and the service may have to stop meanwhile
		c.holdDefault(cfg)
	}
}

// noteNetworks reports networks that dropped or returned, also those no
// app is on.
func (c *Core) noteNetworks(cfg *config.Config) {
	if cfg == nil {
		cfg = &config.Config{}
	}
	adapters, now := c.Adapters(), map[string]bool{}
	if len(adapters) == 0 {
		return // Windows did not answer
	}
	for _, a := range adapters {
		if a.Type != "loopback" && a.Up && a.HasInternetGateway() {
			now[strings.ToUpper(a.GUID)] = true
		}
	}
	was := c.links
	c.links = now
	if was == nil {
		return
	}
	note := func(kind, guid, what string) {
		c.log.add(api.Event{Time: time.Now(), Kind: kind, Network: guid, Text: c.name(guid, cfg) + what})
	}
	for g := range was {
		if !now[g] {
			note(api.EventNetworkLost, g, " is not connected any more")
		}
	}
	for g := range now {
		if !was[g] {
			note(api.EventNetworkReturned, g, " is connected")
		}
	}
}

func (c *Core) runner() *rules.Runner {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.run
}

func (c *Core) isPaused() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.paused
}

// once reports a lasting problem only when it changes; "" ends it.
func (c *Core) once(topic, text string) {
	if text != "" && c.said[topic] != text {
		c.log.logf("%s", text)
	}
	c.said[topic] = text
}

func (c *Core) startRouting() {
	eng := engine.New()
	eng.Logf, eng.OnEvent = c.log.connection, c.log.engine
	eng.Adapters = func() ([]netinfo.Adapter, error) { return c.Adapters(), nil }
	go eng.RefreshIPv6Internet() // it takes a while, and nothing waits for it
	eng.SetAdapters(c.Adapters())
	run := rules.NewRunner(c.RulesFile, eng)
	run.Logf, run.Adapters = c.log.logf, c.Adapters
	run.LastGood = filepath.Join(c.StateDir, "last-good-rules.json")
	run.OpenRedirector = func() (rules.Redirector, error) { return c.OpenRedirector(c.log.logf) }
	run.CloseOld = c.CloseOld
	if c.guard != nil {
		run.Guard = c.guard
	}
	c.tried = rules.FileState(c.RulesFile)
	c.mu.Lock()
	c.held = c.guard != nil // until the redirector runs
	c.mu.Unlock()
	err := run.Start(c.ctx)
	if err != nil {
		c.mu.Lock()
		c.problem, c.held = err.Error(), run.Held()
		c.mu.Unlock()
		c.retryAt = time.Now().Add(c.Retry)
		if c.ctx.Err() == nil {
			c.once("routing", fmt.Sprintf("WARNING: apps are not routed: %v. Trying again every %s. Until then managed apps are blocked, unless their rule lets them use the default network. To use Windows' own settings instead, stop routing", err, c.Retry))
		}
		return
	}
	c.once("routing", "")
	ctx, cancel := context.WithCancel(c.ctx)
	c.cancel = cancel
	c.mu.Lock()
	c.run, c.problem, c.held = run, "", false
	c.mu.Unlock()
	go run.Run(ctx)
}

func (c *Core) stopRouting() {
	run := c.runner()
	if run != nil {
		c.cancel()
		if err := run.Stop(); err != nil {
			c.log.logf("error: stopping the redirector: %v", err)
		}
	} else if c.guard != nil {
		c.guard.Unblock() // left by a start that failed
	}
	c.mu.Lock()
	c.run, c.problem, c.held = nil, "", false
	c.mu.Unlock()
}

func (c *Core) connected(guid string) bool {
	for _, a := range c.Adapters() {
		if strings.EqualFold(a.GUID, guid) {
			return a.Up && a.HasInternetGateway()
		}
	}
	return false
}

// name words a network, also one that was never used by a rule.
func (c *Core) name(guid string, cfg *config.Config) string {
	n := rules.NetworkName(guid, cfg)
	if n != guid {
		return n
	}
	for _, a := range c.Adapters() {
		if strings.EqualFold(a.GUID, guid) {
			return a.Alias
		}
	}
	return n
}

func (c *Core) report(rep netmgr.RestoreReport) {
	for _, l := range rep.Describe() {
		c.log.logf("%s", l)
	}
}

func (c *Core) restoreDefault() {
	if c.nets.Session() == nil {
		return
	}
	c.log.logf("putting Windows' own network settings back")
	if context.Cause(c.ctx) == ErrShutdown {
		c.report(c.nets.RestoreAtShutdown())
	} else {
		c.report(c.nets.Restore())
	}
}

// holdDefault keeps the chosen network the default. If it is not connected
// the last one stays, and it becomes the default when it returns.
func (c *Core) holdDefault(cfg *config.Config) {
	want := ""
	if !c.isPaused() {
		if cfg == nil {
			return // a mistake in the file changes nothing
		}
		want = cfg.Default
	}
	waiting := false
	sess := c.nets.Session()
	switch {
	case want == "":
		c.restoreDefault()
		if rep, ok := c.nets.RestorePending(); ok {
			c.report(rep)
		}
	case sess == nil || !strings.EqualFold(sess.Target, want):
		if !c.connected(want) {
			waiting = true
			c.once("default", fmt.Sprintf("WARNING: %s is not connected; it becomes the default network as soon as it is", c.name(want, cfg)))
			break
		}
		if _, err := c.setDefault(want, cfg); err != nil {
			c.once("default", fmt.Sprintf("error: making %s the default network: %v", c.name(want, cfg), err))
		}
	default:
		c.once("default", "")
		applied, err := c.nets.Reconcile()
		if err != nil {
			c.once("reconcile", fmt.Sprintf("error: keeping %s the default network: %v", c.name(want, cfg), err))
		} else {
			c.once("reconcile", "")
		}
		for _, ch := range applied {
			c.log.logf("applied again: %s", ch)
		}
	}
	c.mu.Lock()
	c.waiting = waiting
	c.mu.Unlock()
}

func (c *Core) setDefault(guid string, cfg *config.Config) (notes []string, err error) {
	changes, notes, err := c.nets.Retarget(guid)
	for _, ch := range changes {
		c.log.logf("changed %s", ch)
	}
	if err != nil {
		return nil, err
	}
	c.once("default", "")
	c.log.logf("the default network is now %s", c.name(guid, cfg))
	return notes, nil
}

// Answer carries out one request.
func (c *Core) Answer(ctx context.Context, line []byte) []byte {
	var out *api.Response
	q, err := api.ParseRequest(line)
	if err != nil {
		err = &api.Error{Code: api.CodeBadRequest, Text: err.Error()}
	} else {
		out, err = c.do(ctx, q)
	}
	if err != nil {
		if out == nil {
			out = &api.Response{}
		}
		out.Error = rules.AsError(err)
	}
	b, err := json.Marshal(out)
	if err != nil {
		b, _ = json.Marshal(api.Response{Error: &api.Error{Code: api.CodeFailed, Text: err.Error()}})
	}
	return b
}

func (c *Core) do(ctx context.Context, q api.Request) (*api.Response, error) {
	switch q.Cmd {
	case api.CmdStatus:
		return &api.Response{Status: c.status()}, nil
	case api.CmdEvents:
		return &api.Response{Events: c.log.after(ctx, q.After, time.Duration(q.WaitMs)*time.Millisecond)}, nil
	}
	c.op.Lock()
	defer c.op.Unlock()
	if c.ctx.Err() != nil {
		return nil, fmt.Errorf("the service is stopping")
	}
	switch q.Cmd {
	case api.CmdStart, api.CmdStop:
		return c.setPaused(q.Cmd == api.CmdStop)
	case api.CmdSetDefault, api.CmdClearDefault:
		return c.chooseDefault(q)
	case api.CmdSwitch:
		if run := c.runner(); run != nil {
			return c.switchApps(run, q)
		}
	}
	return c.edit(q)
}

// change saves a change of the rules and puts it in force.
func (c *Core) change(f func(cfg *config.Config) error) error {
	if run := c.runner(); run != nil {
		return run.Edit(c.ctx, f)
	}
	_, err := rules.EditFile(c.RulesFile, c.Adapters(), f)
	return err
}

func (c *Core) edit(q api.Request) (*api.Response, error) {
	e := rules.Editor{Shipped: c.shipped, Adapters: c.Adapters(), Free: c.Free}
	var out *api.Response
	if rules.Reads(q.Cmd) {
		cfg, _, err := rules.Load(c.RulesFile, e.Adapters, e.Free)
		if err != nil {
			return nil, &api.Error{Code: api.CodeRulesFile, Text: err.Error()}
		}
		if out, err = e.Do(cfg, q); err == nil {
			out.RulesFile = c.RulesFile
		}
		return out, err
	}
	err := c.change(func(cfg *config.Config) (err error) {
		out, err = rules.DoWithBackup(e, cfg, q, c.RulesFile)
		return err
	})
	if err != nil {
		return nil, err
	}
	if c.runner() == nil {
		out.Notes = append(out.Notes, "Saved. It is used once routing runs again.")
	}
	return out, nil
}

func (c *Core) switchApps(run *rules.Runner, q api.Request) (*api.Response, error) {
	to, err := rules.ResolveRoute(q.Route, c.Adapters(), run.Config())
	if err != nil {
		return nil, &api.Error{Code: api.CodeUnknown, Text: err.Error()}
	}
	out := &api.Response{}
	for _, name := range q.Apps {
		m := api.Move{App: name}
		if a, ok := run.Config().App(name); ok {
			m.App = a.Name
		}
		move := run.Switch
		if q.Temporary {
			move = run.SwitchTemporarily
		}
		res, err := move(name, to)
		m.Now, m.Unchanged, m.TCP, m.UDP = res.Effective, res.Unchanged, res.TCP, res.UDP
		if err != nil {
			m.Error = rules.AsError(err)
		}
		out.Moves = append(out.Moves, m)
	}
	return out, nil
}

func (c *Core) setPaused(on bool) (*api.Response, error) {
	out := &api.Response{Unchanged: c.isPaused() == on}
	err := c.change(func(cfg *config.Config) error { cfg.Paused = on; return nil })
	switch {
	case err != nil && !on:
		return nil, err
	case err != nil: // stopping must always work
		c.mu.Lock()
		c.paused = true
		c.mu.Unlock()
		c.stopRouting()
		c.log.logf("WARNING: routing is stopped, but only until the service restarts: %v", err)
		out.Notes = append(out.Notes, "Routing is stopped, but this could not be saved: "+err.Error())
	}
	if !on {
		c.retryAt = time.Time{}
	}
	c.look()
	out.Status = c.status()
	return out, nil
}

func (c *Core) chooseDefault(q api.Request) (*api.Response, error) {
	cfg := c.rules()
	if cfg == nil {
		_, _, err := rules.Load(c.RulesFile, c.Adapters(), c.Free)
		return nil, &api.Error{Code: api.CodeRulesFile, Text: fmt.Sprint(err)}
	}
	guid, out := "", &api.Response{}
	if q.Cmd == api.CmdSetDefault {
		r, err := rules.ResolveRoute(q.Network, c.Adapters(), cfg)
		if err != nil || r.Kind != engine.RouteNetwork {
			return nil, &api.Error{Code: api.CodeUnknown, Text: fmt.Sprintf("no network called %q", q.Network)}
		}
		guid = r.Network
		name := c.name(guid, cfg)
		if !c.connected(guid) {
			return nil, &api.Error{Code: api.CodeNetworkDown, Text: name + " is not connected. The default network was not changed"}
		}
		if games := rules.ProtectedList(c.shipped, cfg).Running(); len(games) > 0 {
			out.Notes = append(out.Notes, fmt.Sprintf("Running now: %s. It follows the default network, so a running match may be disconnected.", strings.Join(games, ", ")))
		}
		out.Network = &api.Network{GUID: guid, Name: name, Connected: true}
		if !c.isPaused() {
			notes, err := c.setDefault(guid, cfg)
			if err != nil {
				c.look() // back to the saved choice
				return nil, err
			}
			out.Notes = append(out.Notes, notes...)
		}
	}
	if err := c.change(func(cfg *config.Config) error { cfg.Default = guid; return nil }); err != nil {
		c.look()
		return nil, err
	}
	c.look()
	if c.isPaused() {
		out.Notes = append(out.Notes, "Saved. It is used once routing runs again.")
	}
	out.Status = c.status()
	return out, nil
}

func (c *Core) status() *api.Status {
	c.mu.Lock()
	run := c.run
	s := &api.Status{Version: c.Version, PID: os.Getpid(), Since: c.since, Paused: c.paused, Problem: c.problem, Held: c.held,
		RulesFile: c.RulesFile, Networks: []api.Network{}, Apps: []api.App{}, Default: api.Default{Waiting: c.waiting}}
	c.mu.Unlock()
	adapters := c.Adapters()
	var cfg *config.Config
	if run != nil {
		cfg, s.RulesMistake, s.Held, s.Unseen = run.Config(), run.Mistake(), run.Held(), run.Unseen()
	} else {
		var err error
		if cfg, _, err = rules.Load(c.RulesFile, adapters, c.Free); err != nil {
			s.RulesMistake = err.Error()
			cfg = &config.Config{}
		}
	}
	name := func(guid string) string { return c.name(guid, cfg) }
	if cfg.Default != "" {
		s.Default.Chosen = name(cfg.Default)
	}
	at4, _, ok4 := netmgr.BestRoute(netmgr.CheckTargetV4.Addr())
	at6, _, ok6 := netmgr.BestRoute(netmgr.CheckTargetV6.Addr())
	listed := map[string]bool{}
	for _, a := range adapters {
		guid := strings.ToUpper(a.GUID)
		_, known := cfg.Networks[guid]
		if a.Type == "loopback" || !known && !(a.Up && a.HasInternetGateway()) {
			continue
		}
		n := api.Network{GUID: guid, Name: a.Alias, Nickname: cfg.Nickname(guid), Adapter: a.Alias, Type: a.Type,
			Connected: a.Up && a.HasInternetGateway(), Default: ok4 && a.IfIndex == at4}
		if n.Nickname != "" {
			n.Name = n.Nickname
		}
		if ip, ok := a.SourceIPv4(); ok {
			n.IPv4 = ip.String()
		}
		if n.Default {
			s.Default.IPv4 = n.Name
		}
		if ok6 && (a.IPv6IfIndex == at6 || a.IfIndex == at6) {
			s.Default.IPv6 = n.Name
		}
		listed[guid] = true
		s.Networks = append(s.Networks, n)
	}
	for guid, n := range cfg.Networks {
		if !listed[guid] {
			s.Networks = append(s.Networks, api.Network{GUID: guid, Name: name(guid), Nickname: n.Nickname, Adapter: n.LastAlias})
		}
	}
	var protected, temporary map[string]string
	var missing, waiting map[string]bool
	var at map[string][]string
	live := map[string]engine.Status{}
	if run != nil {
		protected, missing, waiting = run.Protected(), run.Missing(), run.Waiting()
		temporary, at = run.Temporary(), run.At()
		for _, st := range run.Engine.Apps() {
			live[st.ID] = st
		}
	}
	list := rules.ProtectedList(c.shipped, cfg)
	for _, k := range cfg.AppKeys() {
		a := rules.AppInfo(cfg.Apps[k], cfg)
		a.Protected, a.NotFound, a.Waiting = protected[k], missing[k], waiting[k]
		if strings.ContainsAny(a.Program, "*?") {
			a.FoundAt = at[k]
		}
		if a.Temporary = temporary[k]; a.Temporary != "" {
			a.TemporaryName = rules.RouteName(a.Temporary, cfg)
		}
		if run == nil {
			a.Protected = list.Check(cfg.Apps[k].Match, cfg.Apps[k].FoundAt).Reason
		}
		if st, ok := live[k]; ok {
			a.Now, a.TCP, a.UDP = st.Effective, st.TCP, st.UDP
			a.TCPDown, a.TCPUp = st.Stats.TCPDown.Load(), st.Stats.TCPUp.Load()
			a.UDPDown, a.UDPUp = st.Stats.UDPDown.Load(), st.Stats.UDPUp.Load()
		}
		s.Apps = append(s.Apps, *a)
	}
	return s
}
