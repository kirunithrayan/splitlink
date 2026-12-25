//go:build windows

package rules

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"

	"splitlink/internal/api"
	"splitlink/internal/config"
	"splitlink/internal/engine"
	"splitlink/internal/netinfo"
	"splitlink/internal/protect"
	"splitlink/internal/redirect"
)

// Redirector sends programs' traffic to their ports. *redirect.Redirector
// is the real one.
type Redirector interface {
	Start(ctx context.Context, config []byte) error
	Reload(ctx context.Context, config []byte) error
	Watch(ctx context.Context, every time.Duration, lost func(), back func(gap time.Duration))
	Close() error
}

// Guard keeps programs off the internet while the redirector is not
// running: it could not keep them on their networks. *firewall.Guard is the
// real one.
type Guard interface {
	// Block blocks exactly these programs, instead of those of an earlier
	// call.
	Block(programs []string) error
	Unblock() error
}

var (
	// ErrProtected means an app has a rule but is protected, so the rule
	// is not used.
	ErrProtected = errors.New("protected")
	// ErrNotSaved means a change works now but is not in the rules file.
	ErrNotSaved = errors.New("the rule could not be saved")
)

// Runner keeps an engine and the redirector in step with the rules file. A
// changed route or network-down rule is applied to that app alone. Only a
// change to which programs are managed restarts the redirector.
type Runner struct {
	Engine *engine.Engine
	// Logf receives everything the user should know about. Like the
	// engine's OnEvent, it must not call the runner.
	Logf func(format string, args ...any)
	// OpenRedirector takes control of the redirector. Without it, only
	// programs set to use their port themselves are routed.
	OpenRedirector func() (Redirector, error)
	// Guard, if not nil, blocks managed apps whenever the redirector does
	// not run, unless their rule lets them use the default network. After
	// Start fails it still does; that ends when the guard is closed.
	Guard Guard
	// CloseOld, if not nil, closes the connections programs have. It runs
	// whenever the redirector is ready: it only takes over new ones.
	CloseOld func(programs []string) (int, error)
	// LastGood, if not empty, is where a copy of the rules in force is
	// kept. Start uses it if the rules file has a mistake in it.
	LastGood string
	// Adapters lists the networks a rule may name.
	Adapters func() []netinfo.Adapter

	path    string
	shipped *protect.List
	every   time.Duration // how often the file is looked at
	// closedFor is how long an app must be gone to count as closed, and not
	// as restarting.
	closedFor time.Duration

	names  atomic.Pointer[config.Config] // for NetworkName, which must not lock
	seenAs atomic.Pointer[view]

	mu        sync.Mutex
	cfg       *config.Config    // the rules in force; replaced, never edited
	seen      string            // the file's state when it was last read
	settling  string            // a newer state, until it stops changing
	mistake   string            // the last problem reported about the file
	managed   map[string]target // app key -> what the engine and redirector have
	protected map[string]string // app key -> why its rule is not used
	waiting   map[string]bool   // saved route not in force: its network is down
	missing   map[string]bool   // app key -> its program was not found yet
	temp      map[string]*temporary
	checked   map[string]bool // running programs already checked, by id and path
	redir     Redirector
	redirCfg  []byte    // what decides whether the redirector must restart
	again     time.Time // when to repeat a restart that failed, or zero
	stopWatch func()
	stopped   bool
	games     map[string]bool // protected programs seen running

	// What the guard needs when the redirector dies. That is reported
	// while mu may be held, so it has its own lock.
	gap     sync.Mutex
	open    bool // the redirector is not running
	guarded guarded
}

// guarded are the programs that must not use the default network.
type guarded struct {
	patterns []string // full paths, maybe with wildcards
	never    *protect.List
	at       []string // the files they matched when last looked at
	all      []string // like patterns, but of every managed app
}

// find looks for the programs now. A protected one is not touched, not even
// blocked.
func (g *guarded) find(patterns []string) []string {
	var out []string
	for _, p := range patterns {
		for _, at := range protect.Locate(p, nil) {
			if g.never.Program(at) == "" {
				out = append(out, at)
			}
		}
	}
	return out
}

// temporary is a route that is used until the app has been closed. It is
// not in the rules file.
type temporary struct {
	to   engine.Route
	seen bool      // the app was running since
	gone time.Time // since when it is not, or zero
}

// view is what others may ask about, also while the redirector restarts.
type view struct {
	protected        map[string]string
	temporary        map[string]string // app key -> route
	missing, waiting map[string]bool
	mistake          string
}

func (r *Runner) show() {
	temp := map[string]string{}
	for k, t := range r.temp {
		temp[k] = t.to.String()
	}
	r.seenAs.Store(&view{maps.Clone(r.protected), temp, maps.Clone(r.missing), maps.Clone(r.waiting), r.mistake})
}

type target struct {
	match    string
	port     uint16
	programs []string // what the redirector may take: checked programs only
}

// NewRunner returns a runner for the rules in path.
func NewRunner(path string, eng *engine.Engine) *Runner {
	r := &Runner{
		Engine: eng, Logf: func(string, ...any) {},
		path: path, shipped: protect.Shipped(), every: 500 * time.Millisecond,
		Adapters: func() []netinfo.Adapter { a, _ := netinfo.List(); return a },
		managed:  map[string]target{}, protected: map[string]string{},
		waiting: map[string]bool{}, missing: map[string]bool{}, checked: map[string]bool{},
		games: map[string]bool{}, temp: map[string]*temporary{}, closedFor: 5 * time.Second,
	}
	eng.NetworkName = r.networkName
	r.show()
	return r
}

func (r *Runner) networkName(guid, alias string) string {
	cfg := r.names.Load()
	if cfg == nil {
		return alias
	}
	if n := cfg.Nickname(guid); n != "" {
		return n
	}
	if alias == guid { // not connected since the engine started
		return NetworkName(guid, cfg)
	}
	return alias
}

// Config returns the rules in force. The caller must not change them.
func (r *Runner) Config() *config.Config { return r.names.Load() }

// Protected returns the apps whose rules are not used, and why.
func (r *Runner) Protected() map[string]string { return maps.Clone(r.seenAs.Load().protected) }

// Missing returns the apps that are not redirected yet because their
// program was not found, so nobody could look for an anti-cheat near it.
func (r *Runner) Missing() map[string]bool { return maps.Clone(r.seenAs.Load().missing) }

func (r *Runner) use(cfg *config.Config) {
	r.cfg = cfg
	r.names.Store(cfg)
	if r.LastGood != "" {
		if err := cfg.Save(r.LastGood); err != nil {
			r.Logf("WARNING: could not keep a copy of the rules: %v", err)
		}
	}
}

// load is Load for Start, which must not leave the user without rules
// because of a typo.
func (r *Runner) load(adapters []netinfo.Adapter) (cfg *config.Config, changed, mine bool, err error) {
	cfg, changed, err = Load(r.path, adapters, engine.PortFree)
	if err == nil || r.LastGood == "" || FileState(r.LastGood) == "" {
		return cfg, changed, true, err
	}
	good, _, err2 := Load(r.LastGood, adapters, engine.PortFree)
	if err2 != nil {
		return nil, false, false, err
	}
	r.mistake = err.Error()
	r.Logf("WARNING: using the rules from before the last change: %v", err)
	return good, false, false, nil
}

// shield tells the guard which programs to block when the redirector does
// not run: those whose rule never lets them use the default network. While
// it does not run, the change counts at once.
func (r *Runner) shield() {
	g := guarded{never: ProtectedList(r.shipped, r.cfg)}
	for _, k := range keys(r.managed) {
		g.all = append(g.all, r.managed[k].programs...)
		s, ok := r.Engine.App(k)
		if !ok || s.Route.Kind == engine.RouteDefault || s.Route.Kind == engine.RouteNetwork && s.OnDrop == engine.DropFallback {
			continue
		}
		g.patterns = append(g.patterns, r.managed[k].programs...)
	}
	g.at = g.find(g.patterns)
	r.gap.Lock()
	defer r.gap.Unlock()
	r.guarded = g
	if r.open && r.Guard != nil {
		r.block(g.at)
	}
}

// openGap blocks the programs because the redirector does not run. It must
// not lock r.mu.
func (r *Runner) openGap() {
	if r.Guard == nil {
		return
	}
	r.gap.Lock()
	defer r.gap.Unlock()
	r.open = true
	r.block(r.guarded.at) // at once; looking for them again takes longer
	r.lookAgain()
}

// lookAgain also blocks programs that appeared since, such as a managed
// app's new version.
func (r *Runner) lookAgain() {
	if at := r.guarded.find(r.guarded.patterns); !slices.Equal(at, r.guarded.at) {
		r.guarded.at = at
		r.block(at)
	}
}

func (r *Runner) block(programs []string) {
	if err := r.Guard.Block(programs); err != nil {
		r.Logf("WARNING: not every managed app could be blocked while the redirector does not run: %v", err)
	}
}

// closeGap ends the block because the redirector runs. Before that it
// closes the connections apps made without it: they would stay on whatever
// network they use. It must not lock r.mu.
func (r *Runner) closeGap() {
	r.gap.Lock()
	defer r.gap.Unlock()
	if r.CloseOld != nil {
		if n, err := r.CloseOld(r.guarded.find(r.guarded.all)); err != nil {
			r.Logf("WARNING: some connections that apps had before could not be closed: %v. Restart those apps", err)
		} else if n > 0 {
			r.Logf("closed %d connection(s) that apps had before, so that they connect again by their rules", n)
		}
	}
	r.unblock()
}

// unblock needs r.gap.
func (r *Runner) unblock() {
	if r.Guard == nil {
		return
	}
	r.open = false
	if err := r.Guard.Unblock(); err != nil {
		r.Logf("error: managed apps are still blocked: %v", err)
	}
}

// meanwhile says what happens to managed apps without the redirector.
func (r *Runner) meanwhile() string {
	if r.Guard != nil {
		return "are blocked, unless their rule lets them use the default network"
	}
	return "use the default network whatever their rules say"
}

// Start opens every app's port and starts the redirector. On an error
// nothing is left running.
func (r *Runner) Start(ctx context.Context) (err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.show()
	defer func() {
		if err != nil {
			r.stop(false)
		}
	}()
	r.seen = FileState(r.path)
	adapters := r.Adapters()
	cfg, changed, mine, err := r.load(adapters)
	if err != nil {
		return err
	}
	want, found := r.sort(cfg)
	if (Remember(cfg, adapters) || changed || found) && mine {
		if err := cfg.Save(r.path); err != nil {
			return err
		}
		r.seen = FileState(r.path)
	}
	r.use(cfg)
	for _, k := range keys(want) {
		if err := r.add(k, cfg.Apps[k], want[k]); err != nil {
			return err
		}
	}
	if r.OpenRedirector == nil {
		return nil
	}
	r.shield()
	r.openGap()
	rd, err := r.OpenRedirector()
	if err != nil {
		return err
	}
	r.redir = rd
	full, relevant, err := r.redirectorConfig(cfg)
	if err != nil {
		return err
	}
	r.redirCfg = relevant
	r.warnGames()
	began := time.Now()
	if err := rd.Start(ctx, full); err != nil {
		return err
	}
	r.closeGap()
	r.Logf("redirecting %d app(s) (redirector ready in %d ms)", len(r.managed)-len(r.missing), time.Since(began).Milliseconds())

	wctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		rd.Watch(wctx, 250*time.Millisecond, func() {
			r.openGap()
			r.Logf("WARNING: the redirector stopped by itself. Until it runs again, managed apps %s. Restarting it", r.meanwhile())
		}, func(gap time.Duration) {
			r.closeGap()
			r.Logf("the redirector runs again after %.1f s; apps are back on their rules when they reconnect", gap.Seconds())
		})
	}()
	r.stopWatch = func() { cancel(); <-done }
	return nil
}

// Stop ends redirecting and then closes the ports, in that order, so that
// no app is sent to a closed port. Managed apps use the default network
// after it.
func (r *Runner) Stop() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stop(true)
}

// warnGames says once per start of a protected game that the redirector's
// driver is active next to it.
func (r *Runner) warnGames() {
	if r.redirCfg == nil {
		return // the driver does nothing
	}
	now, fresh := map[string]bool{}, []string{}
	for _, g := range ProtectedList(r.shipped, r.cfg).Running() {
		now[g] = true
		if !r.games[g] {
			fresh = append(fresh, g)
		}
	}
	r.games = now
	if len(fresh) > 0 {
		r.Logf("WARNING: running now: %s. SplitLink does not touch protected games, but the redirector's driver sees the whole PC's traffic, and no anti-cheat maker has said it accepts that", strings.Join(fresh, ", "))
	}
}

func (r *Runner) stop(unblock bool) error {
	r.stopped = true
	if r.stopWatch != nil {
		r.stopWatch()
		r.stopWatch = nil
	}
	var err error
	if r.redir != nil {
		err = r.redir.Close()
		r.redir = nil
	}
	if unblock {
		r.gap.Lock()
		r.unblock()
		r.gap.Unlock()
	}
	r.Engine.Close()
	r.managed, r.temp = map[string]target{}, map[string]*temporary{}
	return err
}

// Run watches the networks, the rules file and the managed programs until
// ctx ends.
func (r *Runner) Run(ctx context.Context) {
	go r.Engine.Run(ctx, 2*time.Second)
	t := time.NewTicker(r.every)
	defer t.Stop()
	for n := 1; ; n++ {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		r.check(ctx, n%4 == 0)
	}
}

// check is one look at everything that can change the rules in force.
func (r *Runner) check(ctx context.Context, programs bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ctx.Err() != nil || r.stopped {
		return
	}
	defer r.show()
	if cfg := r.reread(); cfg != nil {
		r.apply(ctx, cfg)
	} else if programs && r.newPrograms() {
		r.apply(ctx, r.cfg)
	}
	if programs {
		r.endTemporary()
	}
	if programs && r.redir != nil {
		r.warnGames()
		if r.Guard != nil {
			r.gap.Lock()
			if r.open {
				r.lookAgain()
			}
			r.gap.Unlock()
		}
	}
	if !r.again.IsZero() && time.Now().After(r.again) {
		r.reload(ctx)
	}
	for _, k := range keys(r.waiting) {
		if to, err := engine.ParseRoute(r.cfg.Apps[k].Route); err != nil || to.Kind != engine.RouteNetwork || r.Engine.Connected(to.Network) {
			r.route(k)
		}
	}
}

// reread returns the rules file's new content once it has changed and
// stopped changing, or nil. A file with a mistake is reported once and the
// rules in force stay.
func (r *Runner) reread() *config.Config {
	now := FileState(r.path)
	if now == r.seen {
		return nil
	}
	if now != r.settling { // an editor may still be writing
		r.settling = now
		return nil
	}
	r.seen, r.settling = now, ""
	var cfg *config.Config
	var changed bool
	err := errors.New(r.path + " is gone")
	if now != "" {
		cfg, changed, err = Load(r.path, r.Adapters(), engine.PortFree)
	}
	if err == nil && changed {
		if err = cfg.Save(r.path); err == nil {
			r.seen = FileState(r.path)
		}
	}
	if err != nil {
		if err.Error() != r.mistake {
			r.mistake = err.Error()
			r.Logf("WARNING: the rules did not change: %v", err)
		}
		return nil
	}
	if r.mistake != "" {
		r.mistake = ""
		r.Logf("the rules file is fine again")
	}
	return cfg
}

// FileState changes whenever the file does; "" means there is none.
func FileState(path string) string {
	st, err := os.Stat(path)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d %d", st.ModTime().UnixNano(), st.Size())
}

// sort splits cfg's apps into those to manage and those that are
// protected, and reports what changed about the latter. It looks for
// anti-cheat files every time, because an update can add them. found is
// true if it noted in cfg where programs are, which should be saved.
func (r *Runner) sort(cfg *config.Config) (want map[string]target, found bool) {
	list := ProtectedList(r.shipped, cfg)
	want = map[string]target{}
	protected, missing := map[string]string{}, map[string]bool{}
	for _, k := range cfg.AppKeys() {
		a := cfg.Apps[k]
		v := list.Check(a.Match, a.FoundAt)
		why := v.Reason
		if why == "" {
			want[k] = target{a.Match, a.Port, v.Programs}
			if !filepath.IsAbs(a.Match) && !slices.Equal(a.FoundAt, v.Programs) {
				a.FoundAt, found = v.Programs, true
			}
			if len(v.Programs) == 0 {
				missing[k] = true
				if !r.missing[k] && r.OpenRedirector != nil {
					r.Logf("note: %s was not found yet (%s). It uses the default network until SplitLink sees it running and has looked for an anti-cheat in its folder", a.Name, a.Match)
				}
			} else if r.missing[k] {
				r.Logf("%s was found: %s", a.Name, strings.Join(v.Programs, ", "))
			}
			continue
		}
		protected[k] = why
		if r.protected[k] == "" {
			r.Logf("PROTECTED: %s is not redirected and its rule is not used: %s. It uses the default network. To move it, change the default network; that also moves every app without a rule and may disconnect a running match", a.Name, why)
		}
	}
	for k := range r.protected {
		if _, back := want[k]; back {
			r.Logf("%s is no longer protected; its rule is used again", cfg.Apps[k].Name)
		}
	}
	r.protected, r.missing = protected, missing
	return want, found
}

// newPrograms looks at managed programs that were started since the last
// time, and reports whether the rules must be applied again: for a program
// that was not found before, or one that has an anti-cheat now.
func (r *Runner) newPrograms() bool {
	byName := map[string][]string{}
	for k, t := range r.managed {
		n := strings.ToLower(filepath.Base(t.match))
		byName[n] = append(byName[n], k)
	}
	if len(byName) == 0 {
		return false
	}
	procs, _ := protect.Processes(func(name string) bool { return byName[strings.ToLower(name)] != nil })
	list, again := ProtectedList(r.shipped, r.cfg), false
	for _, p := range procs {
		id := fmt.Sprintf("%d %s", p.PID, p.Path)
		if p.Path == "" || r.checked[id] {
			continue
		}
		r.checked[id] = true
		protected := list.Program(p.Path) != ""
		for _, k := range byName[strings.ToLower(p.Name)] {
			t := r.managed[k]
			if !config.Matches(t.match, p.Path) {
				continue
			}
			taken := slices.ContainsFunc(t.programs, func(e string) bool { return config.Matches(e, p.Path) })
			if taken == protected || len(t.programs) == 0 {
				again = true
			}
		}
	}
	return again
}

// apply puts new rules in force.
func (r *Runner) apply(ctx context.Context, cfg *config.Config) {
	old := r.cfg
	cfg = cfg.Clone() // sort notes in it where programs are
	want, found := r.sort(cfg)
	r.use(cfg)
	if found {
		for _, k := range keys(want) {
			at := cfg.Apps[k].FoundAt
			if err := r.save(k, func(a *config.App) { a.FoundAt = at }); err != nil {
				r.Logf("WARNING: %s: %v", cfg.Apps[k].Name, err)
			}
		}
	}

	// Apps that stay: only what changed about them, one app at a time.
	for _, k := range keys(want) {
		was, now := old.Apps[k], cfg.Apps[k]
		if have, ok := r.managed[k]; !ok || have.port != want[k].port || was == nil {
			continue
		}
		if was.OnNetworkDown != now.OnNetworkDown {
			d, _ := engine.ParseOnDrop(now.OnNetworkDown)
			if err := r.Engine.SetOnDrop(k, d); err != nil {
				r.Logf("error: %s: %v", now.Name, err)
			}
		}
		if !strings.EqualFold(was.Route, now.Route) {
			r.route(k)
		}
	}

	// Ports. One that another app needs now is closed first; the rest are
	// closed after the redirector has stopped using them.
	needed := map[uint16]bool{}
	for k, t := range want {
		if have, ok := r.managed[k]; !ok || have.port != t.port {
			needed[t.port] = true
		}
	}
	var closeLater []string
	for _, k := range keys(r.managed) {
		have := r.managed[k]
		if t, stays := want[k]; stays && t.port == have.port {
			r.managed[k] = t // the program may have changed
		} else if stays || needed[have.port] {
			r.remove(k)
		} else {
			closeLater = append(closeLater, k)
			delete(r.managed, k)
		}
	}
	for _, k := range keys(want) {
		if _, ok := r.managed[k]; ok {
			continue
		}
		if err := r.add(k, cfg.Apps[k], want[k]); err != nil {
			r.Logf("error: %v. %s is not managed and uses the default network", err, cfg.Apps[k].Name)
		} else {
			r.Logf("%s is managed now: %s", cfg.Apps[k].Name, RouteName(cfg.Apps[k].Route, cfg))
		}
	}
	r.shield()
	r.show()
	r.reload(ctx)
	for _, k := range closeLater {
		r.remove(k)
		if a := old.Apps[k]; a != nil && cfg.Apps[k] == nil {
			r.Logf("%s is no longer managed; it uses the default network", a.Name)
		}
	}
}

// reload restarts the redirector if the managed programs changed.
func (r *Runner) reload(ctx context.Context) {
	if r.redir == nil {
		return
	}
	full, relevant, err := r.redirectorConfig(r.cfg)
	if err != nil { // cannot happen with checked rules
		r.Logf("error: %v", err)
		return
	}
	if bytes.Equal(relevant, r.redirCfg) && r.again.IsZero() {
		return
	}
	began := time.Now()
	r.openGap()
	err = r.redir.Reload(ctx, full)
	r.redirCfg, r.again = relevant, time.Time{}
	switch {
	case ctx.Err() != nil:
	case err != nil:
		if errors.Is(err, redirect.ErrNotReloaded) { // otherwise Watch keeps trying
			r.again = time.Now().Add(5 * time.Second)
		}
		r.Logf("WARNING: the redirector did not restart: %v. Until it runs again, managed apps %s", err, r.meanwhile())
	case full == nil:
		r.closeGap()
		r.Logf("no app is redirected now")
	default:
		r.closeGap()
		r.Logf("restart: the redirector restarted for the new list of apps, which took %.1f s. Managed apps that were connected have to reconnect; meanwhile they %s", time.Since(began).Seconds(), r.meanwhile())
	}
}

// redirectorConfig returns the redirector's configuration (nil if there is
// nothing to redirect), and a version of it with only the exclusions that
// could affect a managed app: other exclusions are not worth a restart.
func (r *Runner) redirectorConfig(cfg *config.Config) (full, relevant []byte, err error) {
	var apps []redirect.App
	bases := map[string]bool{}
	for _, k := range keys(r.managed) {
		t := r.managed[k]
		if len(t.programs) == 0 {
			continue
		}
		apps = append(apps, redirect.App{Name: k, Programs: t.programs, Port: t.port})
		bases[strings.ToLower(filepath.Base(t.match))] = true
	}
	if len(apps) == 0 {
		return nil, nil, nil
	}
	never := ProtectedList(r.shipped, cfg).Programs
	var near []string
	for _, n := range never {
		if bases[strings.ToLower(filepath.Base(n))] {
			near = append(near, n)
		}
	}
	if self, err := os.Executable(); err == nil {
		never = append(never[:len(never):len(never)], self) // our own connections must not come back to us
	}
	if full, err = redirect.BuildConfig(apps, never, "Warning"); err != nil {
		return nil, nil, err
	}
	relevant, err = redirect.BuildConfig(apps, near, "Warning")
	return full, relevant, err
}

func (r *Runner) add(key string, a *config.App, t target) error {
	route, err := engine.ParseRoute(a.Route)
	if err != nil {
		return fmt.Errorf("%s: %w", a.Name, err)
	}
	d, err := engine.ParseOnDrop(a.OnNetworkDown)
	if err != nil {
		return fmt.Errorf("%s: %w", a.Name, err)
	}
	err = r.Engine.Add(engine.App{ID: key, Name: a.Name, Port: a.Port, Route: route, OnDrop: d})
	if errors.Is(err, windows.WSAEADDRINUSE) {
		// Another program has the port. The app must not end up on the
		// wrong network, or keep the others from starting, because of that.
		port := r.cfg.NextPort(engine.PortFree)
		if err = r.Engine.Add(engine.App{ID: key, Name: a.Name, Port: port, Route: route, OnDrop: d}); err == nil {
			r.Logf("WARNING: another program uses port %d, so %s has port %d from now on", a.Port, a.Name, port)
			t.port = port
			if err := r.save(key, func(a *config.App) { a.Port = port }); err != nil {
				r.Logf("WARNING: %s: %v", a.Name, err)
			}
		}
	}
	if err != nil {
		return err
	}
	r.managed[key] = t
	delete(r.waiting, key)
	return nil
}

func (r *Runner) remove(key string) {
	delete(r.managed, key)
	delete(r.waiting, key)
	delete(r.temp, key)
	if err := r.Engine.Remove(key); err != nil && !errors.Is(err, engine.ErrUnknownApp) {
		r.Logf("error: closing the port of %s: %v", key, err)
	}
}

// route moves an app to its saved route. If that network is down the app
// stays where it is and moves when the network connects.
func (r *Runner) route(key string) {
	a := r.cfg.Apps[key]
	delete(r.temp, key)
	to, err := engine.ParseRoute(a.Route)
	if err == nil {
		_, err = r.Engine.Switch(key, to) // the engine reports the move
	}
	defer r.shield()
	if !errors.Is(err, engine.ErrNetworkDown) {
		delete(r.waiting, key)
		if err != nil {
			r.Logf("error: %s: %v", a.Name, err)
		}
		return
	}
	if !r.waiting[key] {
		r.waiting[key] = true
		r.Logf("WARNING: %v. Its saved rule is used as soon as that network connects", err)
	}
}

// Switch moves an app now and saves the rule. If the network is not
// connected nothing changes and the error is engine.ErrNetworkDown.
func (r *Runner) Switch(name string, to engine.Route) (engine.SwitchResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.show()
	key, err := r.find(name)
	if err != nil {
		return engine.SwitchResult{}, err
	}
	res, err := r.Engine.Switch(key, to)
	if err != nil {
		return res, err
	}
	delete(r.waiting, key)
	delete(r.temp, key)
	r.shield()
	return res, r.save(key, func(a *config.App) { a.Route = to.String() })
}

// SwitchTemporarily moves an app until it has been closed; the saved rule
// stays. It also ends if routing stops.
func (r *Runner) SwitchTemporarily(name string, to engine.Route) (engine.SwitchResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.show()
	key, err := r.find(name)
	if err != nil {
		return engine.SwitchResult{}, err
	}
	res, err := r.Engine.Switch(key, to)
	if err != nil {
		return res, err
	}
	delete(r.waiting, key)
	delete(r.temp, key)
	if saved, err := engine.ParseRoute(r.cfg.Apps[key].Route); err != nil || !saved.Equal(to) {
		r.temp[key] = &temporary{to: to}
	}
	r.shield()
	return res, nil
}

// endTemporary returns apps that were closed to their saved routes.
func (r *Runner) endTemporary() {
	if len(r.temp) == 0 {
		return
	}
	names := map[string]bool{}
	for k := range r.temp {
		names[strings.ToLower(filepath.Base(r.managed[k].match))] = true
	}
	procs, err := protect.Processes(func(name string) bool { return names[strings.ToLower(name)] })
	if err != nil {
		return
	}
	for _, k := range keys(r.temp) {
		t, match := r.temp[k], r.managed[k].match
		switch {
		case slices.ContainsFunc(procs, func(p protect.Process) bool {
			return p.Path == "" && strings.EqualFold(p.Name, filepath.Base(match)) || config.Matches(match, p.Path)
		}):
			t.seen, t.gone = true, time.Time{}
		case !t.seen: // not started yet
		case t.gone.IsZero():
			t.gone = time.Now()
		case time.Since(t.gone) >= r.closedFor:
			delete(r.temp, k)
			a := r.cfg.Apps[k]
			to, err := engine.ParseRoute(a.Route)
			if err == nil {
				_, err = r.Engine.Revert(k, to)
			}
			if err != nil {
				r.Logf("error: %s: %v", a.Name, err)
			}
			r.shield()
			r.Logf("%s was closed, so its temporary route ended. Its rule is used again: %s", a.Name, RouteName(a.Route, r.cfg))
		}
	}
}

// SetOnDrop changes what happens when an app's network drops, now and in
// the saved rule.
func (r *Runner) SetOnDrop(name string, d engine.OnDrop) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	key, err := r.find(name)
	if err != nil {
		return err
	}
	if err := r.Engine.SetOnDrop(key, d); err != nil {
		return err
	}
	r.shield()
	return r.save(key, func(a *config.App) { a.OnNetworkDown = d.String() })
}

// Edit changes the rules file and puts it in force at once. A file with a
// mistake in it is not changed.
func (r *Runner) Edit(ctx context.Context, change func(*config.Config) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped {
		return errors.New("routing has stopped")
	}
	defer r.show()
	cfg, err := EditFile(r.path, r.Adapters(), change)
	if err != nil {
		return err
	}
	r.seen, r.settling, r.mistake = FileState(r.path), "", ""
	r.apply(ctx, cfg)
	return nil
}

// EditFile changes the rules file without anything running that uses it.
func EditFile(path string, adapters []netinfo.Adapter, change func(*config.Config) error) (*config.Config, error) {
	cfg, _, err := Load(path, adapters, engine.PortFree)
	if err != nil {
		return nil, fail(api.CodeRulesFile, "%v", err)
	}
	Remember(cfg, adapters)
	if err := change(cfg); err != nil {
		return nil, err
	}
	return cfg, cfg.Save(path)
}

// Mistake is what is wrong with the rules file now, or "". The rules from
// before stay in force meanwhile.
func (r *Runner) Mistake() string { return r.seenAs.Load().mistake }

// Waiting returns the apps whose saved network was not connected when they
// were to be moved to it: they stay where they are until it is.
func (r *Runner) Waiting() map[string]bool { return maps.Clone(r.seenAs.Load().waiting) }

// Temporary returns the routes that are used until their app is closed.
func (r *Runner) Temporary() map[string]string { return maps.Clone(r.seenAs.Load().temporary) }

// Held reports whether managed apps are blocked now because the redirector
// does not run.
func (r *Runner) Held() bool {
	r.gap.Lock()
	defer r.gap.Unlock()
	return r.open
}

func (r *Runner) find(name string) (key string, err error) {
	key = config.AppKey(name)
	a := r.cfg.Apps[key]
	if a == nil {
		return "", unknownApp(name)
	}
	if why := r.protected[key]; why != "" {
		return "", fmt.Errorf("%s is %w (%s): it only follows the default network. Changing that also moves every app without a rule and may disconnect a running match", a.Name, ErrProtected, why)
	}
	return key, nil
}

// save changes one app's rule in the file, which may hold newer changes
// than the rules in force, and in the rules in force.
func (r *Runner) save(key string, set func(a *config.App)) error {
	mine := r.cfg.Clone()
	set(mine.Apps[key])
	r.use(mine)
	f, err := config.Load(r.path)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNotSaved, err)
	}
	a := f.Apps[key]
	if a == nil {
		return fmt.Errorf("%w: the app is no longer in %s", ErrNotSaved, r.path)
	}
	inFile := *a
	set(a)
	if reflect.DeepEqual(*a, inFile) {
		return nil
	}
	if err := f.Save(r.path); err != nil {
		return fmt.Errorf("%w: %v", ErrNotSaved, err)
	}
	return nil
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
