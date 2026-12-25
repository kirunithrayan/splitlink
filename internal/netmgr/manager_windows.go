//go:build windows

package netmgr

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"
)

// Manager owns the state directory lock and the current session.
type Manager struct {
	Dir  string
	Opts Options
	// Logf receives progress lines (watch-loop events, warnings).
	Logf func(format string, args ...any)

	lock *Lock
	sess *Session
	last *Snapshot
	// pending holds originals a recovery could not restore yet (adapter
	// unplugged). A new session inherits them so they are never lost.
	pending map[string]SavedIface
	// ddr is the "ignore default routes" flag per "GUID/IPv4|IPv6" as last
	// read from Windows or set by SplitLink. The fast Read cannot see it.
	ddr map[string]bool
}

func ddrKey(guid string, f Family) string { return guid + "/" + f.String() }

// rememberDDR records the flags of an accurate (ReadFull) snapshot.
func (m *Manager) rememberDDR(s *Snapshot) {
	m.ddr = map[string]bool{}
	for _, it := range s.Ifaces {
		for _, f := range Families {
			m.ddr[ddrKey(it.GUID, f)] = it.Fam(f).Setting.DisableDefaultRoutes
		}
	}
}

// overlayDDR copies known flags into a fast snapshot.
func (m *Manager) overlayDDR(s *Snapshot) {
	for i := range s.Ifaces {
		it := &s.Ifaces[i]
		for _, f := range Families {
			if v, ok := m.ddr[ddrKey(it.GUID, f)]; ok {
				it.Fam(f).Setting.DisableDefaultRoutes = v
			}
		}
	}
}

// adaptersChanged reports whether any adapter appeared, disappeared,
// changed up/down state or was re-created (new LUID or ifIndex). Re-created
// interfaces come back with fresh settings, so flags must be re-read.
func adaptersChanged(a, b *Snapshot) bool {
	if a == nil || b == nil {
		return true
	}
	key := func(s *Snapshot) map[string]string {
		m := map[string]string{}
		for _, it := range s.Ifaces {
			m[it.GUID] = fmt.Sprintf("%d/%d/%v/%v/%v", it.LUID, it.IfIndex, it.Up, it.V4.Present, it.V6.Present)
		}
		return m
	}
	ka, kb := key(a), key(b)
	if len(ka) != len(kb) {
		return true
	}
	for g, v := range ka {
		if kb[g] != v {
			return true
		}
	}
	return false
}

// RestoreReport describes the outcome of a restore.
type RestoreReport struct {
	Applied    []Change   // settings written back
	Mismatches []Mismatch // still different after writing (should be empty)
	Missing    []string   // saved adapters not connected now: restore pending
	RoutesGone []RouteKey // default routes present before, absent now
	RoutesNew  []RouteKey // default routes absent before, present now
	Errors     []error
	// Complete is true when every saved setting was verified and the
	// session file was removed.
	Complete bool
}

// Open takes the state-directory lock. If a session file is left over (the
// previous process crashed or was killed), it is restored first and the
// report is returned.
func Open(dir string, logf func(string, ...any)) (*Manager, *RestoreReport, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	l, err := AcquireLock(dir)
	if err != nil {
		return nil, nil, err
	}
	m := &Manager{Dir: dir, Opts: DefaultOptions(), Logf: logf, lock: l}
	old, err := ReadSession(dir)
	if err != nil {
		l.Release()
		return nil, nil, err
	}
	if old == nil {
		return m, nil, nil
	}
	rep := m.restore(old, false)
	m.keepPending(rep)
	return m, &rep, nil
}

// Close releases the lock without restoring (use Stop to restore).
func (m *Manager) Close() { m.lock.Release() }

// Session returns the active session (nil if none).
func (m *Manager) Session() *Session { return m.sess }

// Start makes target (GUID) the default network. Original settings of every
// adapter about to change are written to the session file first.
func (m *Manager) Start(target string) ([]Change, []string, error) {
	if m.sess != nil {
		return nil, nil, errors.New("a session is already active")
	}
	snap, err := ReadFull()
	if err != nil {
		return nil, nil, err
	}
	m.rememberDDR(snap)
	t, ok := snap.Find(target)
	if !ok || !t.Up {
		return nil, nil, fmt.Errorf("network %s is not connected", target)
	}
	changes, notes, err := PlanFromOriginals(snap.Ifaces, m.pending, target, m.Opts)
	if err != nil {
		return nil, nil, err
	}
	m.sess = &Session{Version: 1, PID: os.Getpid(), Started: time.Now(), Target: target, TargetAlias: t.Alias,
		Saved: map[string]SavedIface{}, RoutesBefore: snap.Defaults}
	for g, sv := range m.pending {
		m.sess.Saved[g] = sv // originals from an earlier, not fully restored session
	}
	// Write the session even if nothing changes now, so later changes made
	// by the watch loop are always covered.
	if err := WriteSession(m.Dir, m.sess); err != nil {
		m.sess = nil
		return nil, nil, fmt.Errorf("could not save original settings, nothing was changed: %w", err)
	}
	m.last = snap
	if err := m.apply(snap, changes); err != nil {
		return changes, notes, err
	}
	return changes, notes, nil
}

// Retarget makes another network the default during a session. It plans
// from the saved original settings, so whatever was changed only for the
// old default goes back to its original value. If the new target is not
// connected or cannot be the default, nothing changes and the current
// default stays. Without a session it is Start.
func (m *Manager) Retarget(target string) ([]Change, []string, error) {
	if m.sess == nil {
		return m.Start(target)
	}
	snap, err := ReadFull()
	if err != nil {
		return nil, nil, err
	}
	m.rememberDDR(snap)
	t, ok := snap.Find(target)
	if !ok || !t.Up {
		return nil, nil, fmt.Errorf("network %s is not connected; the default stays %s", target, m.sess.TargetAlias)
	}
	changes, notes, err := PlanFromOriginals(snap.Ifaces, m.sess.Saved, target, m.Opts)
	if err != nil {
		return nil, nil, fmt.Errorf("%w; the default stays %s", err, m.sess.TargetAlias)
	}
	prev, prevAlias := m.sess.Target, m.sess.TargetAlias
	m.sess.Target, m.sess.TargetAlias = target, t.Alias
	if err := WriteSession(m.Dir, m.sess); err != nil {
		m.sess.Target, m.sess.TargetAlias = prev, prevAlias
		return nil, nil, fmt.Errorf("could not save the session, nothing was changed: %w", err)
	}
	m.last = snap
	return changes, notes, m.apply(snap, changes)
}

// apply saves originals for adapters not yet saved (write-ahead), then
// writes the changes.
func (m *Manager) apply(snap *Snapshot, changes []Change) error {
	added := false
	for _, c := range changes {
		if _, ok := m.sess.Saved[c.GUID]; ok {
			continue
		}
		it, ok := snap.Find(c.GUID)
		if !ok {
			continue
		}
		m.sess.Saved[c.GUID] = SaveOriginal(*it)
		added = true
	}
	if added {
		if err := WriteSession(m.Dir, m.sess); err != nil {
			return fmt.Errorf("could not save original settings, nothing was changed: %w", err)
		}
	}
	var errs []error
	for _, c := range changes {
		it, ok := snap.Find(c.GUID)
		if !ok {
			continue
		}
		if err := ApplySetting(it.LUID, c.Family, c.To); err != nil {
			errs = append(errs, fmt.Errorf("%s %s: %w", c.Alias, c.Family, err))
			continue
		}
		if m.ddr != nil {
			m.ddr[ddrKey(c.GUID, c.Family)] = c.To.DisableDefaultRoutes
		}
	}
	return errors.Join(errs...)
}

// Reconcile is one watch-loop step: it notices adapters that left, came
// back or changed address, and re-applies the plan if anything drifted
// (a new adapter with a lower metric, an interface recreated on replug).
func (m *Manager) Reconcile() ([]Change, error) {
	if m.sess == nil {
		return nil, nil
	}
	snap, err := Read()
	if err != nil {
		return nil, err
	}
	if adaptersChanged(m.last, snap) {
		if full, err := ReadFull(); err == nil {
			snap = full
			m.rememberDDR(snap)
		} else {
			m.Logf("watch: could not re-read interface flags: %v", err)
			m.overlayDDR(snap)
		}
	} else {
		m.overlayDDR(snap)
	}
	m.reportEvents(m.last, snap)
	m.last = snap
	changes, _, err := PlanFromOriginals(snap.Ifaces, m.sess.Saved, m.sess.Target, m.Opts)
	if err != nil || len(changes) == 0 {
		return nil, err
	}
	return changes, m.apply(snap, changes)
}

func (m *Manager) reportEvents(prev, cur *Snapshot) {
	if prev == nil {
		return
	}
	upSet := func(s *Snapshot) map[string]Iface {
		out := map[string]Iface{}
		for _, it := range s.Ifaces {
			if it.Up && (it.V4.HasDefault || it.V6.HasDefault) {
				out[it.GUID] = it
			}
		}
		return out
	}
	a, b := upSet(prev), upSet(cur)
	for g, it := range a {
		if _, ok := b[g]; !ok {
			if g == m.sess.Target {
				m.Logf("Default network %s disconnected. Windows falls back to the other networks until it returns.", it.Alias)
			} else {
				m.Logf("%s disconnected.", it.Alias)
			}
		}
	}
	for g, it := range b {
		if _, ok := a[g]; !ok {
			if g == m.sess.Target {
				m.Logf("Default network %s is back.", it.Alias)
			} else {
				m.Logf("%s connected.", it.Alias)
			}
		}
	}
	for g := range b {
		pa, ok1 := prev.Adapter(g)
		ca, ok2 := cur.Adapter(g)
		if !ok1 || !ok2 {
			continue
		}
		p4, _ := pa.SourceIPv4()
		c4, _ := ca.SourceIPv4()
		if p4 != c4 {
			m.Logf("%s IPv4 address changed: %s -> %s (metrics are per interface, nothing to redo).", ca.Alias, p4, c4)
		}
	}
}

// Watch runs Reconcile every interval until ctx ends, logging what it
// re-applies.
func (m *Manager) Watch(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		applied, err := m.Reconcile()
		if err != nil {
			m.Logf("watch: %v", err)
		}
		for _, c := range applied {
			m.Logf("re-applied %s", c.String())
		}
	}
}

// Stop restores every saved setting, verifies it, and releases the lock.
func (m *Manager) Stop() RestoreReport {
	defer m.lock.Release()
	return m.Restore()
}

// Restore puts every saved setting back, verifies it and ends the session,
// but keeps the lock, so that another session can be started.
func (m *Manager) Restore() RestoreReport { return m.end(false) }

// RestoreAtShutdown is Restore for when Windows shuts down. PowerShell,
// which reads the "ignore default routes" flags, does not work any more then
// (measured 2026-12-25), so they are taken as last known, and a program runs
// only if a flag has to be put back. What fails stays in the session file for
// the next start; a restart clears these settings anyway.
func (m *Manager) RestoreAtShutdown() RestoreReport { return m.end(true) }

func (m *Manager) end(shutdown bool) RestoreReport {
	if m.sess == nil {
		return RestoreReport{Complete: true}
	}
	rep := m.restore(m.sess, shutdown)
	m.sess = nil
	m.keepPending(rep)
	return rep
}

// keepPending remembers what a restore could not put back yet.
func (m *Manager) keepPending(rep RestoreReport) {
	m.pending = nil
	if !rep.Complete {
		if left, _ := ReadSession(m.Dir); left != nil {
			m.pending = left.Saved
		}
	}
}

// RestorePending tries again what an earlier restore could not finish,
// once an adapter it was waiting for is connected. ok is false if there was
// nothing to do.
func (m *Manager) RestorePending() (rep RestoreReport, ok bool) {
	if m.sess != nil || len(m.pending) == 0 {
		return rep, false
	}
	snap, err := Read()
	if err != nil {
		return rep, false
	}
	back := false
	for g := range m.pending {
		_, here := snap.Find(g)
		back = back || here
	}
	if !back {
		return rep, false
	}
	left, err := ReadSession(m.Dir)
	if err != nil || left == nil {
		return rep, false
	}
	rep = m.restore(left, false)
	m.keepPending(rep)
	return rep, true
}

// Tests replace these: they bring networks of their own.
var (
	readFast = Read
	readFull = ReadFull
)

// readKnown is a fast read with the flags as last known.
func (m *Manager) readKnown() (*Snapshot, error) {
	snap, err := readFast()
	if err == nil {
		m.overlayDDR(snap)
	}
	return snap, err
}

// restore writes back every saved setting of s, verifies the result from a
// fresh read, and removes the session file only when nothing is left to do.
func (m *Manager) restore(s *Session, shutdown bool) RestoreReport {
	var rep RestoreReport
	read := readFull
	if shutdown {
		read = m.readKnown
	}
	snap, err := read()
	if err != nil {
		rep.Errors = append(rep.Errors, err)
		return rep
	}
	for _, sv := range s.SavedList() {
		it, ok := snap.Find(sv.GUID)
		if !ok {
			continue // reported as missing by Compare below
		}
		for _, f := range Families {
			want := sv.Fam(f)
			cf := it.Fam(f)
			if want == nil || !cf.Present || cf.Setting.Same(*want) {
				continue
			}
			var err error
			if shutdown && cf.Setting.DisableDefaultRoutes == want.DisableDefaultRoutes {
				_, err = setMetric(it.LUID, f, *want)
			} else {
				err = ApplySetting(it.LUID, f, *want)
			}
			if err != nil {
				rep.Errors = append(rep.Errors, fmt.Errorf("%s %s: %w", sv.Alias, f, err))
				continue
			}
			if m.ddr != nil {
				m.ddr[ddrKey(sv.GUID, f)] = want.DisableDefaultRoutes
			}
			rep.Applied = append(rep.Applied, Change{GUID: sv.GUID, Alias: sv.Alias, Family: f, From: cf.Setting, To: *want,
				Reason: "restore original"})
		}
	}

	// Verify from a fresh read.
	after, err := read()
	if err != nil {
		rep.Errors = append(rep.Errors, err)
		return rep
	}
	rep.Mismatches, rep.Missing = Compare(s.Saved, after.Ifaces)
	rep.RoutesGone, rep.RoutesNew = DiffRoutes(s.RoutesBefore, after.Defaults)

	// Keep only what still needs restoring, so the next launch retries it.
	keep := map[string]SavedIface{}
	for g, sv := range s.Saved {
		cur, ok := after.Find(g)
		if !ok {
			keep[g] = sv
			continue
		}
		for _, f := range Families {
			w := sv.Fam(f)
			if w == nil {
				continue
			}
			if cf := cur.Fam(f); !cf.Present || !cf.Setting.Same(*w) {
				keep[g] = sv
			}
		}
	}
	if len(keep) == 0 && len(rep.Errors) == 0 {
		if err := RemoveSession(m.Dir); err != nil {
			rep.Errors = append(rep.Errors, err)
		} else {
			rep.Complete = true
		}
		return rep
	}
	pending := *s
	pending.Saved = keep
	if err := WriteSession(m.Dir, &pending); err != nil {
		rep.Errors = append(rep.Errors, err)
	}
	return rep
}

// Describe returns human lines for a restore report.
func (r RestoreReport) Describe() []string {
	var out []string
	for _, c := range r.Applied {
		out = append(out, fmt.Sprintf("restored %s %s: %s -> %s", c.Alias, c.Family, c.From, c.To))
	}
	for _, e := range r.Errors {
		out = append(out, "ERROR: "+e.Error())
	}
	for _, mm := range r.Mismatches {
		out = append(out, "NOT RESTORED: "+mm.String())
	}
	if len(r.Missing) > 0 {
		out = append(out, fmt.Sprintf("pending: %s not connected; its original settings are kept in the session file and restored the next time SplitLink starts while it is connected",
			strings.Join(slices.Compact(r.Missing), ", ")))
	}
	if r.Complete {
		out = append(out, "verified: every saved setting matches its original value")
	}
	for _, g := range r.RoutesGone {
		out = append(out, "route difference (gone since start): "+g.String())
	}
	for _, a := range r.RoutesNew {
		out = append(out, "route difference (new since start): "+a.String())
	}
	if len(r.RoutesGone) == 0 && len(r.RoutesNew) == 0 {
		out = append(out, "verified: default routes match the snapshot taken before any change")
	} else {
		out = append(out, "SplitLink never edits routes; route differences come from Windows (DHCP renewals, adapters plugged or unplugged)")
	}
	return out
}
