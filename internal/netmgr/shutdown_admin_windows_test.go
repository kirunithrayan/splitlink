//go:build windows && admin

package netmgr

import (
	"errors"
	"testing"
)

// The real settings, put back as if Windows were shutting down: PowerShell
// gives no answer.
func TestAdminRestoreAtShutdown(t *testing.T) {
	before, err := ReadFull()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { readFull = ReadFull }()
	tried := 0
	for _, target := range before.Ifaces {
		if !target.Up || !target.V4.HasDefault {
			continue
		}
		tried++
		dir := t.TempDir()
		m, left, err := Open(dir, t.Logf)
		if err != nil || left != nil {
			t.Fatal(left, err)
		}
		changes, _, err := m.Start(target.GUID)
		if err != nil {
			t.Errorf("%s: %v", target.Alias, err)
		}
		readFull = func() (*Snapshot, error) { return nil, errors.New("exit status 1") }
		rep := m.RestoreAtShutdown()
		readFull = ReadFull
		m.Close()
		t.Logf("%s: %d changes, then %q", target.Alias, len(changes), rep.Describe())
		if len(changes) == 0 || len(rep.Applied) != len(changes) || !rep.Complete {
			t.Errorf("%s: not everything was put back", target.Alias)
		}
		// What Windows itself says now.
		after, err := ReadFull()
		if err != nil {
			t.Fatal(err)
		}
		for _, was := range before.Ifaces {
			now, ok := after.Find(was.GUID)
			for _, f := range Families {
				if w := was.Fam(f); ok && w.Present && now.Fam(f).Present && !now.Fam(f).Setting.Same(w.Setting) {
					t.Errorf("%s: %s %s is %v, was %v", target.Alias, was.Alias, f, now.Fam(f).Setting, w.Setting)
				}
			}
		}
		// If something was left, the normal way puts it back.
		m, left, err = Open(dir, t.Logf)
		if err != nil {
			t.Fatal(err)
		}
		m.Close()
		if left != nil {
			t.Errorf("%s: the next start finds a session that did not end: %q", target.Alias, left.Describe())
		}
	}
	if tried == 0 {
		t.Skip("no network is connected")
	}
}
