package netmgr

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// SavedIface holds the original settings of one adapter, captured before
// SplitLink changed anything on it. A nil family means that family had no
// IP interface and is not touched.
type SavedIface struct {
	GUID    string   `json:"guid"`
	Alias   string   `json:"alias"`
	IfIndex uint32   `json:"ifIndex"`
	V4      *Setting `json:"ipv4,omitempty"`
	V6      *Setting `json:"ipv6,omitempty"`
}

// Fam returns the saved setting of one family (nil if none).
func (s SavedIface) Fam(f Family) *Setting {
	if f == V4 {
		return s.V4
	}
	return s.V6
}

// SaveOriginal builds a SavedIface from an adapter's current state.
func SaveOriginal(i Iface) SavedIface {
	s := SavedIface{GUID: i.GUID, Alias: i.Alias, IfIndex: i.IfIndex}
	if i.V4.Present {
		v := i.V4.Setting
		s.V4 = &v
	}
	if i.V6.Present {
		v := i.V6.Setting
		s.V6 = &v
	}
	return s
}

// RouteKey identifies a default route for before/after comparison.
type RouteKey struct {
	Family      Family     `json:"family"`
	GUID        string     `json:"guid"`
	Alias       string     `json:"alias"`
	NextHop     netip.Addr `json:"nextHop"`
	RouteMetric uint32     `json:"routeMetric"`
}

func (r RouteKey) String() string {
	return fmt.Sprintf("%s default via %s on %s (route metric %d)", r.Family, r.NextHop, r.Alias, r.RouteMetric)
}

// DiffRoutes returns routes only in before (gone) and only in after (added).
func DiffRoutes(before, after []RouteKey) (gone, added []RouteKey) {
	key := func(r RouteKey) string {
		return fmt.Sprintf("%d|%s|%s|%d", r.Family, r.GUID, r.NextHop, r.RouteMetric)
	}
	in := func(list []RouteKey) map[string]bool {
		m := map[string]bool{}
		for _, r := range list {
			m[key(r)] = true
		}
		return m
	}
	b, a := in(before), in(after)
	for _, r := range before {
		if !a[key(r)] {
			gone = append(gone, r)
		}
	}
	for _, r := range after {
		if !b[key(r)] {
			added = append(added, r)
		}
	}
	return gone, added
}

// Session is the on-disk record of a running (or crashed) default-network
// session. It is written before any setting is changed, so a crash at any
// point leaves enough information to restore.
type Session struct {
	Version      int                   `json:"version"`
	PID          int                   `json:"pid"`
	Started      time.Time             `json:"started"`
	Target       string                `json:"targetGuid"`
	TargetAlias  string                `json:"targetAlias"`
	Saved        map[string]SavedIface `json:"saved"`
	RoutesBefore []RouteKey            `json:"defaultRoutesBefore"`
}

// SessionFile is the session file name inside the state directory.
const SessionFile = "session.json"

// SavePath returns the session file path for a state directory.
func SavePath(dir string) string { return filepath.Join(dir, SessionFile) }

// WriteSession writes the session atomically: a temp file is written and
// flushed to disk, then renamed over the old one, so a crash never leaves
// a half-written file.
func WriteSession(dir string, s *Session) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := SavePath(dir) + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, SavePath(dir))
}

// ReadSession loads the session file. It returns (nil, nil) if there is none.
func ReadSession(dir string) (*Session, error) {
	b, err := os.ReadFile(SavePath(dir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s Session
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("session file %s is damaged: %w", SavePath(dir), err)
	}
	if s.Saved == nil {
		s.Saved = map[string]SavedIface{}
	}
	return &s, nil
}

// RemoveSession deletes the session file.
func RemoveSession(dir string) error {
	err := os.Remove(SavePath(dir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// SavedList returns saved interfaces sorted by alias, for display.
func (s *Session) SavedList() []SavedIface {
	out := make([]SavedIface, 0, len(s.Saved))
	for _, v := range s.Saved {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Alias < out[j].Alias })
	return out
}
