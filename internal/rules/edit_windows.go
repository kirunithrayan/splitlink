//go:build windows

package rules

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"splitlink/internal/api"
	"splitlink/internal/config"
	"splitlink/internal/engine"
	"splitlink/internal/netinfo"
	"splitlink/internal/protect"
)

// Editor carries out the commands that change the rules, or read them. The
// service and the command line both use it, so a rule is checked the same
// way whichever is used.
type Editor struct {
	Shipped  *protect.List
	Adapters []netinfo.Adapter
	Free     func(port uint16) bool
}

func fail(code, format string, a ...any) error {
	return &api.Error{Code: code, Text: fmt.Sprintf(format, a...)}
}

// AsError gives any error a code.
func AsError(err error) *api.Error {
	var e *api.Error
	switch {
	case errors.As(err, &e):
		return e
	case errors.Is(err, ErrProtected):
		return &api.Error{Code: api.CodeProtected, Text: err.Error()}
	case errors.Is(err, engine.ErrNetworkDown):
		return &api.Error{Code: api.CodeNetworkDown, Text: err.Error()}
	}
	return &api.Error{Code: api.CodeFailed, Text: err.Error()}
}

// Reads reports whether a command only reads the rules.
func Reads(cmd string) bool {
	return cmd == api.CmdExport || cmd == api.CmdCheckRules || cmd == api.CmdProtected
}

// Edits reports whether Do knows a command.
func Edits(cmd string) bool {
	switch cmd {
	case api.CmdSwitch, api.CmdOnDrop, api.CmdAddApp, api.CmdRemoveApp, api.CmdProtect, api.CmdUnprotect,
		api.CmdNameNetwork, api.CmdImport, api.CmdExport, api.CmdCheckRules, api.CmdProtected:
		return true
	}
	return false
}

// Do carries out one command on cfg, which must be saved afterwards. After
// an error cfg may be half changed and must not be used.
func (e Editor) Do(cfg *config.Config, q api.Request) (*api.Response, error) {
	out := &api.Response{}
	switch q.Cmd {
	case api.CmdSwitch:
		if q.Temporary {
			return nil, fail(api.CodeFailed, "a temporary route needs routing to run. Nothing was changed")
		}
		r, err := ResolveRoute(q.Route, e.Adapters, cfg)
		if err != nil {
			return nil, fail(api.CodeUnknown, "%v", err)
		}
		for _, name := range q.Apps {
			a, err := e.app(cfg, name)
			if err != nil {
				return nil, err
			}
			a.Route = r.String()
			out.Moves = append(out.Moves, api.Move{App: a.Name})
		}

	case api.CmdOnDrop:
		a, err := e.app(cfg, q.App)
		if err != nil {
			return nil, err
		}
		if err := setDrop(a, q.OnDrop); err != nil {
			return nil, err
		}
		out.App = AppInfo(a, cfg)

	case api.CmdAddApp:
		a, err := e.add(cfg, strings.TrimSpace(q.App), strings.TrimSpace(q.Program))
		if err != nil {
			return nil, err
		}
		if q.Route != "" {
			r, err := ResolveRoute(q.Route, e.Adapters, cfg)
			if err != nil {
				return nil, fail(api.CodeUnknown, "%v", err)
			}
			a.Route = r.String()
		}
		if q.OnDrop != "" {
			if err := setDrop(a, q.OnDrop); err != nil {
				return nil, err
			}
		}
		v := ProtectedList(e.Shipped, cfg).Check(a.Match, nil)
		out.App, out.Missing = AppInfo(a, cfg), !v.Located()
		if len(v.Programs) != 1 || v.Programs[0] != a.Match {
			out.Found = v.Programs
		}

	case api.CmdRemoveApp:
		a, ok := cfg.App(q.App)
		if !ok {
			return nil, unknownApp(q.App)
		}
		out.App = AppInfo(a, cfg)
		cfg.RemoveApp(q.App)

	case api.CmdProtected:
		list := ProtectedList(e.Shipped, cfg)
		some := func(s []string) []string { return append([]string{}, s...) } // never null
		antiCheats := map[string]bool{}
		for _, n := range list.AntiCheatFiles {
			antiCheats[n] = true
		}
		out.Protection = &api.Protection{Shipped: some(e.Shipped.Programs), Added: some(cfg.Protected.Add),
			Removed: some(cfg.Protected.Remove), AntiCheats: keys(antiCheats), Running: some(list.Running())}

	case api.CmdProtect:
		added, err := Protect(e.Shipped, cfg, q.Program)
		if err != nil {
			return nil, fail(api.CodeBadRequest, "%v", err)
		}
		out.Unchanged = !added
		list := ProtectedList(e.Shipped, cfg)
		for _, k := range cfg.AppKeys() {
			if why, _ := list.App(cfg.Apps[k].Match); why != "" {
				out.Affected = append(out.Affected, cfg.Apps[k].Name)
			}
		}

	case api.CmdUnprotect:
		ours, err := Unprotect(e.Shipped, cfg, q.Program)
		if err != nil {
			return nil, fail(api.CodeUnknown, "%v", err)
		}
		out.Shipped = ours

	case api.CmdNameNetwork:
		a, err := ResolveNetwork(q.Network, e.Adapters, cfg)
		if err != nil {
			known, ok := ResolveKnown(q.Network, cfg)
			if !ok {
				return nil, fail(api.CodeUnknown, "%v", err)
			}
			a = known
		}
		if err := cfg.SetNickname(a.GUID, a.Alias, a.Description, q.Nickname); err != nil {
			return nil, fail(api.CodeBadRequest, "%v", err)
		}
		out.Network = &api.Network{GUID: a.GUID, Name: NetworkName(a.GUID, cfg), Nickname: cfg.Nickname(a.GUID), Adapter: a.Alias}

	case api.CmdExport:
		b, err := Export(cfg)
		if err != nil {
			return nil, err
		}
		out.Rules, out.Count = string(b), len(cfg.Apps)

	case api.CmdCheckRules:
		out.Count = len(cfg.Apps)

	case api.CmdImport:
		n, rep, err := Import(cfg, e.Shipped, []byte(q.Rules), ImportOptions{
			Adapters: e.Adapters, Networks: q.Networks, Replace: q.Replace, Free: e.Free})
		if err != nil {
			return nil, fail(api.CodeBadRequest, "%v", err)
		}
		*cfg = *n
		out.Imported = &api.Imported{Added: rep.Added, Changed: rep.Changed, Same: rep.Same,
			Removed: rep.Removed, Protected: rep.Protected, Refused: rep.Refused}
		out.Unchanged = len(rep.Added)+len(rep.Changed)+len(rep.Removed)+len(rep.Protected) == 0

	default:
		return nil, fail(api.CodeBadRequest, "%s does not change the rules", q.Cmd)
	}
	return out, nil
}

// add gives a program a rule, which also covers its other versions. If there
// is a rule of that name for another version, or for a program that is gone,
// the new program takes its place and the rule keeps its port.
func (e Editor) add(cfg *config.Config, name, program string) (*config.App, error) {
	list, match := ProtectedList(e.Shipped, cfg), config.AnyVersion(program)
	for _, m := range slices.Compact([]string{program, match}) { // an anti-cheat can come with another version
		if why, _ := list.App(m); why != "" {
			return nil, protectedError(name, why)
		}
	}
	if a := cfg.Clash(program, nil); a != nil {
		return nil, fail(api.CodeBadRequest, "%s is already managed as %q", program, a.Name)
	}
	if a, ok := cfg.App(name); ok && config.CheckApp(match) == nil {
		if v := list.Check(a.Match, a.FoundAt); v.Reason == "" && (!v.Located() || config.Matches(match, a.Match)) {
			if other := cfg.Clash(match, a); other != nil {
				return nil, fail(api.CodeBadRequest, "%s is managed as %q, too, in another version. Remove one of them first", name, other.Name)
			}
			a.Match, a.FoundAt = match, nil
			return a, nil
		}
	}
	a, err := cfg.AddApp(name, match, e.Free)
	if err != nil {
		return nil, fail(api.CodeBadRequest, "%v", err)
	}
	return a, nil
}

// app finds an app whose rule may be changed.
func (e Editor) app(cfg *config.Config, name string) (*config.App, error) {
	a, ok := cfg.App(name)
	if !ok {
		return nil, unknownApp(name)
	}
	if v := ProtectedList(e.Shipped, cfg).Check(a.Match, a.FoundAt); v.Reason != "" {
		return nil, protectedError(a.Name, v.Reason)
	}
	return a, nil
}

func unknownApp(name string) error {
	return fail(api.CodeUnknown, "no managed app called %q", name)
}

func protectedError(name, why string) error {
	return fail(api.CodeProtected, "%s is protected and is never redirected: %s. It always uses the default network. To move it, change the default network; that also moves every app without a rule and may disconnect a running match", name, why)
}

func setDrop(a *config.App, s string) error {
	d, err := engine.ParseOnDrop(s)
	if err != nil {
		return fail(api.CodeBadRequest, "%v", err)
	}
	a.OnNetworkDown = d.String()
	return nil
}

// AppInfo is what is saved about an app.
func AppInfo(a *config.App, cfg *config.Config) *api.App {
	d, _ := engine.ParseOnDrop(a.OnNetworkDown)
	return &api.App{Name: a.Name, Program: a.Match, FoundAt: a.FoundAt, Port: a.Port, Route: a.Route, RouteName: RouteName(a.Route, cfg), OnDrop: d.String()}
}

// DoWithBackup is Do for the rules in path. Before an import changes
// anything, the rules from before are kept next to the file.
func DoWithBackup(e Editor, cfg *config.Config, q api.Request, path string) (*api.Response, error) {
	before := cfg.Clone()
	out, err := e.Do(cfg, q)
	if err != nil || q.Cmd != api.CmdImport || out.Unchanged {
		return out, err
	}
	backup := filepath.Join(filepath.Dir(path), "config-before-import.json")
	if err := before.Save(backup); err != nil {
		return nil, err
	}
	out.Notes = append(out.Notes, "Your earlier rules are in "+backup)
	return out, nil
}
