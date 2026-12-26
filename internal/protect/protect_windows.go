//go:build windows

package protect

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"splitlink/internal/config"
)

// Process is one running program.
type Process struct {
	PID    uint32
	Parent uint32 // who started it; may have ended
	Name   string // file name
	Path   string // full path, "" if Windows does not allow reading it
}

// Processes lists the running programs whose file name keep accepts.
func Processes(keep func(name string) bool) ([]Process, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	var out []Process
	e := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		if name := windows.UTF16ToString(e.ExeFile[:]); keep(name) {
			out = append(out, Process{PID: e.ProcessID, Parent: e.ParentProcessID, Name: name, Path: imagePath(e.ProcessID)})
		}
	}
	return out, nil
}

func imagePath(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 1024)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

// Verdict is what Check found out about a managed app.
type Verdict struct {
	// Reason says why the app must not be redirected, or is "".
	Reason string
	// Programs may be redirected: their folders have been checked. Each is
	// a full path, or the rule's own pattern. It is empty if the program
	// was not found, because an anti-cheat next to it would be missed.
	Programs []string
	// Found are the copies of the program, also protected ones.
	Found []string
}

// Located is false if no copy of the program was found.
func (v Verdict) Located() bool { return len(v.Found) > 0 }

// Check looks for the programs a rule matches and for anti-cheats near
// them. match is what the rule holds: a file name, a full path, or a path
// with wildcards. known are places where a program matched by name was
// found before. A file name covers every copy that was found and is not
// protected; a protected copy is left out.
func (l *List) Check(match string, known []string) Verdict {
	if r := l.Program(match); r != "" { // on the list as written
		return Verdict{Reason: r}
	}
	var clean []string
	reason := ""
	v := Verdict{Found: Locate(match, known)}
	for _, p := range v.Found {
		if r := l.Program(p); r == "" {
			clean = append(clean, p)
		} else if reason == "" {
			reason = r
		}
	}
	switch {
	case !filepath.IsAbs(match):
		v.Programs = clean
		if len(clean) == 0 {
			v.Reason = reason
		}
	case reason != "":
		v.Reason = reason
	case v.Located() || !strings.ContainsAny(match, "*?"):
		v.Programs = []string{match}
	}
	return v
}

// App is Check for callers that only need to know whether an app may be
// managed.
func (l *List) App(match string) (reason string, located bool) {
	v := l.Check(match, nil)
	return v.Reason, v.Located() || v.Reason != ""
}

// Locate returns the existing programs a rule matches, sorted: those on
// disk where match says, running ones, and for a bare file name also those
// in known, on the PATH and registered with Windows ("App Paths").
func Locate(match string, known []string) []string {
	paths := map[string]string{}
	try := func(p string) {
		if st, err := os.Stat(p); err == nil && !st.IsDir() && config.Matches(match, p) {
			// Windows spells one path in several ways (C:\WINDOWS and
			// C:\Windows). The first spelling stays, so that known
			// programs do not look new.
			if key := strings.ToLower(p); paths[key] == "" {
				paths[key] = p
			}
		}
	}
	if filepath.IsAbs(match) {
		files, _ := OnDisk(match)
		for _, p := range files {
			try(p)
		}
	} else {
		for _, p := range known {
			try(p)
		}
		for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
			if filepath.IsAbs(dir) {
				try(filepath.Join(dir, match))
			}
		}
		for _, root := range []registry.Key{registry.CURRENT_USER, registry.LOCAL_MACHINE} {
			k, err := registry.OpenKey(root, `SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\`+match, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			if p, _, err := k.GetStringValue(""); err == nil {
				if long, err := registry.ExpandString(strings.Trim(p, `"`)); err == nil {
					try(long)
				}
			}
			k.Close()
		}
	}
	procs, _ := Processes(func(name string) bool { return strings.EqualFold(name, filepath.Base(match)) })
	for _, p := range procs {
		if p.Path != "" {
			try(p.Path)
		}
	}
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i]) < strings.ToLower(out[j]) })
	return out
}

// OnDisk lists the files at match, a full path that may hold wildcards. It
// takes much less time than Locate, which also looks at what is running. An
// error means that there may be more: a drive is not connected, or a folder may
// not be read. Names are compared like Windows does; filepath.Glob would miss
// App-2 for app-*.
func OnDisk(match string) (files []string, err error) {
	note := func(e error) {
		if e != nil && !errors.Is(e, fs.ErrNotExist) {
			err = e
		}
	}
	root := filepath.VolumeName(match) + `\`
	if _, err := os.Stat(root); err != nil {
		return nil, err
	}
	at := []string{root}
	for _, part := range strings.Split(strings.TrimPrefix(match, root), `\`) {
		var next []string
		for _, dir := range at {
			if !strings.ContainsAny(part, "*?") {
				next = append(next, filepath.Join(dir, part))
				continue
			}
			entries, e := os.ReadDir(dir)
			note(e)
			for _, e := range entries {
				if config.MatchName(part, e.Name()) {
					next = append(next, filepath.Join(dir, e.Name()))
				}
			}
		}
		at = next
	}
	for _, p := range at {
		st, e := os.Stat(p)
		if note(e); e == nil && !st.IsDir() {
			files = append(files, p)
		}
	}
	return files, err
}

// Running names the anti-cheats and protected programs running now.
func (l *List) Running() []string {
	seen := map[string]bool{}
	antiCheats, programs := map[string]string{}, map[string]bool{}
	for p, ac := range l.AntiCheatProcesses {
		antiCheats[strings.ToLower(p)] = ac
	}
	for _, p := range l.Programs {
		programs[strings.ToLower(filepath.Base(p))] = true
	}
	procs, _ := Processes(func(name string) bool {
		if ac, ok := antiCheats[strings.ToLower(name)]; ok {
			seen[ac] = true
		}
		return programs[strings.ToLower(name)]
	})
	for _, p := range procs {
		at := p.Path
		if at == "" {
			at = p.Name
		}
		if slices.ContainsFunc(l.Programs, func(e string) bool { return config.Matches(e, at) }) {
			seen[p.Name] = true
		}
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
