//go:build windows

package protect

import (
	"path/filepath"
	"sort"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Process is one running program.
type Process struct {
	PID  uint32
	Name string // file name
	Path string // full path, "" if Windows does not allow reading it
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
			out = append(out, Process{PID: e.ProcessID, Name: name, Path: imagePath(e.ProcessID)})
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

// App says why a managed app must not be redirected, or "". match is what
// the app's rule holds: a file name, a full path, or a path with
// wildcards. located is false if the program could not be found on disk,
// so only its name could be checked.
func (l *List) App(match string) (reason string, located bool) {
	if r := l.Program(filepath.Base(match)); r != "" {
		return r, true
	}
	paths := map[string]bool{}
	if filepath.IsAbs(match) && !strings.Contains(match, "**") {
		found, _ := filepath.Glob(match) // also handles a path without wildcards
		for _, p := range found {
			paths[p] = true
		}
	}
	procs, _ := Processes(func(name string) bool {
		ok, _ := filepath.Match(strings.ToLower(filepath.Base(match)), strings.ToLower(name))
		return ok
	})
	for _, p := range procs {
		if p.Path != "" {
			paths[p.Path] = true
		}
	}
	sorted := make([]string, 0, len(paths))
	for p := range paths {
		sorted = append(sorted, p)
	}
	sort.Strings(sorted)
	for _, p := range sorted {
		if r := l.Program(p); r != "" {
			return r, true
		}
	}
	return "", len(paths) > 0
}

// Running names the anti-cheats and protected programs running now.
func (l *List) Running() []string {
	seen := map[string]bool{}
	names := map[string]string{}
	for _, p := range l.Programs {
		names[strings.ToLower(p)] = p
	}
	for p, ac := range l.AntiCheatProcesses {
		names[strings.ToLower(p)] = ac
	}
	Processes(func(name string) bool {
		if n, ok := names[strings.ToLower(name)]; ok {
			seen[n] = true
		}
		return false
	})
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
