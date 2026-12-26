//go:build windows

package desktop

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"golang.org/x/sys/windows"

	"splitlink/internal/api"
	"splitlink/internal/appinfo"
	"splitlink/internal/config"
	"splitlink/internal/protect"
)

// Program is a program the user could manage.
type Program struct {
	Name string `json:"name"`
	Path string `json:"path"`
	// Protected says why it cannot be managed, or is "".
	Protected string `json:"protected,omitempty"`
	// Rule is the app whose rule covers it already, or "".
	Rule string `json:"rule,omitempty"`
	// AnyVersion: updates put it in a new folder, and a rule covers those.
	AnyVersion bool `json:"anyVersion,omitempty"`
	// WebView: it shows web pages through Microsoft Edge WebView2. That is a
	// program of its own, which goes online for it and has its own rule.
	WebView bool `json:"webView,omitempty"`
}

const webView = "msedgewebview2.exe"

// facts are what is known about programs.
type facts struct {
	list *protect.List
	apps []api.App
	web  map[string]bool // those that use WebView2, by path in lower case
}

func newFacts(p *api.Protection, s *api.Status, procs []protect.Process) facts {
	f := facts{list: protect.Shipped(), web: map[string]bool{}}
	if p != nil {
		f.list = f.list.With(p.Added, p.Removed)
	}
	if s != nil {
		f.apps = s.Apps
	}
	hosts := map[uint32]bool{}
	for _, pr := range procs {
		if strings.EqualFold(pr.Name, webView) {
			hosts[pr.Parent] = true
		}
	}
	for _, pr := range procs {
		if hosts[pr.PID] && !strings.EqualFold(pr.Name, webView) {
			f.web[strings.ToLower(pr.Path)] = true
		}
	}
	return f
}

func (f facts) program(path string) Program {
	p := Program{Name: appinfo.Name(path), Path: path, Protected: f.list.Program(path),
		AnyVersion: config.AnyVersion(path) != path, WebView: f.web[strings.ToLower(path)]}
	for _, a := range f.apps {
		if config.Matches(a.Program, path) {
			p.Rule = a.Name
			break
		}
	}
	return p
}

// Chosen tells about a program the user chose as a file.
func Chosen(path string, p *api.Protection, s *api.Status) *Program {
	procs, _ := protect.Processes(func(name string) bool {
		return strings.EqualFold(name, webView) || strings.EqualFold(name, filepath.Base(path))
	})
	out := newFacts(p, s, procs).program(path)
	return &out
}

// Programs lists the user's running programs. Windows' own are left out;
// they can still be chosen as a file.
func Programs(p *api.Protection, s *api.Status) ([]Program, error) {
	procs, err := protect.Processes(func(string) bool { return true })
	if err != nil {
		return nil, err
	}
	about := newFacts(p, s, procs)
	var mine uint32
	windows.ProcessIdToSessionId(uint32(os.Getpid()), &mine)
	self, _ := os.Executable()
	win, _ := windows.GetWindowsDirectory()
	seen := map[string]bool{strings.ToLower(self): true}
	out := []Program{}
	for _, pr := range procs {
		var session uint32
		key := strings.ToLower(pr.Path)
		if pr.Path == "" || seen[key] || strings.HasPrefix(key, strings.ToLower(win)+`\`) ||
			windows.ProcessIdToSessionId(pr.PID, &session) != nil || session != mine {
			continue
		}
		seen[key] = true
		out = append(out, about.program(pr.Path))
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := strings.ToLower(out[i].Name), strings.ToLower(out[j].Name)
		return a < b || a == b && out[i].Path < out[j].Path
	})
	return out, nil
}

// Icons finds programs' icons, once each.
type Icons struct {
	mu   sync.Mutex
	have map[string]string
}

// Get returns the icon of a program as a data URL, or "". at are places
// where a program given by its file name alone was found.
func (c *Icons) Get(program string, at []string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if u, ok := c.have[program]; ok {
		return u
	}
	places := at
	if len(places) == 0 {
		if st, err := os.Stat(program); err == nil && !st.IsDir() && filepath.IsAbs(program) {
			places = []string{program}
		} else {
			places = protect.Locate(program, nil)
		}
	}
	if len(places) == 0 {
		return "" // it may be found later
	}
	u := ""
	if b, err := appinfo.Icon(places[0], 48); err == nil {
		u = "data:image/png;base64," + base64.StdEncoding.EncodeToString(b)
	}
	if c.have == nil {
		c.have = map[string]string{}
	}
	c.have[program] = u
	return u
}
