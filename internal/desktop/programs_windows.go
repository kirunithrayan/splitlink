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
	"splitlink/internal/protect"
)

// Program is a running program the user could manage.
type Program struct {
	Name string `json:"name"`
	Path string `json:"path"`
	// Protected says why it cannot be managed, or is "".
	Protected string `json:"protected,omitempty"`
}

// Programs lists the user's running programs. Windows' own are left out;
// they can still be chosen as a file.
func Programs(p *api.Protection) ([]Program, error) {
	procs, err := protect.Processes(func(string) bool { return true })
	if err != nil {
		return nil, err
	}
	list := protect.Shipped()
	if p != nil {
		list = list.With(p.Added, p.Removed)
	}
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
		out = append(out, Program{Name: appinfo.Name(pr.Path), Path: pr.Path, Protected: list.Program(pr.Path)})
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
