// Package redirect sends chosen programs' traffic to their SplitLink ports
// with ProxiFyre, which must be installed separately. It writes
// ProxiFyre's configuration, starts and stops its service, and puts back
// whatever was there before.
package redirect

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// App is one program to redirect.
type App struct {
	Name string
	// Match is a file name ("chat.exe"), a full path, or a full path with
	// * or ? in its folder names.
	Match string
	Port  uint16
}

type pfRule struct {
	AppNames  []string `json:"appNames"`
	Endpoint  string   `json:"socks5ProxyEndpoint"`
	Transport string   `json:"socks5Transport"`
	Protocols []string `json:"supportedProtocols"`
	Families  []string `json:"supportedAddressFamilies"`
}

type pfConfig struct {
	LogLevel  string   `json:"logLevel"`
	BypassLan bool     `json:"bypassLan"`
	Proxies   []pfRule `json:"proxies"`
	Excludes  []string `json:"excludes"`
}

// BuildConfig writes ProxiFyre's configuration: one rule per app, each to
// its own port. never lists programs that must not be redirected whatever
// the rules say: file names or full paths.
//
// Managed apps use IPv4 only. ProxiFyre accepts an app's connection before
// it asks the port, so on a network without IPv6 the app would see its IPv6
// connection open and then break, and would not try IPv4. With IPv6 left
// out of the rule ProxiFyre drops the attempt and the app falls back.
// Allowing IPv6 per network would need a restart at every switch.
//
// ProxiFyre's includeChildren option is never used. It would also redirect
// every program a managed app starts, and a managed launcher starts games.
func BuildConfig(apps []App, never []string, logLevel string) ([]byte, error) {
	if len(apps) == 0 {
		return nil, errors.New("no apps to redirect")
	}
	c := pfConfig{LogLevel: logLevel, BypassLan: true, Excludes: []string{}}
	for _, a := range apps {
		if strings.TrimSpace(a.Match) == "" {
			// ProxiFyre reads an empty name as "every program".
			return nil, fmt.Errorf("%s has no program to match", a.Name)
		}
		if a.Port == 0 {
			return nil, fmt.Errorf("%s has no port", a.Name)
		}
		c.Proxies = append(c.Proxies, pfRule{
			AppNames:  []string{a.Match},
			Endpoint:  fmt.Sprintf("127.0.0.1:%d", a.Port),
			Transport: "TCP",
			Protocols: []string{"TCP", "UDP"},
			Families:  []string{"IPv4"},
		})
	}
	for _, n := range never {
		if !strings.ContainsAny(n, `\/`) {
			// A bare name here matches any program whose name contains
			// it ("cod.exe" would catch "vscod.exe"). This pattern
			// matches the exact file name in any folder.
			n = `**\` + n
		}
		c.Excludes = append(c.Excludes, n)
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
