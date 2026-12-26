//go:build windows

package rules

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"splitlink/internal/config"
	"splitlink/internal/engine"
	"splitlink/internal/netinfo"
	"splitlink/internal/protect"
)

// File is an exported set of rules. Networks are named, not identified by
// GUID, because every PC has its own GUIDs. Ports are left out for the same
// reason: the importing PC picks free ones.
type File struct {
	Format    int       `json:"splitlinkRules"`
	Apps      []FileApp `json:"apps"`
	Protected []string  `json:"protected,omitempty"`
}

// FileApp is one exported rule. Network is a name, "default" or "block".
type FileApp struct {
	Name          string `json:"name"`
	Match         string `json:"match"`
	Network       string `json:"network"`
	OnNetworkDown string `json:"onNetworkDown"`
}

const fileFormat = 1

// Export writes cfg's rules and the programs the user protected.
func Export(cfg *config.Config) ([]byte, error) {
	f := File{Format: fileFormat, Apps: []FileApp{}, Protected: cfg.Protected.Add}
	for _, k := range cfg.AppKeys() {
		a := cfg.Apps[k]
		r, err := engine.ParseRoute(a.Route)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", a.Name, err)
		}
		d, err := engine.ParseOnDrop(a.OnNetworkDown)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", a.Name, err)
		}
		network := r.String()
		if r.Kind == engine.RouteNetwork {
			network = NetworkName(r.Network, cfg)
		}
		f.Apps = append(f.Apps, FileApp{Name: a.Name, Match: a.Match, Network: network, OnNetworkDown: d.String()})
	}
	b, err := json.MarshalIndent(f, "", "  ")
	return append(b, '\n'), err
}

// ImportOptions say how to take rules over.
type ImportOptions struct {
	Adapters []netinfo.Adapter
	// Networks renames networks: the name in the file -> the name here.
	Networks map[string]string
	// Replace removes the managed apps the file does not have.
	Replace bool
	// Free says whether a port can be given to a new app.
	Free func(uint16) bool
}

// Imported says what an import did.
type Imported struct {
	Added, Changed, Same, Removed []string
	// Refused apps are protected here: app -> why.
	Refused map[string]string
	// Protected are programs the file put on the protected list.
	Protected []string
}

// Import returns cfg with an exported file's rules; cfg itself is not
// changed. Any mistake refuses the whole file. Protected programs are left
// out and reported, and a file can only add to the protected list: it may
// come from someone else.
func Import(cfg *config.Config, shipped *protect.List, data []byte, o ImportOptions) (*config.Config, *Imported, error) {
	var f File
	if err := config.Decode(data, &f); err != nil {
		return nil, nil, fmt.Errorf("the file has a mistake in it: %w", err)
	}
	if f.Format != fileFormat {
		return nil, nil, fmt.Errorf("this is not a file made by \"splitlink rules export\" that this version can read (splitlinkRules is %d, want %d)", f.Format, fileFormat)
	}
	out, rep := cfg.Clone(), &Imported{Refused: map[string]string{}}
	var errs []error
	for _, p := range f.Protected {
		added, err := Protect(shipped, out, p)
		if err != nil {
			errs = append(errs, fmt.Errorf("protected list: %w", err))
		} else if added {
			rep.Protected = append(rep.Protected, p)
		}
	}
	list := ProtectedList(shipped, out)

	type rule struct {
		FileApp
		route string
	}
	rules, inFile := []rule{}, map[string]bool{}
	for _, a := range f.Apps {
		a.Name, a.Match = strings.TrimSpace(a.Name), config.AnyVersion(strings.TrimSpace(a.Match))
		key := config.AppKey(a.Name)
		if key == "" {
			errs = append(errs, errors.New("an app in the file has no name"))
			continue
		}
		if inFile[key] {
			errs = append(errs, fmt.Errorf("%s is in the file twice", a.Name))
			continue
		}
		inFile[key] = true
		if err := config.CheckApp(a.Match); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", a.Name, err))
			continue
		}
		if why, _ := list.App(a.Match); why != "" {
			rep.Refused[a.Name] = why
			continue
		}
		d, err := engine.ParseOnDrop(a.OnNetworkDown)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", a.Name, err))
			continue
		}
		network := a.Network
		for from, to := range o.Networks {
			if strings.EqualFold(from, network) {
				network = to
				break
			}
		}
		r, err := ResolveRoute(network, o.Adapters, out)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", a.Name, err))
			continue
		}
		a.OnNetworkDown = d.String()
		rules = append(rules, rule{a, r.String()})
	}
	if o.Replace {
		for _, k := range out.AppKeys() {
			if !inFile[k] {
				rep.Removed = append(rep.Removed, out.Apps[k].Name)
				delete(out.Apps, k)
			}
		}
	}
	for _, r := range rules {
		a, exists := out.App(r.Name)
		if !exists {
			var err error
			if a, err = out.AddApp(r.Name, r.Match, o.Free); err != nil {
				errs = append(errs, err)
				continue
			}
			rep.Added = append(rep.Added, a.Name)
		}
		have, _ := engine.ParseOnDrop(a.OnNetworkDown)
		same := strings.EqualFold(a.Match, r.Match) && strings.EqualFold(a.Route, r.route) && have.String() == r.OnNetworkDown
		if exists && same {
			rep.Same = append(rep.Same, a.Name)
		} else if exists {
			rep.Changed = append(rep.Changed, a.Name)
		}
		a.Match, a.Route, a.OnNetworkDown = r.Match, r.route, r.OnNetworkDown
	}
	if _, err := out.Normalize(o.Free); err != nil { // e.g. two apps with one program
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		return nil, nil, errors.Join(errs...)
	}
	return out, rep, nil
}
