//go:build windows

// Package proxy runs one SOCKS5 server per network and keeps each server's
// binding (source addresses, interface indexes, DNS servers) current as
// networks change address, disconnect and come back.
package proxy

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"splitlink/internal/netinfo"
	"splitlink/internal/socks"
)

// BindingFor builds the outbound binding for an adapter. A family is usable
// only with a source address and a default gateway in that family; IPv6
// additionally needs a global address, so networks without real IPv6 fail
// IPv6 requests at once instead of timing out.
func BindingFor(a netinfo.Adapter, name string) socks.Binding {
	b := socks.Binding{
		Name:     name,
		GUID:     a.GUID,
		Up:       a.Up,
		IfIndex4: a.IfIndex,
		IfIndex6: a.IPv6IfIndex,
		DNS:      slices.Clone(a.DNS),
	}
	if b.IfIndex6 == 0 {
		b.IfIndex6 = a.IfIndex
	}
	if ip, ok := a.SourceIPv4(); ok && len(a.IPv4.Gateways) > 0 {
		b.Src4 = ip
	}
	if ip, ok := a.SourceIPv6(); ok && len(a.IPv6.Gateways) > 0 {
		b.Src6 = ip
	}
	return b
}

// Describe summarises a binding for people.
func Describe(b socks.Binding) string {
	if !b.Up {
		return "not connected: requests are refused"
	}
	var parts []string
	if b.Has4() {
		parts = append(parts, "IPv4 "+b.Src4.String())
	} else {
		parts = append(parts, "no IPv4")
	}
	if b.Has6() {
		parts = append(parts, "IPv6 "+b.Src6.String())
	} else {
		parts = append(parts, "no IPv6 (IPv6 requests fail at once)")
	}
	return strings.Join(parts, ", ")
}

// Network names one proxy to run.
type Network struct {
	GUID string
	Name string // nickname or alias, for logs
	Port uint16
}

// Proxy is one running server.
type Proxy struct {
	Network
	Server *socks.Server
	Addr   netip.AddrPort
}

// Set is a group of running proxies.
type Set struct {
	Logf    func(format string, args ...any)
	Verbose bool

	mu      sync.Mutex
	proxies []*Proxy
	errs    chan error
}

// Start listens on 127.0.0.1:<port> for each network and serves. Networks
// not present in adapters start "not connected" and come alive on Refresh.
// On any listen failure nothing is left running.
func (s *Set) Start(nets []Network, adapters []netinfo.Adapter) error {
	if s.Logf == nil {
		s.Logf = func(string, ...any) {}
	}
	s.errs = make(chan error, len(nets))
	for _, n := range nets {
		b := socks.Binding{Name: n.Name, GUID: n.GUID}
		if a, ok := find(adapters, n.GUID); ok {
			b = BindingFor(a, n.Name)
		}
		srv := socks.NewServer(b)
		srv.Logf = s.Logf
		srv.Verbose = s.Verbose
		addr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), n.Port)
		if err := srv.Listen(addr.String()); err != nil {
			s.Close()
			return fmt.Errorf("proxy for %s on %s: %w", n.Name, addr, err)
		}
		p := &Proxy{Network: n, Server: srv, Addr: srv.Addr()}
		s.mu.Lock()
		s.proxies = append(s.proxies, p)
		s.mu.Unlock()
		go func() {
			if err := srv.Serve(); err != nil {
				s.errs <- fmt.Errorf("proxy for %s stopped: %w", p.Name, err)
			}
		}()
	}
	return nil
}

// Errors delivers fatal serve errors.
func (s *Set) Errors() <-chan error { return s.errs }

// Proxies returns the running proxies.
func (s *Set) Proxies() []*Proxy {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.proxies)
}

// Refresh updates every binding from a fresh adapter list and returns a
// line per change (disconnected, reconnected, address changed).
func (s *Set) Refresh(adapters []netinfo.Adapter) []string {
	var events []string
	for _, p := range s.Proxies() {
		old := p.Server.Binding()
		nb := socks.Binding{Name: p.Name, GUID: p.GUID}
		if a, ok := find(adapters, p.GUID); ok {
			nb = BindingFor(a, p.Name)
		}
		if ev := diff(old, nb); ev != "" {
			p.Server.SetBinding(nb)
			events = append(events, ev)
		} else if !slices.Equal(old.DNS, nb.DNS) || old.IfIndex4 != nb.IfIndex4 || old.IfIndex6 != nb.IfIndex6 {
			p.Server.SetBinding(nb)
		}
	}
	return events
}

func diff(o, n socks.Binding) string {
	switch {
	case o.Up && !n.Up:
		return fmt.Sprintf("%s disconnected: its proxy refuses new connections until it is back", n.Name)
	case !o.Up && n.Up:
		return fmt.Sprintf("%s connected: %s", n.Name, Describe(n))
	case o.Src4 != n.Src4 || o.Src6 != n.Src6:
		return fmt.Sprintf("%s addresses changed: %s (connections on the old address end)", n.Name, Describe(n))
	}
	return ""
}

// Close stops every proxy and closes their connections.
func (s *Set) Close() {
	s.mu.Lock()
	ps := s.proxies
	s.proxies = nil
	s.mu.Unlock()
	for _, p := range ps {
		p.Server.Close()
	}
}

func find(adapters []netinfo.Adapter, guid string) (netinfo.Adapter, bool) {
	for _, a := range adapters {
		if strings.EqualFold(a.GUID, guid) {
			return a, true
		}
	}
	return netinfo.Adapter{}, false
}

// PortFree reports whether 127.0.0.1:port can be listened on now.
func PortFree(port uint16) bool {
	ln, err := net.Listen("tcp", netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), port).String())
	if err != nil {
		return false
	}
	ln.Close()
	return true
}

// ErrNoNetworks is returned when there is nothing to proxy.
var ErrNoNetworks = errors.New("no connected network with an internet gateway")
