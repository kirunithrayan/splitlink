package main

import (
	"testing"

	"splitlink/internal/api"
)

// The status must never say "default network" about an app that is blocked, or
// the other way round.
func TestWhereNow(t *testing.T) {
	const wifi = "{AAAAAAAA-0000-0000-0000-000000000001}"
	for _, c := range []struct {
		what string
		app  api.App
		s    api.Status
		want string
	}{
		{"routed", api.App{Route: wifi, OnDrop: "block", Now: "WiFi"}, api.Status{}, "WiFi"},
		{"not found yet", api.App{Route: wifi, OnDrop: "block", Now: "WiFi", NotFound: true}, api.Status{}, "default network (program not found yet)"},
		{"protected", api.App{Route: "default", Protected: "anti-cheat"}, api.Status{Held: true}, "default network (protected)"},
		{"stopped", api.App{Route: wifi, OnDrop: "block"}, api.Status{Paused: true}, "default network"},
		{"no firewall to block with", api.App{Route: wifi, OnDrop: "block"}, api.Status{}, "default network"},
		{"starting", api.App{Route: wifi, OnDrop: "block"}, api.Status{Held: true}, "blocked for the moment"},
		{"starting, may fall back", api.App{Route: wifi, OnDrop: "fallback"}, api.Status{Held: true}, "default network"},
		{"starting, on the default", api.App{Route: "default", OnDrop: "block"}, api.Status{Held: true}, "default network"},
		{"starting, blocked", api.App{Route: "block", OnDrop: "fallback"}, api.Status{Held: true}, "blocked by its rule"},
	} {
		if got := whereNow(c.app, &c.s); got != c.want {
			t.Errorf("%s: %q, want %q", c.what, got, c.want)
		}
	}
}
