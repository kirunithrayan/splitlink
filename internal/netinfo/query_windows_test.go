//go:build windows

package netinfo

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

// TestQueryAgreesWithWindows compares the fast query with the commands
// Microsoft documents.
func TestQueryAgreesWithWindows(t *testing.T) {
	if testing.Short() {
		t.Skip("starts PowerShell four times")
	}
	ask := func(script string) map[string]string {
		out, err := exec.Command("powershell", "-NoProfile", "-Command", script).Output()
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]string{}
		for _, l := range strings.Fields(string(out)) {
			k, v, _ := strings.Cut(l, "=")
			m[k] = v
		}
		return m
	}
	t.Run("ignore default routes", func(t *testing.T) {
		t.Parallel()
		want := ask("Get-NetIPInterface -PolicyStore ActiveStore | % { '{0}/{1}={2}' -f $_.ifIndex,$_.AddressFamily,($_.IgnoreDefaultRoutes -eq 'Enabled') }")
		got, err := IgnoreDefaultRoutes()
		if err != nil || len(got) == 0 || len(got) != len(want) {
			t.Fatalf("got %v (%v), want %v", got, err, want)
		}
		for k, v := range got {
			if !strings.EqualFold(fmt.Sprint(v), want[k]) {
				t.Errorf("%s: %v, Windows says %s", k, v, want[k])
			}
		}
	})
	t.Run("IPv6 internet", func(t *testing.T) {
		t.Parallel()
		want := ask("Get-NetConnectionProfile | % { '{0}={1}' -f $_.InterfaceIndex,($_.IPv6Connectivity -eq 'Internet') }")
		got, err := IPv6Internet()
		if err != nil || len(got) != len(want) {
			t.Fatalf("got %v (%v), want %v", got, err, want)
		}
		for k, v := range got {
			if !strings.EqualFold(fmt.Sprint(v), want[fmt.Sprint(k)]) {
				t.Errorf("%d: %v, Windows says %s", k, v, want[fmt.Sprint(k)])
			}
		}
		t.Logf("%v", got)
	})
}
