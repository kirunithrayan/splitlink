//go:build windows && admin

package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"splitlink/internal/netinfo"
	"splitlink/internal/redirect"
)

// Servers that answer everybody. The test sends only these through the
// network it turns off and on, so the rest of this PC is not disturbed.
const (
	knockUDP = "162.159.207.0:3478" // stun.cloudflare.com
	knockWeb = "1.0.0.1:80"
)

func netsh(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command(netinfo.SystemTool("netsh.exe"), args...).CombinedOutput(); err != nil {
		t.Errorf("netsh %v: %v %s", args, err, out)
	}
}

// wlanProfile is the name of the wireless network an adapter is connected
// to, or "". Windows does not reconnect by itself after a command to
// disconnect.
func wlanProfile(alias string) string {
	out, _ := exec.Command(netinfo.SystemTool("netsh.exe"), "wlan", "show", "interfaces").Output()
	mine := false
	for _, l := range strings.Split(string(out), "\n") {
		k, v, _ := strings.Cut(l, ":")
		switch strings.TrimSpace(k) {
		case "Name":
			mine = strings.TrimSpace(v) == alias
		case "Profile":
			if mine {
				return strings.TrimSpace(v)
			}
		}
	}
	return ""
}

// TestAdminNewNetwork makes the network that is not the default go and come
// back. An app that belongs on it must stay offline meanwhile. The redirector
// notices a network a moment after programs can use it: an app that connects
// in that moment must not get past its rule.
func TestAdminNewNetwork(t *testing.T) {
	b := newBed(t)
	prog, err := os.ReadFile(b.freeExe)
	if err != nil {
		t.Fatal(err)
	}
	lenientExe, awayExe := filepath.Join(filepath.Dir(b.freeExe), "sltest-lenient.exe"), filepath.Join(filepath.Dir(b.freeExe), "sltest-away.exe")
	for _, exe := range []string{lenientExe, awayExe} {
		if err := os.WriteFile(exe, prog, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, args := range map[string][]string{
		"never":     {b.callExe, "--route", "block"},
		"elsewhere": {b.webExe, "--route", b.def.GUID},
		"away":      {awayExe, "--route", b.other.GUID},
		"lenient":   {lenientExe, "--route", b.def.GUID, "--on-down", "fallback"},
	} {
		if out, code := runSplitlink(t, b.exe, b.home, append([]string{"app", "add", name}, args...)...); code != 0 {
			t.Fatal(out)
		}
	}
	p := startSplitlinkIn(t, b.exe, b.home, false, true, "engine", "--redirect")
	t.Cleanup(func() {
		p.cmd.Process.Kill()
		runSplitlink(t, b.exe, b.home, "restore")
		if t.Failed() {
			t.Logf("engine output:\n%s", p.out.String())
		}
	})
	p.waitFor(t, "redirecting 4 app(s)", 40*time.Second)

	usable := func() bool {
		as, _ := netinfo.List()
		for _, a := range as {
			if _, ok := a.SourceIPv4(); ok && a.GUID == b.other.GUID && a.Up {
				return true
			}
		}
		return false
	}
	// until does something and says when the network was there, or gone, as a
	// result. The commands themselves return later than that.
	until := func(there bool, do func()) (at time.Time, ok bool) {
		t.Helper()
		seen := make(chan time.Time, 1)
		go func() {
			defer close(seen)
			for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
				if usable() == there {
					seen <- time.Now()
					return
				}
			}
		}()
		do()
		at, ok = <-seen
		return at, ok
	}
	adapter := func(s string) { netsh(t, "interface", "set", "interface", "name="+b.other.Alias, "admin="+s) }
	off, on := []func(){func() { adapter("disabled") }}, []func(){func() { adapter("enabled") }}
	profile := wlanProfile(b.other.Alias)
	if profile != "" {
		off = append(off, func() { netsh(t, "wlan", "disconnect", "interface="+b.other.Alias) })
		on = append(on, func() { netsh(t, "wlan", "connect", "name="+profile, "interface="+b.other.Alias) })
	}
	t.Cleanup(func() {
		_, ok := until(true, func() { adapter("enabled") })
		if !ok && profile != "" {
			_, ok = until(true, func() { netsh(t, "wlan", "connect", "name="+profile, "interface="+b.other.Alias) })
		}
		if !ok {
			t.Errorf("%s is still not connected", b.other.Alias)
		}
	})
	src, _ := b.other.SourceIPv4()
	myIP := src.String()
	// These routes come back with the network, without any help.
	gw := b.other.IPv4.Gateways[0].String()
	for _, to := range []string{knockUDP, knockWeb} {
		host, _, _ := net.SplitHostPort(to)
		netsh(t, "interface", "ipv4", "add", "route", host+"/32", b.other.Alias, gw, "metric=1", "store=persistent")
		t.Cleanup(func() {
			netsh(t, "interface", "ipv4", "delete", "route", host+"/32", b.other.Alias, gw, "store=persistent")
		})
	}
	time.Sleep(time.Second)

	began := time.Now()
	never := startApp(t, b.callExe, "knock", knockUDP, knockWeb, myIP)    // no answer is right
	elsewhere := startApp(t, b.webExe, "knock", knockUDP, knockWeb, myIP) // only answers over the default network
	away := startApp(t, awayExe, "knock", knockUDP, knockWeb, myIP)       // only over the other one
	lenient := startApp(t, lenientExe, "hold", knockWeb, myIP)            // may use any network, but not outside the redirector for long
	free := startApp(t, b.freeExe, "knock", knockUDP, knockWeb, myIP)     // goes where Windows sends it
	call, web := startApp(t, b.webExe, "call"), startApp(t, b.webExe, "web")
	// The redirector lets a packet pass if it cannot tell whose it is, and
	// for 2 s everything else from the same port.
	neverAgain, awayAgain := startApp(t, b.callExe, "again", knockUDP), startApp(t, awayExe, "again", knockUDP)
	free.await(t, began, "udp answer", 5*time.Second)
	elsewhere.await(t, began, "udp answer", 5*time.Second)
	away.await(t, began, "udp answer", 5*time.Second)
	call.await(t, began, b.def.ip, 5*time.Second)
	web.await(t, began, b.def.ip, 5*time.Second)
	steady := time.Now()

	// What the driver covers, and since when Windows uses the network.
	type state struct {
		at         time.Time
		def, other bool
	}
	seen, stop, done := []state{}, make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			nets, err := redirect.Networks()
			now := state{time.Now(), nets[b.def.LUID], nets[b.other.LUID]}
			if n := len(seen); err == nil && (n == 0 || seen[n-1].def != now.def || seen[n-1].other != now.other) {
				seen = append(seen, now)
			}
			select {
			case <-stop:
				return
			case <-time.After(4 * time.Millisecond):
			}
		}
	}()
	var gone, returned []time.Time
	for i := range 4 {
		at, ok := until(false, off[i%len(off)])
		if !ok {
			t.Fatalf("%s did not go", b.other.Alias)
		}
		gone = append(gone, at)
		time.Sleep(2 * time.Second)
		if at, ok = until(true, on[i%len(on)]); !ok {
			t.Fatalf("%s did not come back", b.other.Alias)
		}
		returned = append(returned, at)
		time.Sleep(3 * time.Second)
	}
	close(stop)
	<-done
	time.Sleep(3 * time.Second) // until the last held connections have ended

	if !p.said("never tried to go online and was blocked by its rule") { // Windows' firewall told it so
		t.Error("nobody heard that the blocked app tried to go online")
	}
	since := func(at time.Time) string { return fmt.Sprintf("%.3f s", at.Sub(began).Seconds()) }
	for _, s := range seen {
		t.Logf("%s: covered: %s %v, %s %v", since(s.at), b.def.Alias, s.def, b.other.Alias, s.other)
		if !s.def {
			t.Errorf("%s was not covered at %s", b.def.Alias, since(s.at))
		}
	}
	var noticed []time.Time // when the redirector covered the network each time
	for _, at := range returned {
		covered, from := false, time.Time{}
		for _, s := range seen {
			if s.at.After(at) && covered {
				break
			}
			if covered = s.other; covered {
				from = s.at
			}
		}
		if from.Before(at) {
			from = at // it never stopped
		}
		t.Logf("%s: %s has an address again; the redirector covers it %s later (%v)", since(at), b.other.Alias, from.Sub(at).Round(time.Millisecond), covered)
		if !covered {
			t.Errorf("the redirector never noticed it")
		}
		noticed = append(noticed, from)
	}
	count := func(a *testApp, prefix, with string) (n int) {
		for _, s := range a.since(began) {
			if strings.HasPrefix(s.text, prefix) && strings.Contains(s.text, with) {
				n++
			}
		}
		return n
	}
	t.Logf("asked %d times; the unlisted app got %d answers over %s and %d over %s", count(never, "asked", ""),
		count(free, "udp", b.other.ip), b.other.Alias, count(free, "udp", b.def.ip), b.def.Alias)
	inGap := 0 // how often the unlisted app was faster than the redirector
	for i, at := range returned {
		for _, s := range free.since(at) {
			if q := asked(s.text); q.Before(noticed[i]) && q.After(gone[i]) && strings.Contains(s.text, b.other.ip) {
				inGap++
			}
		}
	}
	t.Logf("%d of them were asked over %s before the redirector covered it", inGap, b.other.Alias)
	for _, a := range []*testApp{never, neverAgain} {
		for _, s := range a.since(began) {
			if s.text != "asked" {
				t.Errorf("%s: the blocked app got through: %s", since(s.at), s.text)
			}
		}
	}
	// Without its network the app must be as good as blocked. SplitLink
	// learns of the loss from Windows a moment later.
	const moment = 150 * time.Millisecond
	offline := 0
	for _, a := range []*testApp{away, awayAgain} {
		for _, s := range a.since(began) {
			q, without, just := asked(s.text), false, false
			for i, at := range gone {
				if s.text == "asked" && s.at.After(at) && s.at.Before(returned[i]) {
					offline++
				}
				without = without || q.After(at.Add(moment)) && q.Before(returned[i].Add(-moment))
				just = just || q.After(at.Add(-moment)) && q.Before(at.Add(moment))
			}
			wrong := strings.HasPrefix(s.text, "udp") && !strings.Contains(s.text, b.other.ip)
			switch {
			case without, wrong && !just && a == away:
				t.Errorf("%s: the app that belongs on %s got through elsewhere: %s", since(q), b.other.Alias, s.text)
			case wrong:
				t.Logf("%s: %s was just going (%v), or the redirector could not tell the app; it got through elsewhere: %s", since(q), b.other.Alias, just, s.text)
			}
		}
	}
	t.Logf("the app on %s asked %d times without it, and got %d answers over it otherwise", b.other.Alias, offline, count(away, "udp", b.other.ip))
	for _, at := range returned {
		t.Logf("%s: %s is back; the app on it had its next answer over UDP %s and over TCP %s later", since(at), b.other.Alias,
			next(away, at, "udp"), next(away, at, "web"))
	}
	// Nothing may get past the redirector because a network is new. At other
	// times it lets the odd packet pass, if it cannot tell whose it is.
	odd, all := 0, count(elsewhere, "udp", "")
	for _, s := range elsewhere.since(began) {
		if !strings.HasPrefix(s.text, "udp") || !strings.Contains(s.text, b.other.ip) {
			continue
		}
		odd++
		t.Logf("%s: the app that belongs on %s had an answer over %s: %s", since(asked(s.text)), b.def.Alias, b.other.Alias, s.text)
		for i, at := range gone {
			if q := asked(s.text); q.After(at) && q.Before(noticed[i]) {
				t.Errorf("%s: that was before the redirector covered the network", since(q))
			}
		}
	}
	t.Logf("the app on %s got %d answers, %d of them over %s", b.def.Alias, all, odd, b.other.Alias)
	if all == 0 || odd*200 > all {
		t.Error("that is not the odd packet")
	}
	// The app must be back soon after the redirector sees the network.
	for _, at := range noticed {
		t.Logf("%s: noticed; the app on %s had its next answer over UDP %s and over TCP %s later", since(at), b.def.Alias,
			next(elsewhere, at, "udp"), next(elsewhere, at, "web"))
	}
	// The other network's sessions stay. A phone's network can stall for
	// some seconds by itself.
	t.Logf("longest silence of sessions that stayed: call %s, web %s", call.silence(steady), web.silence(steady))
	if d := max(call.silence(steady), web.silence(steady)); d > 5*time.Second {
		t.Errorf("a session on %s was cut for %s", b.def.Alias, d)
	}

	// Connections made past the redirector must not last.
	direct := 0
	for _, s := range lenient.since(began) {
		var asked, took, lasted int64
		var from string
		if n, _ := fmt.Sscanf(s.text, "held %d %d %d %s", &asked, &took, &lasted, &from); n != 4 {
			continue
		}
		ip, _, _ := net.SplitHostPort(from)
		for _, at := range noticed {
			if d := at.Sub(time.Unix(0, asked)); ip == myIP && d > 0 && d < time.Second {
				direct++
				after := time.Unix(0, asked).Add(time.Duration(took+lasted) * time.Millisecond).Sub(at)
				t.Logf("a connection asked for %s before the redirector covered the network was made in %d ms and ended %s after that", d.Round(time.Millisecond), took, after.Round(time.Millisecond))
				if after > time.Second {
					t.Error("it stayed outside the redirector")
				}
			}
		}
	}
	if direct == 0 {
		t.Log("the app that may use the default network made no connection in the gap")
	}
}

// asked is when the question to an answer was asked, or the zero time if text
// is not an answer.
func asked(text string) time.Time {
	if _, rest, ok := strings.Cut(text, " answer to "); ok {
		var at int64
		if n, _ := fmt.Sscanf(rest, "%d", &at); n == 1 {
			return time.Unix(0, at)
		}
	}
	return time.Time{}
}

// next is how long after at the app had an answer to a question asked then.
func next(a *testApp, at time.Time, prefix string) string {
	for _, s := range a.since(at) {
		if strings.HasPrefix(s.text, prefix) && asked(s.text).After(at) {
			return s.at.Sub(at).Round(time.Millisecond).String()
		}
	}
	return "never"
}
