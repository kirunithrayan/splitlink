//go:build windows

package engine

import (
	"fmt"
	"strings"
	"time"
)

// reconnectWait is how long an app may take after a switch before the user
// is told that it has not come back.
const reconnectWait = 20 * time.Second

// watchReconnect reports how long an app that was in use needed until data
// reached it again on its new route, separately for TCP and UDP, or that
// it received nothing. tcp and udp say which kinds were in use. The caller
// holds e.mu and has just switched the app.
func (e *Engine) watchReconnect(a *appState, tcp, udp bool, via string, wait time.Duration) {
	if !tcp && !udp {
		return
	}
	gen, start, st := a.gen, time.Now(), &a.srv.Stats
	tcp0, udp0 := st.TCPDown.Load(), st.UDPDown.Load()
	go func() {
		var tcpAt, udpAt time.Duration
		for time.Since(start) < wait && (tcp && tcpAt == 0 || udp && udpAt == 0) {
			time.Sleep(5 * time.Millisecond)
			if tcpAt == 0 && st.TCPDown.Load() > tcp0 {
				tcpAt = time.Since(start)
			}
			if udpAt == 0 && st.UDPDown.Load() > udp0 {
				udpAt = time.Since(start)
			}
			e.mu.Lock()
			current := e.apps[a.ID] == a && a.gen == gen
			e.mu.Unlock()
			if !current {
				return // switched again or removed
			}
		}
		ev := Event{Time: time.Now(), Kind: EventReconnected, AppID: a.ID, App: a.Name}
		var got []string
		if udpAt > 0 {
			got = append(got, fmt.Sprintf("UDP after %.2f s", udpAt.Seconds()))
		}
		if tcpAt > 0 {
			got = append(got, fmt.Sprintf("TCP after %.2f s", tcpAt.Seconds()))
		}
		if len(got) > 0 {
			ev.Text = fmt.Sprintf("%s is receiving over %s again: %s", a.Name, via, strings.Join(got, ", "))
		} else {
			ev.Kind = EventNotReconnected
			ev.Text = fmt.Sprintf("%s has received nothing over %s for %.0f s. It may be idle; if it is stuck, restart it. Some networks also block some apps", a.Name, via, wait.Seconds())
		}
		e.emit([]Event{ev})
	}()
}
