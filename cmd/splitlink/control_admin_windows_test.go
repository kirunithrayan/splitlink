//go:build windows && admin

package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"splitlink/internal/ifbind"
	"splitlink/internal/netinfo"
)

// control asks over UDP on each network all the time, straight from the test and
// not through any of our programs. If an app gets no answer, it tells whether the
// network gave none to anybody.
type control struct {
	mu    sync.Mutex
	asked map[string][]*question // by the network's public address
}

type question struct {
	at       time.Time
	id       [12]byte
	answered bool
}

// direct is the control of the test that runs; elevated tests never run at the
// same time.
var direct *control

func startControl(t *testing.T, networks ...network) {
	c := &control{asked: map[string][]*question{}}
	ctx, stop := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for _, n := range networks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil { // a network that goes takes the socket with it
				c.watch(ctx, n)
				select {
				case <-ctx.Done():
				case <-time.After(250 * time.Millisecond):
				}
			}
		}()
	}
	direct = c
	t.Cleanup(func() {
		stop()
		wg.Wait()
		direct = nil
	})
}

func (c *control) watch(ctx context.Context, n network) {
	src, ok := addressNow(n.GUID)
	if !ok {
		return
	}
	conn, err := ifbind.ListenUDP(ctx, "udp4", src, n.IfIndex)
	if err != nil {
		return
	}
	defer conn.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			size, _, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if size < 20 {
				continue
			}
			c.mu.Lock()
			for _, q := range c.asked[n.ip] {
				q.answered = q.answered || string(q.id[:]) == string(buf[8:20])
			}
			c.mu.Unlock()
		}
	}()
	to := netip.MustParseAddrPort(knockUDP)
	for ctx.Err() == nil {
		q := &question{at: time.Now()}
		rand.Read(q.id[:])
		b := binary.BigEndian.AppendUint32([]byte{0, 1, 0, 0}, 0x2112A442)
		c.mu.Lock()
		c.asked[n.ip] = append(c.asked[n.ip], q)
		c.mu.Unlock()
		if _, err := conn.WriteToUDPAddrPort(append(b, q.id[:]...), to); err != nil {
			return
		}
		select {
		case <-ctx.Done():
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func addressNow(guid string) (netip.Addr, bool) {
	as, _ := netinfo.List()
	for _, a := range as {
		if src, ok := a.SourceIPv4(); ok && a.Up && a.GUID == guid {
			return src, true
		}
	}
	return netip.Addr{}, false
}

// answers counts the questions asked directly over a network in a time, and
// those that were answered.
func (c *control) answers(ip string, from, to time.Time) (asked, answered int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, q := range c.asked[ip] {
		if q.at.After(from) && q.at.Before(to) {
			asked++
			if q.answered {
				answered++
			}
		}
	}
	return asked, answered
}

// silent says whether an app got no answer over UDP because its network gave
// none: got is what its "who" printed just now, after asking for four seconds.
func (c *control) silent(got string) (why string, silent bool) {
	if c == nil || !strings.HasSuffix(got, "udp error no answer") {
		return "", false
	}
	ip, _, _ := strings.Cut(strings.TrimPrefix(got, "tcp "), ",")
	end := time.Now()
	if asked, _ := c.answers(ip, end.Add(-4*time.Second), end); asked == 0 {
		return "", false // its network is not known, or it is not connected
	}
	time.Sleep(500 * time.Millisecond) // for the answers under way
	asked, answered := c.answers(ip, end.Add(-4*time.Second), end.Add(-300*time.Millisecond))
	return fmt.Sprintf("of %d questions that the test asked directly over the same network meanwhile, %d were answered", asked, answered), answered*2 < asked
}

// TestControl needs no administrator rights, but both networks.
func TestControl(t *testing.T) {
	c := &control{asked: map[string][]*question{}}
	for i := range 20 {
		at := time.Now().Add(-time.Duration(i) * 200 * time.Millisecond)
		c.asked["1.1.1.1"] = append(c.asked["1.1.1.1"], &question{at: at, answered: i%4 != 0})
		c.asked["2.2.2.2"] = append(c.asked["2.2.2.2"], &question{at: at, answered: i%4 == 0})
	}
	for got, want := range map[string]bool{
		"tcp 1.1.1.1, udp error no answer":       false, // the network answers, so it is our fault
		"tcp 2.2.2.2, udp error no answer":       true,
		"tcp 2.2.2.2, udp 1.1.1.1":               false, // the wrong network is never excused
		"tcp error refused, udp error no answer": false,
	} {
		if why, silent := c.silent(got); silent != want {
			t.Errorf("%q: silent %v, %s", got, silent, why)
		}
	}

	def, other := twoNetworks(t)
	startControl(t, def, other)
	time.Sleep(3 * time.Second)
	for _, n := range []network{def, other} {
		asked, answered := direct.answers(n.ip, time.Now().Add(-3*time.Second), time.Now().Add(-500*time.Millisecond))
		t.Logf("%s: %d of %d questions answered", n.Alias, answered, asked)
		if asked < 8 || answered == 0 {
			t.Errorf("%s: %d of %d questions answered", n.Alias, answered, asked)
		}
	}
}
