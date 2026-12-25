//go:build windows

package engine

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"splitlink/internal/netinfo"
	"splitlink/internal/socks"
)

// Live switching between two real networks. These tests need two connected
// networks and use roughly 10 MB of data on each.

// twoNetworks returns an engine on the first two connected networks.
func twoNetworks(t *testing.T, apps ...string) (e *Engine, a, b Network, m meter) {
	t.Helper()
	nets, adapters := liveNetworks(t)
	if len(nets) < 2 {
		t.Skip("NOT TESTED: live switching needs two connected networks")
	}
	a, b = nets[0], nets[1]
	e = New()
	e.Logf = t.Logf
	e.SetAdapters(adapters)
	t.Cleanup(e.Close)
	for _, id := range apps {
		if err := e.Add(App{ID: id, Name: id, Route: Via(a.GUID)}); err != nil {
			t.Fatal(err)
		}
	}
	m = meter{watch: map[string]netinfo.Adapter{}}
	for _, n := range nets {
		if ad, ok := find(adapters, n.GUID); ok {
			m.watch[ad.GUID] = ad
		}
	}
	return e, a, b, m
}

func mustSwitch(t *testing.T, e *Engine, id string, n Network) SwitchResult {
	t.Helper()
	r, err := e.Switch(id, Via(n.GUID))
	if err != nil {
		t.Fatalf("switch %s to %s: %v", id, n.Name, err)
	}
	return r
}

// downloader keeps one rate-limited download going like a download
// manager: when its connection is closed it reconnects at once.
type downloader struct {
	bytes atomic.Int64
	conns atomic.Int64 // downloads that delivered their first byte
	mu    sync.Mutex
	err   error // last failure
}

func (d *downloader) run(ctx context.Context, dial DialFunc, perSecond int) {
	for ctx.Err() == nil {
		err := d.once(ctx, dial, perSecond)
		if err != nil && ctx.Err() == nil {
			d.mu.Lock()
			d.err = err
			d.mu.Unlock()
			time.Sleep(50 * time.Millisecond)
		}
	}
}

func (d *downloader) once(ctx context.Context, dial DialFunc, perSecond int) error {
	req, _ := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf(DownloadURL, 50_000_000), nil)
	resp, err := HTTPClient(dial, 2*time.Minute).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		time.Sleep(time.Second)
		return fmt.Errorf("HTTP %s", resp.Status)
	}
	buf := make([]byte, 32<<10)
	start, got := time.Now(), int64(0)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 && got == 0 {
			d.conns.Add(1)
		}
		got += int64(n)
		d.bytes.Add(int64(n))
		if err != nil {
			return err
		}
		if ahead := time.Duration(float64(got)/float64(perSecond)*1e9) - time.Since(start); ahead > 0 {
			time.Sleep(ahead)
		}
	}
}

// keepAlive holds one TLS connection and uses it every 300 ms. Any error
// means the connection dropped; it never reconnects.
type keepAlive struct {
	local string
	n     atomic.Int64
	fail  atomic.Pointer[error]
}

func startKeepAlive(ctx context.Context, t *testing.T, via DialFunc) *keepAlive {
	t.Helper()
	raw, err := via(ctx, "1.1.1.1:443")
	if err != nil {
		t.Fatalf("second app: %v", err)
	}
	c := tls.Client(raw, &tls.Config{ServerName: "one.one.one.one"})
	t.Cleanup(func() { c.Close() })
	k := &keepAlive{local: raw.LocalAddr().String()}
	br := bufio.NewReader(c)
	ask := func() error {
		c.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.WriteString(c, "GET /cdn-cgi/trace HTTP/1.1\r\nHost: one.one.one.one\r\n\r\n"); err != nil {
			return err
		}
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			return err
		}
		if resp.Close {
			return fmt.Errorf("server asked to close after %d requests", k.n.Load())
		}
		k.n.Add(1)
		return nil
	}
	if err := ask(); err != nil {
		t.Fatalf("second app: %v", err)
	}
	go func() {
		for ctx.Err() == nil {
			if err := ask(); err != nil {
				if ctx.Err() == nil {
					k.fail.Store(&err)
				}
				return
			}
			time.Sleep(300 * time.Millisecond)
		}
	}()
	return k
}

func (k *keepAlive) check(t *testing.T, when string) {
	t.Helper()
	if p := k.fail.Load(); p != nil {
		t.Fatalf("the other app's connection dropped %s: %v", when, *p)
	}
}

func waitLive(t *testing.T, what string, d time.Duration, ok func() bool) time.Duration {
	t.Helper()
	start := time.Now()
	for !ok() {
		if time.Since(start) > d {
			t.Fatalf("timed out after %s waiting for %s", d, what)
		}
		time.Sleep(5 * time.Millisecond)
	}
	return time.Since(start)
}

// TestLiveSwitchDownload switches an app A -> B -> A in the middle of a
// download while a second app keeps one connection open on A, and proves
// each phase with the adapters' own counters.
func TestLiveSwitchDownload(t *testing.T) {
	e, a, b, m := twoNetworks(t, "downloader", "chat")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	port := e.proxy("downloader").Addr
	chat := startKeepAlive(ctx, t, ViaProxy(e.proxy("chat").Addr))

	bg := m.background(time.Second) // before the download starts
	d := &downloader{}
	const rate = 1_500_000
	before, start := m.read(), time.Now()
	go d.run(ctx, ViaProxy(port), rate)

	// phase proves that the download uses n. It counts from before and
	// start, when its connection was not open yet: up to 2 MB were seen
	// waiting in this PC's memory, which the adapter counts long before the
	// app reads them.
	phase := func(n Network) {
		t.Helper()
		if s, _ := e.App("downloader"); s.TCP != 1 {
			t.Fatalf("the downloader has %d sessions on %s, want exactly its new one", s.TCP, n.Name)
		}
		had := d.bytes.Load()
		time.Sleep(700 * time.Millisecond) // what was still on its way on the other network
		for g, c := range m.read() {
			if g != n.GUID {
				before[g] = c
			}
		}
		var v verdict
		var lines []string
		var got int64
		for try := 0; try < 3; try++ {
			// 2 MB more, or whatever a slow network manages in 10 s.
			asked, more := time.Now(), got
			waitLive(t, "the download on "+n.Name, 30*time.Second, func() bool {
				got = d.bytes.Load() - had
				return got-more >= 2_000_000 || time.Since(asked) > 10*time.Second && got-more >= 100_000
			})
			if v, lines = m.judge(n.GUID, m.span(before, start), bg, got, inBytes); v != busy {
				break
			}
		}
		detail := strings.Join(lines, "; ")
		if v != proven {
			t.Fatalf("on %s: %d bytes downloaded, not proven to use it: %s", n.Name, got, detail)
		}
		t.Logf("on %s: %d bytes; %s", n.Name, got, detail)
		chat.check(t, "while the download ran on "+n.Name)
	}

	waitLive(t, "the download to start", 20*time.Second, func() bool { return d.bytes.Load() > 0 })
	phase(a)
	for _, n := range []Network{b, a} {
		conns := d.conns.Load()
		before, start = m.read(), time.Now()
		r := mustSwitch(t, e, "downloader", n)
		if r.TCP < 1 {
			t.Fatalf("the switch to %s closed no session, the download was not running", n.Name)
		}
		took := waitLive(t, "the download to resume on "+n.Name, 20*time.Second, func() bool { return d.conns.Load() > conns })
		t.Logf("switched to %s: %d TCP session(s) closed, downloading again after %d ms", n.Name, r.TCP, took.Milliseconds())
		phase(n)
	}
	if now := e.proxy("downloader").Addr; now != port {
		t.Fatalf("the app's port changed from %s to %s", port, now)
	}
	if n := chat.n.Load(); n < 5 {
		t.Fatalf("the second app made only %d requests; that does not show it stayed connected", n)
	}
	t.Logf("the second app kept one connection (%s) through both switches: %d requests on it", chat.local, chat.n.Load())
}

// waitResponsive waits until a fresh UDP session on n gets a reply within
// 300 ms. After a heavy download a slow phone link still holds queued data
// for a while (measured: first replies took 1.7 s instead of 0.08 s), which
// would be blamed on the switch.
func waitResponsive(ctx context.Context, t *testing.T, e *Engine, id string, n Network) {
	t.Helper()
	mustSwitch(t, e, id, n)
	start := time.Now()
	for time.Since(start) < 20*time.Second {
		path, err := UDPViaProxy(ctx, e.proxy(id).Addr, DNSServer)
		if err != nil {
			t.Fatal(err)
		}
		at := time.Now()
		path.Send(dnsQuery(9, "example.com"))
		path.SetReadDeadline(at.Add(300 * time.Millisecond))
		_, err = path.Recv(make([]byte, 1500))
		path.Close()
		if err == nil {
			t.Logf("%s answers a fresh UDP session in %d ms (after waiting %.1f s)", n.Name, time.Since(at).Milliseconds(), at.Sub(start).Seconds())
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Logf("NOTE: %s is slow right now; reconnect times below include that", n.Name)
}

// TestLiveSwitchUDP switches an app in the middle of a steady UDP stream
// (one datagram every 20 ms, like a voice call), measures the gap until
// replies flow again, and proves with counters that UDP moved.
func TestLiveSwitchUDP(t *testing.T) {
	e, a, b, m := twoNetworks(t, "voice")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	p := e.proxy("voice")
	waitResponsive(ctx, t, e, "voice", b)
	waitResponsive(ctx, t, e, "voice", a)

	// One association for the whole test: it must survive every switch.
	u, err := socks.Associate(ctx, p.Addr)
	if err != nil {
		t.Fatal(err)
	}
	var lastReply atomic.Int64
	var ended atomic.Bool
	stream, stop := context.WithCancel(ctx)
	var wg sync.WaitGroup
	go func() { u.Wait(); ended.Store(true) }()
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := make([]byte, 1500)
		for {
			if _, _, err := u.ReadFrom(buf); err != nil {
				return
			}
			lastReply.Store(time.Now().UnixNano())
		}
	}()
	go func() {
		defer wg.Done()
		defer u.Close()
		q := dnsQuery(7, "example.com")
		dst, _ := socks.ParseTarget(DNSServer)
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stream.Done():
				return
			case <-tick.C:
				u.WriteTo(q, dst)
			}
		}
	}()
	waitLive(t, "the first UDP reply", 10*time.Second, func() bool { return lastReply.Load() != 0 })
	for _, n := range []Network{b, a, b, a} {
		time.Sleep(1500 * time.Millisecond)
		r := mustSwitch(t, e, "voice", n)
		if r.UDP != 1 {
			t.Fatalf("switch to %s moved %d UDP sessions, want 1", n.Name, r.UDP)
		}
		// The old network's sockets are closed now. Skip replies that were
		// already waiting on this side; any later one used the new network.
		at := time.Now()
		waitLive(t, "UDP replies on "+n.Name, 15*time.Second, func() bool {
			return time.Unix(0, lastReply.Load()).Sub(at) > 5*time.Millisecond
		})
		t.Logf("switched to %s: replies flow again within %d ms, on the same UDP session", n.Name,
			time.Unix(0, lastReply.Load()).Sub(at).Milliseconds())
		if ended.Load() {
			t.Fatal("the UDP session ended; it should have moved")
		}
	}
	stop()
	wg.Wait()

	// Counters: a burst after each switch must leave through that network.
	for _, n := range []Network{b, a} {
		mustSwitch(t, e, "voice", n)
		r := NetCheck{Name: n.Name, GUID: n.GUID}
		checkUDP(ctx, e.proxy("voice"), &r, m, CheckOptions{DNSQueries: 300, Attempts: 3})
		for _, l := range append(r.OK, r.Network...) {
			t.Logf("%s: %s", n.Name, l)
		}
		for _, l := range append(r.Problems, r.Unproven...) {
			t.Errorf("%s: %s", n.Name, l)
		}
	}
}

var procHandles = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessHandleCount")

func osHandles(t *testing.T) int {
	t.Helper()
	var n uint32
	if r, _, err := procHandles.Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&n))); r == 0 {
		t.Fatal(err)
	}
	return int(n)
}

// TestLiveFiftySwitches alternates an app between two real networks 50
// times. Each time it holds a TCP connection and a UDP association, checks
// both are closed by the switch, and that the next connection leaves from
// the new network's address. Nothing may be left behind.
func TestLiveFiftySwitches(t *testing.T) {
	e, a, b, _ := twoNetworks(t, "app", "other")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	other := startKeepAlive(ctx, t, ViaProxy(e.proxy("other").Addr))
	addr := e.proxy("app").Addr
	target, _ := socks.ParseTarget("1.1.1.1:443")

	open := func(n Network) net.Conn {
		t.Helper()
		var lastErr error
		for try := 0; try < 3; try++ { // a phone network drops the odd SYN
			c, cancel := context.WithTimeout(ctx, 10*time.Second)
			conn, bound, err := socks.Dial(c, addr, target)
			cancel()
			if err != nil {
				lastErr = err
				continue
			}
			if want := e.proxy("app").Server.Binding().Src4; bound.IP != want || !want.IsValid() {
				t.Fatalf("connection on %s left from %v, want %v", n.Name, bound.IP, want)
			}
			return conn
		}
		t.Fatalf("connect on %s: %v", n.Name, lastErr)
		return nil
	}
	srcA := e.proxy("app").Server.Binding().Src4
	conn := open(a)
	measure := func() (int, int) {
		runtime.GC()
		time.Sleep(300 * time.Millisecond)
		return runtime.NumGoroutine(), osHandles(t)
	}
	var g1, h1 int
	var slowest time.Duration
	for i := 1; i <= 50; i++ {
		n := b
		if i%2 == 0 {
			n = a
		}
		u, err := socks.Associate(ctx, addr)
		if err != nil {
			t.Fatalf("switch %d: %v", i, err)
		}
		at := time.Now()
		r := mustSwitch(t, e, "app", n)
		if r.TCP != 1 || r.UDP != 1 {
			t.Fatalf("switch %d closed %d TCP and %d UDP sessions, want 1 and 1", i, r.TCP, r.UDP)
		}
		if !isClosed(conn) {
			t.Fatalf("switch %d left the TCP session open", i)
		}
		conn.Close()
		u.Close()
		conn = open(n)
		slowest = max(slowest, time.Since(at))
		if src := e.proxy("app").Server.Binding().Src4; (src == srcA) != (i%2 == 0) {
			t.Fatalf("switch %d: the app is on %v", i, src)
		}
		if i == 10 {
			g1, h1 = measure()
		}
	}
	g2, h2 := measure()
	t.Logf("50 switches done; slowest switch plus reconnect %d ms", slowest.Milliseconds())
	t.Logf("after 10 switches: %d goroutines, %d OS handles; after 50: %d goroutines, %d OS handles", g1, h1, g2, h2)
	if g2 > g1+4 || h2 > h1+16 { // one leaked socket per switch would add 40
		t.Errorf("something leaked over 40 switches")
	}
	conn.Close()
	waitLive(t, "the app's sessions to end", 5*time.Second, func() bool {
		s, _ := e.App("app")
		return s.TCP == 0 && s.UDP == 0
	})
	other.check(t, "during the 50 switches")
	t.Logf("the other app kept one connection through all 50: %d requests on it", other.n.Load())
}
