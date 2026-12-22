package engine

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"splitlink/internal/socks"
)

// Public endpoints the checks use. Only Cloudflare: its trace page (over
// IPv4 and IPv6), its STUN server, its DNS resolver and its speed-test
// download.
const (
	TraceURL    = "https://1.1.1.1/cdn-cgi/trace"
	TraceURL6   = "https://[2606:4700:4700::1111]/cdn-cgi/trace"
	DownloadURL = "https://speed.cloudflare.com/__down?bytes=%d"
	STUNServer  = "stun.cloudflare.com:3478"
	DNSServer   = "1.1.1.1:53"
)

// DialFunc opens a TCP connection to host:port.
type DialFunc func(ctx context.Context, hostport string) (net.Conn, error)

// ViaProxy returns a DialFunc that connects through the SOCKS5 proxy at
// addr. Host names are resolved by the proxy (on its network).
func ViaProxy(addr netip.AddrPort) DialFunc {
	return func(ctx context.Context, hostport string) (net.Conn, error) {
		t, err := socks.ParseTarget(hostport)
		if err != nil {
			return nil, err
		}
		c, _, err := socks.Dial(ctx, addr, t)
		return c, err
	}
}

// HTTPClient returns an HTTP client whose connections use dial.
func HTTPClient(dial DialFunc, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		DialContext:       func(ctx context.Context, _, hostport string) (net.Conn, error) { return dial(ctx, hostport) },
		DisableKeepAlives: true,
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}

// Trace is what Cloudflare's trace page reports.
type Trace struct {
	PublicIP netip.Addr
	Colo     string // Cloudflare data centre that answered
	Took     time.Duration
}

// GetTrace fetches a trace page using dial.
func GetTrace(ctx context.Context, dial DialFunc, url string) (Trace, error) {
	var r Trace
	start := time.Now()
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	resp, err := HTTPClient(dial, 15*time.Second).Do(req)
	if err != nil {
		return r, err
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(io.LimitReader(resp.Body, 8192))
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), "=")
		switch k {
		case "ip":
			r.PublicIP, _ = netip.ParseAddr(v)
		case "colo":
			r.Colo = v
		}
	}
	r.Took = time.Since(start)
	if !r.PublicIP.IsValid() {
		return r, errors.New("trace page had no ip= line")
	}
	return r, nil
}

// PacketPath sends datagrams to one fixed destination and receives
// replies: through a SOCKS5 UDP association, or directly.
type PacketPath interface {
	Send(p []byte) error
	Recv(p []byte) (int, error)
	SetReadDeadline(t time.Time) error
	Close() error
}

type socksPath struct {
	u   *socks.UDPAssociation
	dst socks.Addr
}

func (s *socksPath) Send(p []byte) error { return s.u.WriteTo(p, s.dst) }
func (s *socksPath) Recv(p []byte) (int, error) {
	n, _, err := s.u.ReadFrom(p)
	return n, err
}
func (s *socksPath) SetReadDeadline(t time.Time) error { return s.u.SetReadDeadline(t) }
func (s *socksPath) Close() error                      { return s.u.Close() }

// UDPViaProxy opens a UDP association to dst ("host:port") through the
// proxy at addr.
func UDPViaProxy(ctx context.Context, addr netip.AddrPort, dst string) (PacketPath, error) {
	t, err := socks.ParseTarget(dst)
	if err != nil {
		return nil, err
	}
	u, err := socks.Associate(ctx, addr)
	if err != nil {
		return nil, err
	}
	return &socksPath{u: u, dst: t}, nil
}

// STUN asks a STUN server which public address the datagrams came from.
func STUN(ctx context.Context, p PacketPath) (netip.AddrPort, error) {
	var txid [12]byte
	rand.Read(txid[:])
	req := make([]byte, 20)
	binary.BigEndian.PutUint16(req[0:], 0x0001) // Binding Request
	binary.BigEndian.PutUint32(req[4:], stunCookie)
	copy(req[8:], txid[:])

	buf := make([]byte, 1500)
	for attempt := 0; attempt < 4; attempt++ {
		if err := p.Send(req); err != nil {
			return netip.AddrPort{}, err
		}
		p.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		for {
			n, err := p.Recv(buf)
			if err != nil {
				break // timeout: resend
			}
			if ap, ok := parseSTUN(buf[:n], txid); ok {
				return ap, nil
			}
		}
		if ctx.Err() != nil {
			return netip.AddrPort{}, ctx.Err()
		}
	}
	return netip.AddrPort{}, errors.New("no STUN answer")
}

const stunCookie = 0x2112A442

func parseSTUN(p []byte, txid [12]byte) (netip.AddrPort, bool) {
	if len(p) < 20 || binary.BigEndian.Uint16(p[0:]) != 0x0101 ||
		binary.BigEndian.Uint32(p[4:]) != stunCookie || string(p[8:20]) != string(txid[:]) {
		return netip.AddrPort{}, false
	}
	attrs := p[20:]
	var mapped netip.AddrPort
	for len(attrs) >= 4 {
		typ := binary.BigEndian.Uint16(attrs[0:])
		ln := int(binary.BigEndian.Uint16(attrs[2:]))
		if len(attrs) < 4+ln {
			break
		}
		v := attrs[4 : 4+ln]
		switch typ {
		case 0x0020: // XOR-MAPPED-ADDRESS
			if ap, ok := stunAddr(v, true, txid); ok {
				return ap, true
			}
		case 0x0001: // MAPPED-ADDRESS
			if ap, ok := stunAddr(v, false, txid); ok {
				mapped = ap
			}
		}
		attrs = attrs[4+((ln+3)&^3):]
	}
	return mapped, mapped.IsValid()
}

func stunAddr(v []byte, xor bool, txid [12]byte) (netip.AddrPort, bool) {
	if len(v) < 8 {
		return netip.AddrPort{}, false
	}
	port := binary.BigEndian.Uint16(v[2:])
	var key [16]byte
	binary.BigEndian.PutUint32(key[:], stunCookie)
	copy(key[4:], txid[:])
	if xor {
		port ^= uint16(stunCookie >> 16)
	}
	switch v[1] {
	case 0x01:
		var a [4]byte
		copy(a[:], v[4:8])
		if xor {
			for i := range a {
				a[i] ^= key[i]
			}
		}
		return netip.AddrPortFrom(netip.AddrFrom4(a), port), true
	case 0x02:
		if len(v) < 20 {
			return netip.AddrPort{}, false
		}
		var a [16]byte
		copy(a[:], v[4:20])
		if xor {
			for i := range a {
				a[i] ^= key[i]
			}
		}
		return netip.AddrPortFrom(netip.AddrFrom16(a), port), true
	}
	return netip.AddrPort{}, false
}

// UDPBurst is the outcome of DNSBurst.
type UDPBurst struct {
	Sent, Answered int
	SendTime       time.Duration // first to last send
}

// DNSBurst sends n DNS queries (example.com, type A) on p and counts the
// answers. afterSend runs right after the last query is sent, so callers
// can read adapter counters over just the sending window.
func DNSBurst(p PacketPath, n int, afterSend func()) (UDPBurst, error) {
	var r UDPBurst
	seen := make(map[uint16]bool, n)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		for len(seen) < n {
			p.SetReadDeadline(time.Now().Add(3 * time.Second))
			m, err := p.Recv(buf)
			if err != nil {
				return
			}
			if m >= 12 && buf[2]&0x80 != 0 { // a response
				seen[binary.BigEndian.Uint16(buf)] = true
			}
		}
	}()
	start := time.Now()
	for i := 0; i < n; i++ {
		if err := p.Send(dnsQuery(uint16(i), "example.com")); err != nil {
			return r, err
		}
		r.Sent++
		if i%20 == 19 {
			time.Sleep(10 * time.Millisecond) // pace, do not flood
		}
	}
	r.SendTime = time.Since(start)
	if afterSend != nil {
		afterSend()
	}
	<-done
	r.Answered = len(seen)
	return r, nil
}

func dnsQuery(id uint16, name string) []byte {
	b := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(b[0:], id)
	binary.BigEndian.PutUint16(b[2:], 0x0100) // recursion desired
	binary.BigEndian.PutUint16(b[4:], 1)      // one question
	for _, label := range strings.Split(name, ".") {
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	return append(b, 0, 0, 1, 0, 1) // root, type A, class IN
}

// DownloadResult is the outcome of Download.
type DownloadResult struct {
	Bytes int64
	Took  time.Duration // body only
}

// Mbps is the average download speed.
func (d DownloadResult) Mbps() float64 {
	if d.Took <= 0 {
		return 0
	}
	return float64(d.Bytes) * 8 / d.Took.Seconds() / 1e6
}

// Download fetches size bytes using dial, or as many as arrive within
// limit on a slow network. onBody runs when the response headers have
// arrived and onDone when the body has been read, so callers can read
// adapter counters over just the transfer.
func Download(ctx context.Context, dial DialFunc, size int, limit time.Duration, onBody, onDone func()) (DownloadResult, error) {
	var r DownloadResult
	req, _ := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf(DownloadURL, size), nil)
	resp, err := HTTPClient(dial, 60*time.Second).Do(req)
	if err != nil {
		return r, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return r, fmt.Errorf("download: HTTP %s", resp.Status)
	}
	if onBody != nil {
		onBody()
	}
	start := time.Now()
	var timeUp atomic.Bool
	stop := time.AfterFunc(limit, func() { timeUp.Store(true); resp.Body.Close() })
	r.Bytes, err = io.Copy(io.Discard, resp.Body)
	r.Took = time.Since(start)
	stop.Stop()
	if timeUp.Load() {
		err = nil // stopped on purpose; Bytes says how much arrived
	}
	if onDone != nil {
		onDone()
	}
	return r, err
}
