// Command client stands in for a user's app in the redirect test. It knows
// nothing about proxies or networks: it opens ordinary sockets and prints
// which public address the internet saw.
//
//	client who            one HTTPS request and one UDP exchange
//	client call           one UDP socket, a datagram every 20 ms (like a voice call)
//	client web            one request every 100 ms on one kept-alive connection
//	client get <bytes>    one download
//	client knock <u> <w> <ip>
//	                      a new UDP socket to server u and a new connection to web
//	                      server w every 100 ms, and every 5 ms for half a second
//	                      after this PC gets the address ip; prints "asked" and
//	                      every answer
//	client again <u>      a UDP socket to server u that is closed at once, and
//	                      another on the same port 0.1, 0.5 and 1.5 s later; prints
//	                      every answer
//	client hold <w> <ip>  a new connection to web server w every 200 ms, or 10 ms as
//	                      above, left open for 3 s; says when it was asked for, how
//	                      long it took and lasted, and from where
//
// call, web, knock, again and hold run until their input closes. Lines start with
// the time in nanoseconds.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"os"
	"strings"
	"time"
)

const (
	trace = "https://1.1.1.1/cdn-cgi/trace"
	stun  = "stun.cloudflare.com:3478"
	magic = 0x2112A442
)

func say(f string, a ...any) {
	fmt.Printf("%d %s\n", time.Now().UnixNano(), fmt.Sprintf(f, a...))
}

func main() {
	stop := make(chan struct{})
	go func() { io.Copy(io.Discard, os.Stdin); close(stop) }()
	switch os.Args[1] {
	case "who":
		who()
	case "call":
		call(stop)
	case "web":
		web(stop)
	case "get":
		get(os.Args[2])
	case "knock":
		pace(stop, os.Args[4], 100*time.Millisecond, 5*time.Millisecond, func() { knock(os.Args[2], os.Args[3]) })
	case "again":
		pace(stop, "", 250*time.Millisecond, 0, func() { again(os.Args[2]) })
	case "hold":
		pace(stop, os.Args[3], 200*time.Millisecond, 10*time.Millisecond, func() { hold(os.Args[2]) })
	}
}

// pace calls do every slow until stop, and every fast for half a second after
// this PC gets the address ip. Asking fast all the time would use up Windows'
// ports, and then programs get one that was in use a moment ago.
func pace(stop chan struct{}, ip string, slow, fast time.Duration, do func()) {
	had, quick, last := true, time.Time{}, time.Time{}
	for t := time.NewTicker(5 * time.Millisecond); ; <-t.C {
		select {
		case <-stop:
			return
		default:
		}
		every := slow
		if ip != "" {
			c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip)})
			if err == nil {
				c.Close()
				if !had {
					quick = time.Now()
				}
			}
			had = err == nil
			if time.Since(quick) < 500*time.Millisecond {
				every = fast
			}
		}
		if time.Since(last) >= every {
			last = time.Now()
			do()
		}
	}
}

func hold(web string) {
	go func() {
		asked := time.Now()
		c, err := net.DialTimeout("tcp4", web, 2*time.Second)
		if err != nil {
			return
		}
		defer c.Close()
		made := time.Now()
		c.SetDeadline(made.Add(3 * time.Second))
		c.Read(make([]byte, 1)) // the server waits for a question
		say("held %d %d %d %s", asked.UnixNano(), made.Sub(asked).Milliseconds(), time.Since(made).Milliseconds(), c.LocalAddr())
	}()
}

// again gives a redirector that remembers ports the chance to take the second
// socket for the first, whose program it could not find because it was gone.
func again(udp string) {
	to := netip.MustParseAddrPort(udp)
	for _, pause := range []time.Duration{100, 500, 1500} {
		go func() {
			c, err := net.ListenUDP("udp4", nil)
			if err != nil {
				return
			}
			c.WriteToUDPAddrPort(request(), to)
			port := c.LocalAddr().(*net.UDPAddr).Port
			c.Close()
			time.Sleep(pause * time.Millisecond)
			if c, err = net.ListenUDP("udp4", &net.UDPAddr{Port: port}); err != nil {
				return
			}
			defer c.Close()
			at, buf := time.Now(), make([]byte, 1500)
			c.WriteToUDPAddrPort(request(), to)
			c.SetDeadline(at.Add(time.Second))
			if n, _, err := c.ReadFromUDPAddrPort(buf); err == nil {
				say("udp answer to %d, %s, on a port used %d ms before", at.UnixNano(), mapped(buf[:n]), pause)
			}
		}()
	}
}

// knock never keeps a socket: each one is a new chance to slip out over a
// network that has just appeared.
func knock(udp, web string) {
	to := netip.MustParseAddrPort(udp)
	say("asked")
	go func() {
		c, err := net.ListenUDP("udp4", nil)
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		c.WriteToUDPAddrPort(request(), to)
		buf, at := make([]byte, 1500), time.Now()
		if n, _, err := c.ReadFromUDPAddrPort(buf); err == nil {
			say("udp answer to %d, %s", at.UnixNano(), mapped(buf[:n]))
		}
	}()
	go func() {
		at := time.Now()
		c, err := net.DialTimeout("tcp4", web, 2*time.Second)
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		io.WriteString(c, "HEAD / HTTP/1.0\r\n\r\n")
		if n, _ := c.Read(make([]byte, 100)); n > 0 {
			say("web answer to %d, %d bytes", at.UnixNano(), n)
		}
	}()
}

func client() *http.Client {
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 1}}
}

// ask fetches the trace page and says whether it used a new connection.
func ask(c *http.Client) (ip string, fresh bool, err error) {
	ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
		GotConn: func(i httptrace.GotConnInfo) { fresh = !i.Reused },
	})
	req, _ := http.NewRequestWithContext(ctx, "GET", trace, nil)
	resp, err := c.Do(req)
	if err != nil {
		return "", fresh, err
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "ip="); ok {
			ip = v
		}
	}
	return ip, fresh, sc.Err()
}

func who() {
	if ip, _, err := ask(client()); err != nil {
		say("tcp error %v", err)
	} else {
		say("tcp %s", ip)
	}
	c, dst, err := udp()
	if err != nil {
		say("udp error %v", err)
		return
	}
	buf := make([]byte, 1500)
	for range 4 {
		c.WriteToUDPAddrPort(request(), dst)
		c.SetReadDeadline(time.Now().Add(time.Second))
		if n, _, err := c.ReadFromUDPAddrPort(buf); err == nil {
			say("udp %s", mapped(buf[:n]))
			return
		}
	}
	say("udp error no answer")
}

func web(stop chan struct{}) {
	c := client()
	for {
		select {
		case <-stop:
			return
		case <-time.After(100 * time.Millisecond):
		}
		ip, fresh, err := ask(c)
		switch {
		case err != nil:
			say("error %v", err)
		case fresh:
			say("%s new", ip)
		default:
			say("%s same", ip)
		}
	}
}

func call(stop chan struct{}) {
	c, dst, err := udp()
	if err != nil {
		say("error %v", err)
		return
	}
	go func() {
		t := time.NewTicker(20 * time.Millisecond)
		defer t.Stop()
		for range t.C {
			if _, err := c.WriteToUDPAddrPort(request(), dst); err != nil {
				say("error %v", err)
			}
		}
	}()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, _, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				say("error %v", err)
				time.Sleep(20 * time.Millisecond)
				continue
			}
			say("%s", mapped(buf[:n]))
		}
	}()
	<-stop
}

func get(size string) {
	resp, err := http.Get("https://speed.cloudflare.com/__down?bytes=" + size)
	if err != nil {
		say("error %v", err)
		return
	}
	defer resp.Body.Close()
	n, err := io.Copy(io.Discard, resp.Body)
	say("got %d %v", n, err)
}

func udp() (*net.UDPConn, netip.AddrPort, error) {
	ips, err := net.DefaultResolver.LookupNetIP(context.Background(), "ip4", strings.Split(stun, ":")[0])
	if err != nil {
		return nil, netip.AddrPort{}, err
	}
	c, err := net.ListenUDP("udp4", nil)
	return c, netip.AddrPortFrom(ips[0].Unmap(), 3478), err
}

func request() []byte {
	b := make([]byte, 20)
	binary.BigEndian.PutUint16(b, 1)
	binary.BigEndian.PutUint32(b[4:], magic)
	rand.Read(b[8:])
	return b
}

// mapped returns the public IPv4 address in a STUN answer.
func mapped(p []byte) string {
	for i := 20; i+12 <= len(p); {
		kind, size := binary.BigEndian.Uint16(p[i:]), int(binary.BigEndian.Uint16(p[i+2:]))
		if kind == 0x0020 && p[i+5] == 1 {
			var ip [4]byte
			binary.BigEndian.PutUint32(ip[:], binary.BigEndian.Uint32(p[i+8:])^magic)
			return netip.AddrFrom4(ip).String()
		}
		i += 4 + (size+3)&^3
	}
	return "unreadable"
}
