// Command client stands in for a user's app in the redirect test. It knows
// nothing about proxies or networks: it opens ordinary sockets and prints
// which public address the internet saw.
//
//	client who           one HTTPS request and one UDP exchange
//	client call          one UDP socket, a datagram every 20 ms (like a voice call)
//	client web           one request every 100 ms on one kept-alive connection
//	client get <bytes>   one download
//
// call and web run until their input closes. Lines start with the time in
// nanoseconds.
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
	}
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
