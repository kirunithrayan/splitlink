//go:build windows

// Package conns closes the connections programs already have. A program that
// was connected before it got a rule would otherwise keep using its old
// network: the redirector only takes over new connections.
package conns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"splitlink/internal/protect"
)

var (
	iphlpapi = windows.NewLazySystemDLL("iphlpapi.dll")
	getTable = iphlpapi.NewProc("GetExtendedTcpTable")
	setEntry = iphlpapi.NewProc("SetTcpEntry")
)

// row is MIB_TCPROW_OWNER_PID. Its first five fields are MIB_TCPROW.
type row struct {
	state                uint32
	localIP, localPort   uint32 // in network byte order
	remoteIP, remotePort uint32
	pid                  uint32
}

const (
	listening = 2
	timeWait  = 11
	deleteTCB = 12
)

// Close closes the programs' TCP connections over IPv4, except those within
// this PC, and returns how many there were. It needs administrator rights.
// Windows has no such call for IPv6, and none for UDP, which has no
// connections. programs are full paths. If from is given, only connections
// from these addresses of this PC are closed.
func Close(programs []string, from ...netip.Addr) (int, error) {
	rows, err := of(programs, from)
	if len(rows) == 0 {
		return 0, err
	}
	for _, r := range rows {
		r.state = deleteTCB
		setEntry.Call(uintptr(unsafe.Pointer(&r)))
	}
	// Windows gives the same answer when it is not allowed and when the
	// connection is gone already, so look again.
	now, err := of(programs, from)
	if err != nil {
		return 0, err
	}
	left := 0
	for _, r := range rows {
		if slices.ContainsFunc(now, func(n row) bool { n.state = r.state; return n == r }) {
			left++
		}
	}
	if left > 0 {
		return len(rows) - left, fmt.Errorf("Windows kept %d of %d connections open", left, len(rows))
	}
	return len(rows), nil
}

// of lists the programs' connections, from any address if from is empty.
func of(programs []string, from []netip.Addr) ([]row, error) {
	paths, names := map[string]bool{}, map[string]bool{}
	for _, p := range programs {
		paths[strings.ToLower(p)] = true
		names[strings.ToLower(filepath.Base(p))] = true
	}
	if len(paths) == 0 {
		return nil, nil
	}
	running, err := protect.Processes(func(name string) bool { return names[strings.ToLower(name)] })
	if err != nil {
		return nil, err
	}
	pids := map[uint32]bool{}
	for _, p := range running {
		if paths[strings.ToLower(p.Path)] {
			pids[p.PID] = true
		}
	}
	if len(pids) == 0 {
		return nil, nil
	}
	all, err := table()
	var out []row
	for _, r := range all {
		if pids[r.pid] && r.state > listening && r.state < timeWait && !addr(r.remoteIP).IsLoopback() &&
			(len(from) == 0 || slices.Contains(from, addr(r.localIP))) {
			out = append(out, r)
		}
	}
	return out, err
}

func addr(ip uint32) netip.Addr {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], ip)
	return netip.AddrFrom4(b)
}

func table() ([]row, error) {
	const ownerPIDAll = 5
	size := uint32(64 << 10)
	for range 5 { // the table can grow between two calls
		buf := make([]uint32, size/4+1)
		code, _, _ := getTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, windows.AF_INET, ownerPIDAll, 0)
		switch windows.Errno(code) {
		case 0:
			n := int(buf[0])
			if n == 0 {
				return nil, nil
			}
			return append([]row{}, unsafe.Slice((*row)(unsafe.Pointer(&buf[1])), n)...), nil
		case windows.ERROR_INSUFFICIENT_BUFFER:
			size += 16 << 10
		default:
			return nil, windows.Errno(code)
		}
	}
	return nil, errors.New("the list of connections keeps growing")
}
