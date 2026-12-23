//go:build windows

// Package firewall keeps chosen programs off the internet for a short time,
// with the filtering platform that is part of Windows. No driver is
// installed and no firewall rule is saved: the filters belong to a dynamic
// session, which Windows removes when the process ends, however it ends.
package firewall

import (
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	dll                 = windows.NewLazySystemDLL("fwpuclnt.dll")
	procEngineOpen      = dll.NewProc("FwpmEngineOpen0")
	procEngineClose     = dll.NewProc("FwpmEngineClose0")
	procBegin           = dll.NewProc("FwpmTransactionBegin0")
	procCommit          = dll.NewProc("FwpmTransactionCommit0")
	procAbort           = dll.NewProc("FwpmTransactionAbort0")
	procSubLayerAdd     = dll.NewProc("FwpmSubLayerAdd0")
	procFilterAdd       = dll.NewProc("FwpmFilterAdd0")
	procFilterDelete    = dll.NewProc("FwpmFilterDeleteById0")
	procAppIDFromFile   = dll.NewProc("FwpmGetAppIdFromFileName0")
	procFreeMemory      = dll.NewProc("FwpmFreeMemory0")
	layerConnectV4      = windows.GUID{Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33, Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}}
	layerConnectV6      = windows.GUID{Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc, Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}}
	conditionAppID      = windows.GUID{Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5, Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71}}
	conditionFlags      = windows.GUID{Data1: 0x632ce23b, Data2: 0x5167, Data3: 0x435c, Data4: [8]byte{0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c}}
	conditionRemoteAddr = windows.GUID{Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8, Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}}
)

// lan are the addresses the redirector leaves alone too, so a managed app
// reaches them directly at any time.
var lan = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("255.255.255.255/32"),
}

const (
	typeUint8      = 1
	typeUint32     = 3
	typeByteBlob   = 12
	typeV4AddrMask = 0x100

	matchEqual    = 0
	matchNoneSet  = 8
	flagLoopback  = 1
	actionBlock   = 0x1001
	actionPermit  = 0x1002
	sessionDyn    = 1
	authnWinNT    = 10
	errNotFound   = 0x80320003 // FWP_E_FILTER_NOT_FOUND
	sessionWaitMs = 5000
)

// The structures below are those of fwpmtypes.h and fwptypes.h on 64-bit
// Windows; TestLayout checks their sizes.
type displayData struct{ name, description *uint16 }

type byteBlob struct {
	size uint32
	data *byte
}

// value is FWP_VALUE0 and FWP_CONDITION_VALUE0: a type and a number or a
// pointer.
type value struct {
	kind uint32
	data uintptr
}

type session struct {
	key        windows.GUID
	display    displayData
	flags      uint32
	waitMs     uint32
	processID  uint32
	sid        *windows.SID
	username   *uint16
	kernelMode int32
}

type subLayer struct {
	key          windows.GUID
	display      displayData
	flags        uint32
	providerKey  *windows.GUID
	providerData byteBlob
	weight       uint16
}

type condition struct {
	field windows.GUID
	match uint32
	value value
}

type filter struct {
	key             windows.GUID
	display         displayData
	flags           uint32
	providerKey     *windows.GUID
	providerData    byteBlob
	layer           windows.GUID
	subLayer        windows.GUID
	weight          value
	numConditions   uint32
	conditions      *condition
	action          uint32
	actionKey       windows.GUID
	context         [2]uint64
	reserved        *windows.GUID
	id              uint64
	effectiveWeight value
}

type addrMask struct{ addr, mask uint32 }

func call(p *windows.LazyProc, args ...uintptr) error {
	if err := p.Find(); err != nil {
		return err
	}
	if r, _, _ := p.Call(args...); r != 0 {
		return windows.Errno(r)
	}
	return nil
}

// Guard blocks programs. Its zero value is not usable; see Open.
type Guard struct {
	mu     sync.Mutex
	engine windows.Handle
	layer  windows.GUID
	ids    []uint64
}

// Open connects to Windows' filtering platform. Needs administrator
// rights. Nothing is blocked yet.
func Open() (*Guard, error) {
	name, _ := windows.UTF16PtrFromString("SplitLink")
	s := session{display: displayData{name: name}, flags: sessionDyn, waitMs: sessionWaitMs}
	g := &Guard{}
	if err := call(procEngineOpen, 0, authnWinNT, 0, uintptr(unsafe.Pointer(&s)), uintptr(unsafe.Pointer(&g.engine))); err != nil {
		return nil, fmt.Errorf("opening Windows' filtering platform: %w", err)
	}
	key, err := windows.GenerateGUID()
	if err == nil {
		g.layer = key
		l := subLayer{key: key, display: displayData{name: name}, weight: 0xffff}
		err = call(procSubLayerAdd, uintptr(g.engine), uintptr(unsafe.Pointer(&l)), 0)
	}
	if err != nil {
		g.Close()
		return nil, fmt.Errorf("preparing Windows' filtering platform: %w", err)
	}
	return g, nil
}

// Block keeps exactly these programs (full paths of existing files) off the
// internet from now on, instead of those of an earlier call. This computer
// and the local network stay reachable. Connections that are open already
// are cut too. The change is made in one step; a program that cannot be
// identified is reported and does not stop the others from being blocked.
func (g *Guard) Block(programs []string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	var problems []error
	var apps []*byteBlob
	defer func() {
		for _, a := range apps {
			procFreeMemory.Call(uintptr(unsafe.Pointer(&a)))
		}
	}()
	for _, p := range programs {
		s, err := windows.UTF16PtrFromString(p)
		var id *byteBlob
		if err == nil {
			err = call(procAppIDFromFile, uintptr(unsafe.Pointer(s)), uintptr(unsafe.Pointer(&id)))
		}
		if err != nil {
			problems = append(problems, fmt.Errorf("%s: %w", p, err))
			continue
		}
		apps = append(apps, id)
	}
	err := g.replace(func(add func(f filter, conds []condition) error) error {
		if len(apps) == 0 {
			return nil
		}
		masks := make([]addrMask, len(lan))
		near := make([]condition, len(lan)) // the same field twice means "or"
		for i, p := range lan {
			a := p.Addr().As4()
			masks[i] = addrMask{uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3]), uint32(uint64(0xffffffff) << (32 - p.Bits()))}
			near[i] = condition{conditionRemoteAddr, matchEqual, value{typeV4AddrMask, uintptr(unsafe.Pointer(&masks[i]))}}
		}
		// A permit here only means that this block does not apply; other
		// firewalls still decide.
		err := add(filter{layer: layerConnectV4, weight: value{typeUint8, 15}, action: actionPermit}, near)
		runtime.KeepAlive(masks)
		for _, id := range apps {
			for _, l := range []windows.GUID{layerConnectV4, layerConnectV6} {
				if err == nil {
					err = add(filter{layer: l, weight: value{typeUint8, 1}, action: actionBlock}, []condition{
						{conditionAppID, matchEqual, value{typeByteBlob, uintptr(unsafe.Pointer(id))}},
						{conditionFlags, matchNoneSet, value{typeUint32, flagLoopback}},
					})
				}
			}
		}
		return err
	})
	if err != nil {
		problems = append(problems, err)
	}
	return errors.Join(problems...)
}

// Unblock lets every program through again.
func (g *Guard) Unblock() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.replace(func(func(filter, []condition) error) error { return nil })
}

// replace swaps all filters for the ones fill adds, in one transaction. On
// an error the earlier filters stay.
func (g *Guard) replace(fill func(add func(f filter, conds []condition) error) error) error {
	if g.engine == 0 {
		return errors.New("the block was closed")
	}
	if err := call(procBegin, uintptr(g.engine), 0); err != nil {
		return err
	}
	name, _ := windows.UTF16PtrFromString("SplitLink: managed apps wait for the redirector")
	var ids []uint64
	err := func() error {
		for _, id := range g.ids {
			if err := call(procFilterDelete, uintptr(g.engine), uintptr(id)); err != nil && !errors.Is(err, windows.Errno(errNotFound)) {
				return err
			}
		}
		return fill(func(f filter, conds []condition) error {
			f.display.name, f.subLayer = name, g.layer
			f.numConditions, f.conditions = uint32(len(conds)), &conds[0]
			var id uint64
			err := call(procFilterAdd, uintptr(g.engine), uintptr(unsafe.Pointer(&f)), 0, uintptr(unsafe.Pointer(&id)))
			runtime.KeepAlive(conds)
			ids = append(ids, id)
			return err
		})
	}()
	if err == nil {
		err = call(procCommit, uintptr(g.engine))
	}
	if err != nil {
		call(procAbort, uintptr(g.engine))
		return err
	}
	g.ids = ids
	return nil
}

// Close lets every program through and ends the session.
func (g *Guard) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.engine == 0 {
		return nil
	}
	err := call(procEngineClose, uintptr(g.engine))
	g.engine, g.ids = 0, nil
	return err
}
