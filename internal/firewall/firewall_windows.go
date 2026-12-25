//go:build windows

// Package firewall keeps chosen programs off the internet, or on certain
// networks, with the filtering platform that is part of Windows, and says
// what it stopped. No driver is installed and no firewall rule is saved: the
// filters belong to a dynamic session, which Windows removes when the process
// ends, however it ends.
package firewall

import (
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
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
	procSubscribe       = dll.NewProc("FwpmNetEventSubscribe1")
	procGetOption       = dll.NewProc("FwpmEngineGetOption0")
	layerConnectV4      = windows.GUID{Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33, Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}}
	layerConnectV6      = windows.GUID{Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc, Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}}
	layerAcceptV4       = windows.GUID{Data1: 0xe1cd9fe7, Data2: 0xf4b5, Data3: 0x4273, Data4: [8]byte{0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50}}
	layerAcceptV6       = windows.GUID{Data1: 0xa3b42c97, Data2: 0x9f04, Data3: 0x4672, Data4: [8]byte{0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f}}
	conditionAppID      = windows.GUID{Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5, Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71}}
	conditionFlags      = windows.GUID{Data1: 0x632ce23b, Data2: 0x5167, Data3: 0x435c, Data4: [8]byte{0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c}}
	conditionInterface  = windows.GUID{Data1: 0x4cd62a49, Data2: 0x59c3, Data3: 0x4969, Data4: [8]byte{0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4}}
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
	typeUint64     = 4 // the value is a pointer to the number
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
	eventDrop     = 3 // FWPM_NET_EVENT_TYPE_CLASSIFY_DROP
	optionEvents  = 0 // FWPM_ENGINE_COLLECT_NET_EVENTS
)

// How much each kind of filter weighs. The heaviest that matches decides.
const (
	weighBlock     = 1  // everywhere
	weighCovered   = 8  // but not on these networks
	weighOffline   = 12 // these programs there too
	weighThisPlace = 15 // and never on the local network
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

// netEvent is FWPM_NET_EVENT2: its header, a type, and a pointer to what
// belongs to that type.
type netEvent struct {
	time                  windows.Filetime
	flags, ipVersion      uint32
	protocol              uint8
	local, remote         [4]uint32
	localPort, remotePort uint16
	scope                 uint32
	app                   byteBlob
	user                  *windows.SID
	family                uint32
	pkg                   *windows.SID
	kind                  uint32
	filter                *uint64 // FWPM_NET_EVENT_CLASSIFY_DROP2 starts with the filter's id
}

type subscription struct { // FWPM_NET_EVENT_SUBSCRIPTION0
	template unsafe.Pointer // nil for all events
	flags    uint32
	session  windows.GUID
}

type addrMask struct{ addr, mask uint32 }

// lanMasks are lan as Windows wants them.
var lanMasks = func() []addrMask {
	out := make([]addrMask, len(lan))
	for i, p := range lan {
		a := p.Addr().As4()
		out[i] = addrMask{binary.BigEndian.Uint32(a[:]), uint32(uint64(0xffffffff) << (32 - p.Bits()))}
	}
	return out
}()

// call passes pointers on as numbers. The directive keeps what they point at
// in one place meanwhile.
//
//go:uintptrescapes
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
	// luids are kept here because a filter only holds their addresses, and
	// memory on a stack can move.
	luids []uint64

	// Windows reports what it blocked on a thread of its own, which must
	// not wait for mu.
	attempts chan Attempt
	deaf     error                             // why it does not
	named    map[uint64]string                 // the programs that ids block
	programs atomic.Pointer[map[uint64]string] // named, and what it was before
	number   uintptr                           // in guards
	events   windows.Handle
}

// Attempt is a connection or datagram of a program that was blocked.
type Attempt struct {
	Program string // as it was given to Block
	Proto   string // TCP, UDP or IP protocol and its number
}

// guards are the open ones. Windows gives their number back with each event.
var guards struct {
	once     sync.Once
	callback uintptr

	mu   sync.Mutex
	last uintptr
	all  map[uintptr]*Guard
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
	g.attempts = make(chan Attempt, 32)
	if err := g.listen(); err != nil {
		g.deaf = fmt.Errorf("asking Windows to report what it blocks: %w", err)
	}
	return g, nil
}

// Attempts says what was blocked since, to one reader. Attempts are lost
// while nobody reads. The error is why there will not be any.
func (g *Guard) Attempts() (<-chan Attempt, error) { return g.attempts, g.deaf }

// listen makes Windows report what it blocks.
func (g *Guard) listen() error {
	var on *value
	if err := call(procGetOption, uintptr(g.engine), optionEvents, uintptr(unsafe.Pointer(&on))); err != nil {
		return err
	}
	collects := uint32(on.data) != 0
	procFreeMemory.Call(uintptr(unsafe.Pointer(&on)))
	if !collects {
		return errors.New("that is switched off on this PC")
	}
	guards.once.Do(func() {
		guards.all = map[uintptr]*Guard{}
		guards.callback = windows.NewCallback(func(number uintptr, ev *netEvent) uintptr {
			guards.mu.Lock()
			g := guards.all[number]
			guards.mu.Unlock()
			if g != nil {
				g.heard(ev)
			}
			return 0
		})
	})
	guards.mu.Lock()
	guards.last++
	g.number = guards.last
	guards.all[g.number] = g
	guards.mu.Unlock()
	var all subscription
	return call(procSubscribe, uintptr(g.engine), uintptr(unsafe.Pointer(&all)), guards.callback, g.number, uintptr(unsafe.Pointer(&g.events)))
}

// heard passes on one event if it is about a program in Block. Windows
// reports what every firewall on this PC stops.
func (g *Guard) heard(ev *netEvent) {
	programs := g.programs.Load()
	if programs == nil || ev.kind != eventDrop || ev.filter == nil {
		return
	}
	program, ok := (*programs)[*ev.filter]
	if !ok {
		return
	}
	proto, ok := map[uint8]string{6: "TCP", 17: "UDP"}[ev.protocol]
	if !ok {
		proto = fmt.Sprintf("IP protocol %d", ev.protocol)
	}
	select {
	case g.attempts <- Attempt{program, proto}:
	default: // there are more than anybody reads
	}
}

// Block keeps exactly these programs (full paths of existing files) off the
// internet from now on: the offline ones everywhere, the redirected ones
// except over the networks in covered (interface LUIDs). A program in both
// lists is offline. Nobody on the internet can connect to an offline program
// either. It replaces what an earlier call said. This computer and the local
// network stay reachable. Connections that are open already are cut too. The
// change is made in one step; a program that cannot be identified is reported
// and does not stop the others from being blocked.
func (g *Guard) Block(offline, redirected []string, covered []uint64) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	type app struct {
		program string
		id      *byteBlob
	}
	var problems []error
	find := func(programs []string) (apps []app) {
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
			apps = append(apps, app{p, id})
		}
		return apps
	}
	off, on := find(offline), find(redirected)
	defer func() {
		for _, a := range slices.Concat(off, on) {
			procFreeMemory.Call(uintptr(unsafe.Pointer(&a.id)))
		}
	}()
	err := g.replace(func(add func(f filter, conds []condition, program string) error) error {
		if len(off)+len(on) == 0 {
			return nil
		}
		var near []condition // the same field twice means "or"
		for i := range lanMasks {
			near = append(near, condition{conditionRemoteAddr, matchEqual, value{typeV4AddrMask, uintptr(unsafe.Pointer(&lanMasks[i]))}})
		}
		// A permit here only means that this block does not apply; other
		// firewalls still decide.
		err := add(filter{layer: layerConnectV4, weight: value{typeUint8, weighThisPlace}, action: actionPermit}, near, "")
		if err == nil {
			err = add(filter{layer: layerAcceptV4, weight: value{typeUint8, weighThisPlace}, action: actionPermit}, near, "")
		}
		if g.luids = slices.Clone(covered); len(g.luids) > 0 && len(on) > 0 {
			var there []condition // any of the programs, and any of the networks
			for _, a := range on {
				there = append(there, condition{conditionAppID, matchEqual, value{typeByteBlob, uintptr(unsafe.Pointer(a.id))}})
			}
			for i := range g.luids {
				there = append(there, condition{conditionInterface, matchEqual, value{typeUint64, uintptr(unsafe.Pointer(&g.luids[i]))}})
			}
			for _, l := range []windows.GUID{layerConnectV4, layerConnectV6} {
				if err == nil {
					err = add(filter{layer: l, weight: value{typeUint8, weighCovered}, action: actionPermit}, there, "")
				}
			}
		}
		block := func(apps []app, weight uintptr, attempts bool, layers ...windows.GUID) {
			for _, a := range apps {
				for _, l := range layers {
					if !attempts {
						a.program = ""
					}
					if err == nil {
						err = add(filter{layer: l, weight: value{typeUint8, weight}, action: actionBlock}, []condition{
							{conditionAppID, matchEqual, value{typeByteBlob, uintptr(unsafe.Pointer(a.id))}},
							{conditionFlags, matchNoneSet, value{typeUint32, flagLoopback}},
						}, a.program)
					}
				}
			}
		}
		block(off, weighOffline, true, layerConnectV4, layerConnectV6)
		block(off, weighOffline, false, layerAcceptV4, layerAcceptV6) // others did that, not the program
		block(on, weighBlock, true, layerConnectV4, layerConnectV6)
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
	return g.replace(func(func(filter, []condition, string) error) error { return nil })
}

// replace swaps all filters for the ones fill adds, in one transaction. On
// an error the earlier filters stay. program is what a filter blocks, if
// anything.
func (g *Guard) replace(fill func(add func(f filter, conds []condition, program string) error) error) error {
	if g.engine == 0 {
		return errors.New("the block was closed")
	}
	if err := call(procBegin, uintptr(g.engine), 0); err != nil {
		return err
	}
	name, _ := windows.UTF16PtrFromString("SplitLink: keeps managed apps on their networks")
	var ids []uint64
	named := map[uint64]string{}
	err := func() error {
		for _, id := range g.ids {
			if err := call(procFilterDelete, uintptr(g.engine), uintptr(id)); err != nil && !errors.Is(err, windows.Errno(errNotFound)) {
				return err
			}
		}
		return fill(func(f filter, conds []condition, program string) error {
			f.display.name, f.subLayer = name, g.layer
			f.numConditions, f.conditions = uint32(len(conds)), &conds[0]
			var id uint64
			err := call(procFilterAdd, uintptr(g.engine), uintptr(unsafe.Pointer(&f)), 0, uintptr(unsafe.Pointer(&id)))
			runtime.KeepAlive(conds)
			ids = append(ids, id)
			if program != "" {
				named[id] = program
			}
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
	both := maps.Clone(named) // reports come a moment later
	maps.Copy(both, g.named)
	g.programs.Store(&both)
	g.ids, g.named = ids, named
	return nil
}

// Close lets every program through and ends the session.
func (g *Guard) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.engine == 0 {
		return nil
	}
	guards.mu.Lock()
	delete(guards.all, g.number)
	guards.mu.Unlock()
	err := call(procEngineClose, uintptr(g.engine)) // this also ends the reports
	g.engine, g.ids = 0, nil
	return err
}
