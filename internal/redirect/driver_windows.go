//go:build windows

package redirect

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The packet filter driver has a switch for each network adapter. ProxiFyre
// turns it on when Windows tells it about a network, which is a moment after
// programs can use that network: 0.1 to 0.15 s were measured. So SplitLink
// looks at the switches itself. The numbers below are from the driver's
// published header (ndisapi, include/Common.h, version 3.6.2).
const (
	driverDevice    = `\\.\NDISRD`
	ioctlAdapters   = 0x830020C4 // IOCTL_NDISRD_GET_TCPIP_INTERFACES
	ioctlGetMode    = 0x830020F4 // IOCTL_NDISRD_GET_ADAPTER_MODE
	modeSent        = 1          // MSTCP_FLAG_SENT_TUNNEL: ProxiFyre gets what programs send
	maxAdapters     = 32         // ADAPTER_LIST_SIZE
	adapterNameSize = 256        // ADAPTER_NAME_SIZE
)

// adapterList is TCP_AdapterList, which has no gaps between its fields: a
// count, then for every adapter a name, a handle, a kind, a hardware address
// and a packet size.
type adapterList [4 + maxAdapters*(adapterNameSize+8+4+6+2)]byte

func (l *adapterList) len() int {
	return min(int(binary.LittleEndian.Uint32(l[:])), maxAdapters)
}

func (l *adapterList) name(i int) string {
	b := l[4+i*adapterNameSize:][:adapterNameSize]
	if end := bytes.IndexByte(b, 0); end >= 0 {
		b = b[:end]
	}
	return string(b)
}

func (l *adapterList) handle(i int) []byte {
	return l[4+maxAdapters*adapterNameSize+i*8:][:8]
}

var guidToLUID = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("ConvertInterfaceGuidToLuid")

// Networks returns the networks the packet filter driver knows, as interface
// LUIDs, and for each whether ProxiFyre gets what programs send on it. It
// changes nothing. Needs administrator rights.
func Networks() (map[uint64]bool, error) {
	name, err := windows.UTF16PtrFromString(driverDevice)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return nil, fmt.Errorf("opening the packet filter driver: %w", err)
	}
	defer windows.CloseHandle(h)
	ask := func(code uint32, b []byte) error {
		var n uint32
		return windows.DeviceIoControl(h, code, &b[0], uint32(len(b)), &b[0], uint32(len(b)), &n, nil)
	}
	for try := 1; ; try++ {
		var l adapterList
		if err := ask(ioctlAdapters, l[:]); err != nil {
			return nil, fmt.Errorf("asking the packet filter driver for its networks: %w", err)
		}
		out, changed := map[uint64]bool{}, false
		for i := range l.len() {
			var mode [12]byte // ADAPTER_MODE: the handle and the flags
			copy(mode[:], l.handle(i))
			if err := ask(ioctlGetMode, mode[:]); err != nil {
				changed = true // since the list was read
				continue
			}
			if luid, err := adapterLUID(l.name(i)); err == nil {
				out[luid] = binary.LittleEndian.Uint32(mode[8:])&modeSent != 0
			}
		}
		if !changed || try == 3 {
			return out, nil
		}
	}
}

// Networks is what the function of the same name returns.
func (r *Redirector) Networks() (map[uint64]bool, error) { return Networks() }

// adapterLUID turns the driver's name of an adapter, \DEVICE\{GUID}, into the
// number Windows uses for it.
func adapterLUID(name string) (uint64, error) {
	at := strings.IndexByte(name, '{')
	if at < 0 {
		return 0, errors.New("no GUID in " + name)
	}
	guid, err := windows.GUIDFromString(name[at:])
	if err != nil {
		return 0, err
	}
	var luid uint64
	if code, _, _ := guidToLUID.Call(uintptr(unsafe.Pointer(&guid)), uintptr(unsafe.Pointer(&luid))); code != 0 {
		return 0, windows.Errno(code)
	}
	return luid, nil
}
