package ifbind

import (
	"encoding/binary"
	"testing"
	"unsafe"
)

// The value passed for IP_UNICAST_IF must hold the index in network byte
// order in memory: the most significant byte first.
func TestV4ValueIsNetworkByteOrder(t *testing.T) {
	for _, idx := range []uint32{1, 11, 255, 256, 0x01020304} {
		v := V4Value(idx)
		mem := (*[4]byte)(unsafe.Pointer(&v))[:]
		if got := binary.BigEndian.Uint32(mem); got != idx {
			t.Errorf("idx %d: memory %x decodes big-endian to %d", idx, mem, got)
		}
	}
}

// On little-endian Windows, ifIndex 11 must become 0x0B000000.
func TestV4ValueLittleEndianHost(t *testing.T) {
	one := uint16(1)
	if (*[2]byte)(unsafe.Pointer(&one))[0] != 1 {
		t.Skip("big-endian host")
	}
	if got := V4Value(11); got != 0x0B000000 {
		t.Fatalf("V4Value(11) = %#x, want 0x0B000000", got)
	}
}

func TestV6ValueIsHostOrder(t *testing.T) {
	if V6Value(11) != 11 {
		t.Fatal("IPV6_UNICAST_IF takes host byte order")
	}
}
