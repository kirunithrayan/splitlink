// Package ifbind forces a socket's outbound traffic onto one interface
// using IP_UNICAST_IF / IPV6_UNICAST_IF.
//
// Byte order matters and differs between the two options:
//   - IP_UNICAST_IF (IPv4) takes the interface index in NETWORK byte order.
//   - IPV6_UNICAST_IF takes the interface index in HOST byte order.
//
// See https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-ip-socket-options
package ifbind

import (
	"encoding/binary"
	"unsafe"
)

// Option numbers from ws2ipdef.h. Both happen to be 31.
const (
	IPUnicastIf   = 31 // IP_UNICAST_IF, level IPPROTO_IP
	IPv6UnicastIf = 31 // IPV6_UNICAST_IF, level IPPROTO_IPV6
)

// V4Value returns the DWORD to pass for IP_UNICAST_IF: the interface index
// laid out in memory in network (big-endian) byte order. On little-endian
// x86/x64/ARM64 Windows this equals htonl(ifIndex).
func V4Value(ifIndex uint32) uint32 {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], ifIndex)
	return *(*uint32)(unsafe.Pointer(&b[0]))
}

// V6Value returns the DWORD to pass for IPV6_UNICAST_IF (host byte order).
func V6Value(ifIndex uint32) uint32 { return ifIndex }
