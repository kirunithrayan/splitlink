//go:build windows

package netinfo

import (
	"golang.org/x/sys/windows"
)

// Counters are an adapter's cumulative traffic counters as Windows keeps
// them (all traffic on the adapter, not only SplitLink's).
type Counters struct {
	InOctets, OutOctets   uint64
	InPackets, OutPackets uint64 // unicast + non-unicast
}

// Sub returns c - o, field by field.
func (c Counters) Sub(o Counters) Counters {
	return Counters{
		InOctets:   c.InOctets - o.InOctets,
		OutOctets:  c.OutOctets - o.OutOctets,
		InPackets:  c.InPackets - o.InPackets,
		OutPackets: c.OutPackets - o.OutPackets,
	}
}

// ReadCounters reads the counters of the adapter with the given LUID.
func ReadCounters(luid uint64) (Counters, error) {
	var row windows.MibIfRow2
	row.InterfaceLuid = luid
	if err := windows.GetIfEntry2Ex(windows.MibIfEntryNormal, &row); err != nil {
		return Counters{}, err
	}
	return Counters{
		InOctets:   row.InOctets,
		OutOctets:  row.OutOctets,
		InPackets:  row.InUcastPkts + row.InNUcastPkts,
		OutPackets: row.OutUcastPkts + row.OutNUcastPkts,
	}, nil
}
