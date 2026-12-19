// Package stats turns a series of probe samples into latency, jitter and
// loss figures.
package stats

import "time"

// Sample is one probe. OK is false when the probe got no reply in time.
type Sample struct {
	RTT time.Duration
	OK  bool
}

// Summary describes a probe series.
type Summary struct {
	Sent     int           `json:"sent"`
	Received int           `json:"received"`
	LossPct  float64       `json:"lossPct"`
	Min      time.Duration `json:"minNs"`
	Avg      time.Duration `json:"avgNs"`
	Max      time.Duration `json:"maxNs"`
	// Jitter is the mean absolute difference between the RTTs of
	// consecutive successful replies (lost probes are skipped, not counted
	// as zero). It is zero when fewer than two replies arrived.
	Jitter time.Duration `json:"jitterNs"`
}

// Summarize computes a Summary. Samples must be in send order.
func Summarize(samples []Sample) Summary {
	s := Summary{Sent: len(samples)}
	var sum, jitterSum time.Duration
	var prev time.Duration
	havePrev := false
	pairs := 0
	for _, x := range samples {
		if !x.OK {
			continue
		}
		s.Received++
		sum += x.RTT
		if s.Received == 1 || x.RTT < s.Min {
			s.Min = x.RTT
		}
		if x.RTT > s.Max {
			s.Max = x.RTT
		}
		if havePrev {
			d := x.RTT - prev
			if d < 0 {
				d = -d
			}
			jitterSum += d
			pairs++
		}
		prev, havePrev = x.RTT, true
	}
	if s.Sent > 0 {
		s.LossPct = 100 * float64(s.Sent-s.Received) / float64(s.Sent)
	}
	if s.Received > 0 {
		s.Avg = sum / time.Duration(s.Received)
	}
	if pairs > 0 {
		s.Jitter = jitterSum / time.Duration(pairs)
	}
	return s
}
