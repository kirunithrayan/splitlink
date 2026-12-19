package stats

import (
	"testing"
	"time"
)

func ms(n float64) time.Duration { return time.Duration(n * float64(time.Millisecond)) }

func TestSummarizeEmpty(t *testing.T) {
	s := Summarize(nil)
	if s.Sent != 0 || s.Received != 0 || s.LossPct != 0 || s.Jitter != 0 {
		t.Fatalf("unexpected %+v", s)
	}
}

func TestSummarizeAllLost(t *testing.T) {
	s := Summarize([]Sample{{}, {}, {}, {}})
	if s.Sent != 4 || s.Received != 0 || s.LossPct != 100 {
		t.Fatalf("unexpected %+v", s)
	}
	if s.Min != 0 || s.Avg != 0 || s.Max != 0 || s.Jitter != 0 {
		t.Fatalf("latency fields should be zero when nothing arrived: %+v", s)
	}
}

func TestSummarizeMixed(t *testing.T) {
	// RTTs 10, (lost), 14, 12, (lost) -> received 3 of 5.
	in := []Sample{
		{RTT: ms(10), OK: true},
		{OK: false},
		{RTT: ms(14), OK: true},
		{RTT: ms(12), OK: true},
		{OK: false},
	}
	s := Summarize(in)
	if s.Sent != 5 || s.Received != 3 {
		t.Fatalf("counts: %+v", s)
	}
	if s.LossPct != 40 {
		t.Fatalf("loss = %v, want 40", s.LossPct)
	}
	if s.Min != ms(10) || s.Max != ms(14) || s.Avg != ms(12) {
		t.Fatalf("min/avg/max: %v %v %v", s.Min, s.Avg, s.Max)
	}
	// Consecutive successful pairs: |14-10| = 4, |12-14| = 2 -> mean 3.
	if s.Jitter != ms(3) {
		t.Fatalf("jitter = %v, want 3ms", s.Jitter)
	}
}

func TestSummarizeSingleReplyHasNoJitter(t *testing.T) {
	s := Summarize([]Sample{{OK: false}, {RTT: ms(20), OK: true}})
	if s.Jitter != 0 || s.Min != ms(20) || s.Max != ms(20) || s.LossPct != 50 {
		t.Fatalf("unexpected %+v", s)
	}
}

func TestSummarizeMinNotZeroFromLostFirst(t *testing.T) {
	// A lost first probe must not leave Min at zero.
	s := Summarize([]Sample{{}, {RTT: ms(30), OK: true}, {RTT: ms(25), OK: true}})
	if s.Min != ms(25) {
		t.Fatalf("min = %v, want 25ms", s.Min)
	}
}
