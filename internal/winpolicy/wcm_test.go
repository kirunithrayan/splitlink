package winpolicy

import (
	"testing"
	"time"
)

func TestChangesRoundTrip(t *testing.T) {
	home := t.TempDir()
	c, err := LoadChanges(home)
	if err != nil || c.WCMMinimizeConnections != nil {
		t.Fatalf("empty: %+v %v", c, err)
	}
	c.WCMMinimizeConnections = &Record{Original: MinimizeState{KeyExists: false}, SavedAt: time.Now()}
	if err := c.Save(home); err != nil {
		t.Fatal(err)
	}
	c2, err := LoadChanges(home)
	if err != nil || c2.WCMMinimizeConnections == nil || c2.WCMMinimizeConnections.Original.ValueExists {
		t.Fatalf("reload: %+v %v", c2, err)
	}
	c2.WCMMinimizeConnections = nil
	if err := c2.Save(home); err != nil {
		t.Fatal(err)
	}
	c3, _ := LoadChanges(home)
	if c3.WCMMinimizeConnections != nil {
		t.Fatal("record should be gone after undo")
	}
}

func TestDescribe(t *testing.T) {
	if got := (MinimizeState{}).Describe(); got[:14] != "not configured" {
		t.Fatalf("absent: %q", got)
	}
	if got := (MinimizeState{ValueExists: true, Value: 0}).Describe(); got != "0 = allow simultaneous connections" {
		t.Fatalf("0: %q", got)
	}
}
