//go:build windows

package netmgr

import (
	"errors"
	"testing"
)

func TestLockIsExclusiveAndReleases(t *testing.T) {
	dir := t.TempDir()
	l1, err := AcquireLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AcquireLock(dir); !errors.Is(err, ErrLocked) {
		t.Fatalf("second lock: %v, want ErrLocked", err)
	}
	if !LockBusy(dir) {
		t.Fatal("LockBusy should be true while held")
	}
	l1.Release()
	if LockBusy(dir) {
		t.Fatal("LockBusy should be false after release")
	}
	l2, err := AcquireLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	l2.Release()
}
