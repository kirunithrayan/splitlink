//go:build windows

package netinfo

import (
	"testing"
	"time"
)

func TestChanges(t *testing.T) {
	for range 50 { // starting and stopping it must not add up
		a, stopA, err := Changes()
		if err != nil {
			t.Fatal(err)
		}
		b, stopB, err := Changes()
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []<-chan struct{}{a, b} {
			select {
			case <-c:
			case <-time.After(5 * time.Second):
				t.Fatal("Windows did not call at the start")
			}
		}
		stopA()
		stopB()
		stopB() // twice is fine
	}
	if n := len(changes.all); n != 0 {
		t.Errorf("%d listeners are left", n)
	}
}
