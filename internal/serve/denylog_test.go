package serve

import (
	"testing"
	"time"
)

// Review 1 L9: 1000 refusals within a second log one line; the next line
// after the second carries how many were left out.
func TestDenyLogIsRateLimited(t *testing.T) {
	var d denyLog
	now := time.Unix(1_700_000_000, 0)
	logged := 0
	for i := 0; i < 1000; i++ {
		if ok, _ := d.allow("dns", now.Add(time.Duration(i)*time.Millisecond/2)); ok {
			logged++
		}
	}
	if logged != 1 {
		t.Fatalf("%d lines in half a second", logged)
	}
	if ok, held := d.allow("dns", now.Add(2*time.Second)); !ok || held != 999 {
		t.Fatalf("after a second: %v %d", ok, held)
	}
	if ok, _ := d.allow("ntp", now); !ok {
		t.Fatal("another service shares the limit")
	}
}
