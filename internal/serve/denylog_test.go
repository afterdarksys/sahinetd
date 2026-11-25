package serve

import (
	"bytes"
	"log/slog"
	"strings"
	"sync/atomic"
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

// Recheck note: when a flood stops, the sweep loop still logs how many
// refusal lines were left out, once the second has passed, and only once.
func TestDenyLogFlushesStoppedFlood(t *testing.T) {
	var buf bytes.Buffer
	var clock atomic.Int64
	start := time.Unix(1_700_000_000, 0)
	clock.Store(start.UnixNano())
	s := &Server{Log: slog.New(slog.NewTextHandler(&buf, nil)), Now: func() time.Time { return time.Unix(0, clock.Load()) }}
	for i := 0; i < 5; i++ {
		s.decision("dns", "192.0.2.1:53", "-", "deny", "exec")
	}
	clock.Store(start.Add(500 * time.Millisecond).UnixNano())
	s.tick()
	if strings.Contains(buf.String(), "suppressed") {
		t.Fatalf("flushed inside the second: %s", buf.String())
	}
	clock.Store(start.Add(1100 * time.Millisecond).UnixNano())
	s.tick()
	if got := strings.Count(buf.String(), "suppressed=4"); got != 1 {
		t.Fatalf("stopped flood: %s", buf.String())
	}
	clock.Store(start.Add(5 * time.Second).UnixNano())
	s.tick()
	if got := strings.Count(buf.String(), "suppressed="); got != 1 {
		t.Fatalf("flushed twice: %s", buf.String())
	}
}
