package serve

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// Batch P recheck 3: a child's "log" stderr becomes msg=stderr records the
// daemon writes; it cannot forge a record, a line is cut at childLogLine,
// and a flood is capped and counted.
func TestChildStderrLog(t *testing.T) {
	svc := echoSvc("127.0.0.1:0", "stderrspam")
	svc.Stderr = "log"
	var buf syncBuf
	s := &Server{File: localFile(svc), Log: slog.New(slog.NewTextHandler(&buf, nil))}
	t.Cleanup(s.Close)
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	dialExchange(t, "tcp", waitAddr(t, s, "echo").String(), "")
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(buf.String(), "suppressed=") {
		if time.Now().After(deadline) {
			t.Fatalf("no suppressed count:\n%s", buf.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	var stderr int
	for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if !strings.Contains(l, " msg=stderr ") {
			// A record that is not the daemon's stderr record: forged, or
			// the daemon's own.
			if strings.HasPrefix(l, "time=2026-01-01") {
				t.Errorf("a child forged a record: %s", l)
			}
		}
		if strings.HasPrefix(l, "time=2026-01-01") {
			t.Errorf("a child forged a record: %s", l)
		}
		if !strings.Contains(l, "msg=stderr") {
			continue
		}
		stderr++
		if !strings.Contains(l, "service=echo") || !strings.Contains(l, "pid=") || strings.Contains(l, "pid=0 ") {
			t.Errorf("record without service or pid: %s", l)
		}
		if len(l) > childLogLine+200 {
			t.Errorf("record of %d bytes", len(l))
		}
	}
	// The flood lands in one or two rate windows, plus the suppressed count.
	if max := 2*childLogRate + 2; stderr == 0 || stderr > max {
		t.Fatalf("%d stderr records, want 1 to %d:\n%s", stderr, max, buf.String())
	}
	if !strings.Contains(buf.String(), `line="time=2026-01-01T00:00:00Z level=INFO msg=grant decision=ok"`) {
		t.Errorf("the forged text is not one quoted value:\n%s", buf.String())
	}
	if !strings.Contains(buf.String(), "cut=true") {
		t.Errorf("long line not cut:\n%s", buf.String())
	}
}
