package serve

import (
	"sync"
	"sync/atomic"
	"time"
)

// Threats: with stderr = "log" a child once wrote straight to the daemon's
// stderr, so a compromised child could forge whole structured log lines,
// grant or decision records included (review 1 batch P recheck, finding
// 3). Now its stderr is a pipe the daemon reads: every line becomes one
// record, msg=stderr with the service and the child's pid, the text as a
// quoted value (so a newline or a key=value in it cannot make another
// record), cut at childLogLine bytes, and at most childLogRate lines a
// second per child, the rest counted and reported once as suppressed. It
// does not make what the child says true.

const (
	childLogLine = 512
	childLogRate = 20
)

// childLog is an exec child's stderr.
type childLog struct {
	s    *Server
	name string
	pid  atomic.Int64

	mu         sync.Mutex
	buf        []byte
	cut        bool
	second     time.Time
	n          int
	suppressed int
}

func (l *childLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, b := range p {
		if b == '\n' {
			l.emit()
			continue
		}
		if len(l.buf) < childLogLine {
			l.buf = append(l.buf, b)
		} else {
			l.cut = true
		}
	}
	return len(p), nil
}

// emit logs the buffered line, within the rate. Called with mu held.
func (l *childLog) emit() {
	line, cut := string(l.buf), l.cut
	l.buf, l.cut = l.buf[:0], false
	now := time.Now()
	if now.Sub(l.second) >= time.Second {
		l.second, l.n = now, 0
	}
	if l.n >= childLogRate {
		l.suppressed++
		return
	}
	l.n++
	l.s.logger().Info("stderr", "service", l.name, "pid", l.pid.Load(), "line", line, "cut", cut)
}

// flush logs a last line without a newline and the suppressed count.
func (l *childLog) flush() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.buf) > 0 || l.cut {
		l.emit()
	}
	if l.suppressed > 0 {
		l.s.logger().Info("stderr", "service", l.name, "pid", l.pid.Load(), "decision", "suppressed", "suppressed", l.suppressed)
		l.suppressed = 0
	}
}
