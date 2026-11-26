package serve

import (
	"errors"
	"log/slog"
	"net"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/afterdarksys/sinetd/internal/codes"
	"github.com/afterdarksys/sinetd/internal/policy"
	"golang.org/x/sys/unix"
)

// Code is the stable token of an error, the text before the first colon.
// Errors that are not a code in the catalog (package codes) become
// "backend" so a dial address is not written to the log.
func Code(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	for i := 0; i < len(s); i++ {
		if s[i] == ':' {
			s = s[:i]
			break
		}
	}
	if knownCode(s) {
		return s
	}
	return "backend"
}

// knownCode is the catalog's gate: only a listed code leaves the process.
func knownCode(s string) bool {
	return codes.Known(s)
}

func (s *Server) logger() *slog.Logger {
	if s != nil && s.Log != nil {
		return s.Log
	}
	return slog.New(slog.DiscardHandler)
}

func (s *Server) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// denyLog limits refusal log lines to one a second per service, carrying
// the count of lines left out since the last one: a forged-source UDP flood
// (or any flood of refused peers) must not turn into a log flood (review 1
// L9). Metrics still count every decision, and accepts are always logged.
type denyLog struct {
	mu   sync.Mutex
	last map[string]time.Time
	held map[string]int
}

// allow reports whether a refusal for service is logged now, and how many
// were left out before it.
func (d *denyLog) allow(service string, now time.Time) (bool, int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.last == nil {
		d.last, d.held = map[string]time.Time{}, map[string]int{}
	}
	if t, ok := d.last[service]; ok && now.Sub(t) < time.Second {
		d.held[service]++
		return false, 0
	}
	n := d.held[service]
	d.last[service], d.held[service] = now, 0
	return true, n
}

// flush returns, and clears, the count left out for each service whose
// last refusal line is at least a second old, so the count of a flood that
// stopped is still logged (by the sweep loop) instead of waiting for the
// next refusal. The flush counts as that service's line.
func (d *denyLog) flush(now time.Time) map[string]int {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out map[string]int
	for svc, n := range d.held {
		if n == 0 || now.Sub(d.last[svc]) < time.Second {
			continue
		}
		if out == nil {
			out = map[string]int{}
		}
		out[svc] = n
		d.held[svc], d.last[svc] = 0, now
	}
	return out
}

func (s *Server) decision(service, peer, local, decision, backend string) {
	if s.metrics != nil {
		s.metrics.Add(service, decision)
	}
	args := []any{"service", service, "peer", peer, "local", local, "decision", decision, "backend", backend}
	if decision != string(policy.Accept) {
		ok, held := s.denies.allow(service, s.now())
		if !ok {
			return
		}
		if held > 0 {
			args = append(args, "suppressed", held)
		}
	}
	s.logger().Info("decision", args...)
}

func (s *Server) exitLog(service string, status int, dur time.Duration) {
	s.logger().Info("exit",
		"service", service,
		"decision", "exit",
		"status", status,
		"duration", dur.String(),
	)
}

func addrString(a net.Addr) string {
	if a == nil {
		return "-"
	}
	s := a.String()
	if s == "" {
		return "-"
	}
	return s
}

func ignorableClose(err error) bool {
	return err == nil ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, os.ErrClosed) ||
		errors.Is(err, syscall.ENOTCONN) ||
		errors.Is(err, syscall.EINVAL) ||
		errors.Is(err, syscall.EBADF) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, unix.ENOTCONN)
}

func isTimeout(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
