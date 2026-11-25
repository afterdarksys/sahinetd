package serve

import (
	"errors"
	"log/slog"
	"net"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/afterdarksys/sinetd/internal/policy"
	"golang.org/x/sys/unix"
)

// Code is the stable token of an error, the text before the first colon.
// Errors that are not a known code become "backend" so a dial address is
// not written to the log.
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

func knownCode(s string) bool {
	switch s {
	case "overlap", "exec_relative", "exec_not_found", "bad_allow", "no_public_addr",
		"config_perm", "config_symlink", "config_missing", "file_size", "bad_idle",
		"bad_instances", "bad_cps", "bad_name", "bad_backend", "bad_proto", "bad_bind",
		"bad_port", "bad_listen", "bad_stderr", "bad_proxy_protocol", "bad_cert",
		"bad_argv", "bad_field", "bad_upstream", "bad_user", "bad_id", "bad_config",
		"bad_version", "bad_source", "bad_path", "public_allow", "upstream_on_exec",
		"argv_on_proxy", "udp_nowait", "udp_tls", "listen_form", "drop_failed",
		"drop_unsupported", "too_many_services", "duplicate_name", "malformed",
		"bad_host", "bad_action", "bad_expiry", "bad_nonce", "expired", "expiry_too_far",
		"oversized", "payload_mismatch", "bad_signature", "replay", "bad_control_pubkey",
		"control_pubkey_changed", "not_enrolled", "source_local", "peer_unidentified",
		"peer_uid", "grant_path", "metrics_addr", "bad_table", "bad_order", "started",
		"busy", "restart_required", "closed", "ready", "backend", "bad_key", "bad_addr",
		"key_perm", "root_refused", "wait_allow", "udp_idle_required", "pid_mismatch",
		"pid_owner", "pidfd_unsupported", "bad_run_as", "run_as_mismatch",
		"lease_state", "lease_state_cold", "lease_state_bad", "lease_state_full",
		"drop_required", "drop_denied", "id_unlisted", "bad_ids", "lab_fleet", "state_dir",
		"child_caps", "child_fds", "child_timeout", "exec_failed", "kill_failed", "unix_unreachable",
		"run_as_required", "root_required", "bad_seq", "lease_stale", "seq_required",
		"lease_state_legacy", "lease_state_mismatch", "lease_state_ahead":
		return true
	default:
		return false
	}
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
