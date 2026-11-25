// Package metrics serves a small Prometheus text page.
//
// Threats: the listener is only started for a loopback TCP address or a Unix
// socket. This package does not choose that address. It does not record
// payloads, keys, or tokens. Counters are service name and decision only.
package metrics

import (
	"fmt"
	"net"
	"net/http"
	"sync"
)

// Reg is the process-wide counter set.
type Reg struct {
	mu        sync.Mutex
	decisions map[string]uint64
	source    string
	degraded  string
}

// New returns an empty registry.
func New(source, degraded string) *Reg {
	return &Reg{decisions: map[string]uint64{}, source: source, degraded: degraded}
}

// SetDegraded updates the degraded reason. An empty reason clears it.
func (r *Reg) SetDegraded(reason string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.degraded = reason
	r.mu.Unlock()
}

// Add increments the decision counter for a service.
func (r *Reg) Add(service, decision string) {
	if r == nil || service == "" || decision == "" {
		return
	}
	key := service + "\x00" + decision
	r.mu.Lock()
	r.decisions[key]++
	r.mu.Unlock()
}

// Text renders the exposition. Names are escaped as label values.
func (r *Reg) Text() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var b []byte
	b = append(b, "# TYPE sinetd_decisions_total counter\n"...)
	for k, n := range r.decisions {
		svc, dec, _ := splitKey(k)
		b = fmt.Appendf(b, "sinetd_decisions_total{service=%q,decision=%q} %d\n", svc, dec, n)
	}
	deg := 0
	if r.degraded != "" {
		deg = 1
	}
	b = append(b, "# TYPE sinetd_degraded gauge\n"...)
	b = fmt.Appendf(b, "sinetd_degraded{source=%q,reason=%q} %d\n", r.source, r.degraded, deg)
	return string(b)
}

func splitKey(k string) (string, string, bool) {
	for i := 0; i < len(k); i++ {
		if k[i] == 0 {
			return k[:i], k[i+1:], true
		}
	}
	return k, "", false
}

// Handler serves GET /metrics.
func (r *Reg) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet || (req.URL.Path != "/metrics" && req.URL.Path != "/") {
			http.NotFound(w, req)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(r.Text()))
	})
}

// CheckAddr allows tcp loopback and unix sockets. Anything else is refused
// before a listener exists.
func CheckAddr(network, addr string) error {
	switch network {
	case "unix":
		if addr == "" || addr[0] != '/' {
			return errAddr
		}
		return nil
	case "tcp":
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return errAddr
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return errAddr
		}
		return nil
	default:
		return errAddr
	}
}

// errAddr is the config-facing refusal for a metrics bind.
var errAddr = addrError{}

type addrError struct{}

func (addrError) Error() string { return "metrics_addr" }
