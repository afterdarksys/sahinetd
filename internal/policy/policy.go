// Package policy decides whether one accepted connection may proceed.
//
// Threats: an empty allow list is deny. A peer that is not inside an allow
// CIDR is deny. instances and cps bound how many accepts proceed; the accept
// that would exceed cps is refused and the service pauses. This package does
// not bind, spawn, or look at bytes from the connection.
package policy

import (
	"net"
	"sync"
	"time"
)

// Decision is accept, deny, or limit.
type Decision string

const (
	Accept Decision = "accept"
	Deny   Decision = "deny"
	Limit  Decision = "limit"
)

// Allow reports whether ip is inside one of the CIDRs. An empty list denies.
func Allow(ip net.IP, nets []net.IPNet) bool {
	if ip == nil || len(nets) == 0 {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// Lim is the per-service instance count and cps window.
type Lim struct {
	mu          sync.Mutex
	maxActive   int
	cpsN        int
	pause       time.Duration
	window      time.Time
	count       int
	closedUntil time.Time
	active      int
}

// NewLim returns a limiter. maxActive < 1 is treated as 1 so a service cannot
// be configured unlimited by accident. cpsN < 1 disables the rate pause.
func NewLim(maxActive, cpsN int, pause time.Duration) *Lim {
	if maxActive < 1 {
		maxActive = 1
	}
	return &Lim{maxActive: maxActive, cpsN: cpsN, pause: pause}
}

// Set replaces the limits. In-flight active counts stay.
func (l *Lim) Set(maxActive, cpsN int, pause time.Duration) {
	if maxActive < 1 {
		maxActive = 1
	}
	l.mu.Lock()
	l.maxActive = maxActive
	l.cpsN = cpsN
	l.pause = pause
	l.mu.Unlock()
}

// Admit consumes one slot or refuses. The accept that crosses cps is refused
// and starts the pause. Release returns the slot when the child or proxy ends.
func (l *Lim) Admit(now time.Time) Decision {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.closedUntil.IsZero() && now.Before(l.closedUntil) {
		return Limit
	}
	if l.active >= l.maxActive {
		return Limit
	}
	if l.cpsN > 0 {
		if l.window.IsZero() || now.Sub(l.window) >= time.Second {
			l.window = now
			l.count = 0
		}
		if l.count >= l.cpsN {
			pause := l.pause
			if pause <= 0 {
				pause = time.Second
			}
			l.closedUntil = now.Add(pause)
			return Limit
		}
		l.count++
	}
	l.active++
	return Accept
}

// Release returns one active slot.
func (l *Lim) Release() {
	l.mu.Lock()
	if l.active > 0 {
		l.active--
	}
	l.mu.Unlock()
}

// Gate applies allow, then the limiter. Order is the accept path order after
// TLS: allow list, instances, cps.
func Gate(ip net.IP, nets []net.IPNet, lim *Lim, now time.Time) Decision {
	if !Allow(ip, nets) {
		return Deny
	}
	if lim == nil {
		return Deny
	}
	return lim.Admit(now)
}
