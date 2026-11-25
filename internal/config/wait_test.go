package config

import (
	"net"
	"testing"
	"time"
)

func nets(t *testing.T, cidrs ...string) []net.IPNet {
	t.Helper()
	var out []net.IPNet
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, *n)
	}
	return out
}

// Review 1 M4: a wait service's allow list must already admit every peer
// that can reach it, since the wait child accepts (TCP) or reads (UDP) for
// itself; a UDP wait child must end when idle.
func TestWaitAllowRule(t *testing.T) {
	for name, c := range map[string]struct {
		svc  Service
		want string
	}{
		"public tcp wait, narrow allow": {Service{Proto: "tcp", Backend: "exec", Wait: true, Bind: "public", Nets: nets(t, "10.8.0.0/24")}, "wait_allow"},
		"loopback tcp wait, other net":  {Service{Proto: "tcp", Backend: "exec", Wait: true, Bind: "literal", Addr: "127.0.0.1:7", Nets: nets(t, "10.0.0.0/8")}, "wait_allow"},
		"loopback tcp wait, no allow":   {Service{Proto: "tcp", Backend: "exec", Wait: true, Bind: "literal", Addr: "127.0.0.1:7"}, "wait_allow"},
		"public tcp wait, any":          {Service{Proto: "tcp", Backend: "exec", Wait: true, Bind: "public", Nets: nets(t, "0.0.0.0/0")}, ""},
		"public tcp wait, any v6":       {Service{Proto: "tcp", Backend: "exec", Wait: true, Bind: "public", Nets: nets(t, "::/0")}, ""},
		"loopback tcp wait, loopback":   {Service{Proto: "tcp", Backend: "exec", Wait: true, Bind: "literal", Addr: "127.0.0.1:7", Nets: nets(t, "127.0.0.0/8")}, ""},
		"public tcp nowait, narrow":     {Service{Proto: "tcp", Backend: "exec", Bind: "public", Nets: nets(t, "10.8.0.0/24")}, ""},
		"udp exec without idle":         {Service{Proto: "udp", Backend: "exec", Wait: true, Bind: "public", Nets: nets(t, "10.8.0.0/24")}, "udp_idle_required"},
		"udp exec with idle":            {Service{Proto: "udp", Backend: "exec", Wait: true, Bind: "public", Nets: nets(t, "10.8.0.0/24"), Idle: 30 * time.Second}, ""},
	} {
		got := ""
		if err := allowRule(&c.svc); err != nil {
			got = err.Error()
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
