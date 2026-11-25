package policy_test

import (
	"net"
	"testing"
	"time"

	"github.com/afterdarksys/sinetd/internal/policy"
)

func TestAllow(t *testing.T) {
	_, n, err := net.ParseCIDR("127.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	nets := []net.IPNet{*n}
	if policy.Allow(nil, nets) {
		t.Fatal("nil ip")
	}
	if policy.Allow(net.ParseIP("127.0.0.1"), nil) {
		t.Fatal("empty nets")
	}
	if !policy.Allow(net.ParseIP("127.0.0.1"), nets) {
		t.Fatal("loopback")
	}
	if policy.Allow(net.ParseIP("10.1.1.1"), nets) {
		t.Fatal("outside")
	}
}

func TestGateNilLimiter(t *testing.T) {
	_, n, err := net.ParseCIDR("127.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	d := policy.Gate(net.ParseIP("127.0.0.1"), []net.IPNet{*n}, nil, time.Unix(1_700_000_000, 0))
	if d != policy.Deny {
		t.Fatalf("gate nil lim: %s", d)
	}
}

func TestCPSFrozen(t *testing.T) {
	lim := policy.NewLim(40, 2, time.Hour)
	now := time.Unix(1_700_000_000, 0)
	if lim.Admit(now) != policy.Accept {
		t.Fatal("first")
	}
	lim.Release()
	if lim.Admit(now) != policy.Accept {
		t.Fatal("second")
	}
	lim.Release()
	if lim.Admit(now) != policy.Limit {
		t.Fatal("third")
	}
	if lim.Admit(now) != policy.Limit {
		t.Fatal("fourth still paused")
	}
}

func TestInstances(t *testing.T) {
	lim := policy.NewLim(1, 0, 0)
	now := time.Unix(1_700_000_000, 0)
	if lim.Admit(now) != policy.Accept {
		t.Fatal("first")
	}
	if lim.Admit(now) != policy.Limit {
		t.Fatal("second")
	}
	lim.Release()
	if lim.Admit(now) != policy.Accept {
		t.Fatal("after release")
	}
}
