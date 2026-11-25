package config

import (
	"fmt"
	"net"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/afterdarksys/sinetd/internal/lease"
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
// itself; a UDP wait child must end when idle. Recheck R3: only a net of
// the bind address's family counts, and a loopback IPv4 bind needs all of
// 127.0.0.0/8.
func TestWaitAllowRule(t *testing.T) {
	const pub4, pub6 = "203.0.113.5:7", "[2001:db8::5]:7"
	tcpWait := func(bind, addr string, allow ...string) Service {
		return Service{Proto: "tcp", Backend: "exec", Wait: true, Bind: bind, Addr: addr, Nets: nets(t, allow...)}
	}
	tlsWait := tcpWait("public", pub4, "10.8.0.0/24")
	tlsWait.TLS = true
	for name, c := range map[string]struct {
		svc  Service
		want string
	}{
		"public tcp wait, narrow allow":      {tcpWait("public", pub4, "10.8.0.0/24"), "wait_allow"},
		"public tcp wait, a /8":              {tcpWait("public", pub4, "10.0.0.0/8"), "wait_allow"},
		"public tcp wait, a /8 holding bind": {tcpWait("public", pub4, "203.0.0.0/8"), "wait_allow"},
		"public tcp wait, loopback allow":    {tcpWait("public", pub4, "127.0.0.0/8"), "wait_allow"},
		"loopback tcp wait, other net":       {tcpWait("literal", "127.0.0.1:7", "10.0.0.0/8"), "wait_allow"},
		"loopback tcp wait, no allow":        {tcpWait("literal", "127.0.0.1:7"), "wait_allow"},
		"loopback tcp wait, one address":     {tcpWait("loopback", "127.0.0.1:7", "127.0.0.1/32"), "wait_allow"},
		"public tcp wait, any":               {tcpWait("public", pub4, "0.0.0.0/0"), ""},
		"public tcp wait, any as mapped v6":  {tcpWait("public", pub4, "::ffff:0.0.0.0/96"), ""},
		"public tcp wait, a mapped /8":       {tcpWait("public", pub4, "::ffff:10.0.0.0/104"), "wait_allow"},
		"public v4 tcp wait, any v6":         {tcpWait("public", pub4, "::/0"), "wait_allow"},
		"literal v6 tcp wait, any v6":        {tcpWait("literal", pub6, "::/0"), ""},
		"literal v6 tcp wait, any v4":        {tcpWait("literal", pub6, "0.0.0.0/0"), "wait_allow"},
		"literal v6 tcp wait, any as mapped": {tcpWait("literal", pub6, "::ffff:0.0.0.0/96"), "wait_allow"},
		"loopback tcp wait, loopback":        {tcpWait("literal", "127.0.0.1:7", "127.0.0.0/8"), ""},
		"loopback tcp wait, any v4":          {tcpWait("loopback", "127.0.0.1:7", "0.0.0.0/0"), ""},
		"loopback tcp wait, mapped loopback": {tcpWait("loopback", "127.0.0.1:7", "::ffff:127.0.0.0/104"), ""},
		"loopback v4 tcp wait, any v6":       {tcpWait("loopback", "127.0.0.1:7", "::/0"), "wait_allow"},
		"loopback v4 tcp wait, v6 loopback":  {tcpWait("loopback", "127.0.0.1:7", "::1/128"), "wait_allow"},
		"loopback v6 tcp wait, v6 loopback":  {tcpWait("loopback", "[::1]:7", "::1/128"), ""},
		"loopback v6 tcp wait, any v4":       {tcpWait("loopback", "[::1]:7", "0.0.0.0/0"), "wait_allow"},
		"loopback v6 tcp wait, v4 loopback":  {tcpWait("loopback", "[::1]:7", "127.0.0.0/8"), "wait_allow"},
		"tcp wait, no bind address":          {tcpWait("public", "", "0.0.0.0/0"), "wait_allow"},
		"public tcp wait with tls, narrow":   {tlsWait, ""},
		"public tcp nowait, narrow":          {Service{Proto: "tcp", Backend: "exec", Bind: "public", Addr: pub4, Nets: nets(t, "10.8.0.0/24")}, ""},
		"udp exec without idle":              {Service{Proto: "udp", Backend: "exec", Wait: true, Bind: "public", Addr: pub4, Nets: nets(t, "10.8.0.0/24")}, "udp_idle_required"},
		"udp exec with idle":                 {Service{Proto: "udp", Backend: "exec", Wait: true, Bind: "public", Addr: pub4, Nets: nets(t, "10.8.0.0/24"), Idle: 30 * time.Second}, ""},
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

// Recheck R3: config files and signed tables share the rule, and TCP wait
// with TLS (where the parent accepts and gates every connection) is not
// wait_allow.
func TestWaitAllowBothSources(t *testing.T) {
	old := PrimaryIPv4
	PrimaryIPv4 = func() (net.IP, error) { return net.ParseIP("203.0.113.5"), nil }
	t.Cleanup(func() { PrimaryIPv4 = old })
	dir := t.TempDir()
	for allow, want := range map[string]string{`"::/0"`: "wait_allow", `"0.0.0.0/0"`: "", `"::ffff:0.0.0.0/96"`: "", `"127.0.0.0/8"`: "wait_allow"} {
		p := filepath.Join(dir, "sinetd.toml")
		put(t, p, []byte(localConfig("[[service]]\nname = \"w\"\nbind = \"public\"\nport = 7\nproto = \"tcp\"\nbackend = \"exec\"\ncommand = [\"/bin/cat\"]\nwait = true\nallow = ["+allow+"]\n")), 0o644)
		if _, err := Load(p); tok(err) != want {
			t.Errorf("file, public wait, allow %s: %v, want %q", allow, err, want)
		}
		put(t, p, []byte(localConfig("[[service]]\nname = \"w\"\nlisten = \"tcp/127.0.0.1:7\"\nbackend = \"exec\"\ncommand = [\"/bin/cat\"]\nwait = true\nallow = ["+allow+"]\n")), 0o644)
		loopWant := map[string]string{`"::/0"`: "wait_allow", `"0.0.0.0/0"`: "", `"::ffff:0.0.0.0/96"`: "", `"127.0.0.0/8"`: ""}[allow]
		if _, err := Load(p); tok(err) != loopWant {
			t.Errorf("file, 127.0.0.1 wait, allow %s: %v, want %q", allow, err, loopWant)
		}
		row := lease.Row{Name: "w", Proto: "tcp", Bind: "public", Port: 7, Backend: "exec", UID: 70001, GID: 70001, Instances: 1,
			Stderr: "socket", ProxyProtocol: "off", Command: []string{"/bin/cat"}, Wait: true, Allow: []string{strings.Trim(allow, `"`)}}
		rowWant := want
		if want == "" && runtime.GOOS != "linux" {
			rowWant = "drop_unsupported"
		}
		if _, err := Materialize([]lease.Row{row}, dir, dir, testPolicy); tok(err) != rowWant {
			t.Errorf("signed row, public wait, allow %s: %v, want %q", allow, err, want)
		}
	}
	certPEM, keyPEM := genCert(t)
	cert, key := filepath.Join(dir, "w.crt"), filepath.Join(dir, "w.key")
	put(t, cert, certPEM, 0o644)
	put(t, key, keyPEM, 0o600)
	p := filepath.Join(dir, "tls.toml")
	put(t, p, []byte(localConfig(fmt.Sprintf("[[service]]\nname = \"w\"\nbind = \"public\"\nport = 7\nproto = \"tcp\"\nbackend = \"exec\"\ncommand = [\"/bin/cat\"]\nwait = true\ntls = true\ncert = %q\nkey = %q\nallow = [\"10.8.0.0/24\"]\n", cert, key))), 0o644)
	if _, err := Load(p); err != nil {
		t.Errorf("file, public wait with tls, narrow allow: %v", err)
	}
}
