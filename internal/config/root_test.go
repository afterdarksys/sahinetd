package config

import (
	"testing"

	"github.com/afterdarksys/sinetd/internal/lease"
)

// Review 1 I10: a signed row that asks for uid 0 or gid 0 is refused.
func TestMaterializeRefusesRoot(t *testing.T) {
	base := lease.Row{Name: "echo", Proto: "tcp", Bind: "loopback", Port: 7000, Backend: "exec", Command: []string{"/usr/bin/true"},
		UID: 1000, GID: 1000, Instances: 1, Stderr: "null", ProxyProtocol: "off"}
	for name, edit := range map[string]func(*lease.Row){
		"uid 0": func(r *lease.Row) { r.UID = 0 },
		"gid 0": func(r *lease.Row) { r.GID = 0 },
	} {
		r := base
		edit(&r)
		if _, err := materializeOne(r, t.TempDir(), t.TempDir()); err == nil || err.Error() != "root_refused" {
			t.Errorf("%s: %v", name, err)
		}
	}
}
