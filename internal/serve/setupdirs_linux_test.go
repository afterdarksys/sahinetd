//go:build linux

package serve

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// The layout setup-dirs makes as root is the one the daemon's start-time
// check accepts as run_as: checkStateDir passes for every state directory
// in a process running as 65532. A second run changes nothing.
func TestSetupDirsLayout(t *testing.T) {
	needRoot(t)
	base := setupBase(t)
	f := setupFile(t, base, "65532:65532", true)
	var out bytes.Buffer
	if err := SetupDirs(f, true, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	run, st := filepath.Join(base, "run"), filepath.Join(base, "run", "sinetd")
	want := map[string]string{
		run:                            "0:0 0755 dir=true",
		st:                             "65532:65532 0711 dir=true",
		filepath.Join(st, "m"):         "65532:65532 0700 dir=true",
		filepath.Join(st, "upstreams"): "65532:65532 0711 dir=true",
	}
	for p, w := range want {
		if got := ownerMode(t, p); got != w {
			t.Errorf("%s: %s, want %s", p, got, w)
		}
	}
	for _, l := range []string{"create " + run + " 0:0 0755", "create " + st + " 65532:65532 0711",
		"d " + st + " 0711 65532 65532 -", "d " + filepath.Join(st, "m") + " 0700 65532 65532 -"} {
		if !strings.Contains(out.String(), l+"\n") {
			t.Errorf("no %q in\n%s", l, out.String())
		}
	}
	dirs := []string{st, filepath.Join(st, "m"), filepath.Join(st, "upstreams")}
	check := exec.Command(helperBin, append([]string{"statedir"}, dirs...)...)
	check.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65532, Gid: 65532, Groups: []uint32{}}}
	if b, err := check.CombinedOutput(); err != nil || string(b) != "ok\n" {
		t.Fatalf("checkStateDir as 65532: %v %s", err, b)
	}
	out.Reset()
	if err := SetupDirs(f, true, &out); err != nil {
		t.Fatalf("second run: %v\n%s", err, out.String())
	}
	if strings.Contains(out.String(), "create") || !strings.Contains(out.String(), "ok "+st+"\n") {
		t.Errorf("second run:\n%s", out.String())
	}
	for p, w := range want {
		if got := ownerMode(t, p); got != w {
			t.Errorf("after the second run %s: %s, want %s", p, got, w)
		}
	}
}

// An existing directory that is a symlink, not a directory, owned by
// another uid or group- or other-writable is refused with what is wrong
// and left as it was; so is a link or a writable directory on the way.
func TestSetupDirsRefuses(t *testing.T) {
	needRoot(t)
	for _, tc := range []struct {
		name, want string
		// prep lays out base/run and returns the path whose state must
		// not change.
		prep func(t *testing.T, base string) string
	}{
		{"symlink", "is a symlink", func(t *testing.T, base string) string {
			mkdirMode(t, filepath.Join(base, "run"), 0o755)
			target := mkdirMode(t, filepath.Join(base, "elsewhere"), 0o755)
			if err := os.Symlink(target, filepath.Join(base, "run", "sinetd")); err != nil {
				t.Fatal(err)
			}
			return target
		}},
		{"symlinked parent", "is a symlink", func(t *testing.T, base string) string {
			target := mkdirMode(t, filepath.Join(base, "elsewhere"), 0o755)
			if err := os.Symlink(target, filepath.Join(base, "run")); err != nil {
				t.Fatal(err)
			}
			return target
		}},
		{"file", "is not a directory", func(t *testing.T, base string) string {
			mkdirMode(t, filepath.Join(base, "run"), 0o755)
			p := filepath.Join(base, "run", "sinetd")
			writeMode(t, p, nil, 0o600)
			return p
		}},
		{"owner", "is owned by uid 12345, not 65532", func(t *testing.T, base string) string {
			mkdirMode(t, filepath.Join(base, "run"), 0o755)
			p := mkdirMode(t, filepath.Join(base, "run", "sinetd"), 0o700)
			chown(t, p, 12345, 12345, 0o700)
			return p
		}},
		{"group-writable", "is group- or other-writable (mode 0770)", func(t *testing.T, base string) string {
			mkdirMode(t, filepath.Join(base, "run"), 0o755)
			p := mkdirMode(t, filepath.Join(base, "run", "sinetd"), 0o770)
			chown(t, p, 65532, 65532, 0o770)
			return p
		}},
		{"writable parent", "is group- or other-writable (mode 0777) and not sticky", func(t *testing.T, base string) string {
			return mkdirMode(t, filepath.Join(base, "run"), 0o777)
		}},
		{"parent owner", "is owned by uid 12345, not root or 65532", func(t *testing.T, base string) string {
			p := mkdirMode(t, filepath.Join(base, "run"), 0o755)
			chown(t, p, 12345, 12345, 0o755)
			return p
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := setupBase(t)
			f := setupFile(t, base, "65532:65532", false)
			keep := tc.prep(t, base)
			before := ownerMode(t, keep)
			var out bytes.Buffer
			err := SetupDirs(f, true, &out)
			if Code(err) != "state_dir" || !strings.Contains(err.Error(), tc.want) || !strings.Contains(out.String(), "refuse ") {
				t.Fatalf("err %v, want %q\n%s", err, tc.want, out.String())
			}
			if after := ownerMode(t, keep); after != before {
				t.Errorf("%s changed: %s -> %s", keep, before, after)
			}
			if _, err := os.Lstat(filepath.Join(keep, "m")); err == nil {
				t.Errorf("created beneath %s", keep)
			}
		})
	}
}

// An existing state directory that passes the daemon's rules but is
// narrower than upstream_root beneath it needs (0700, not 0711) is refused
// with the reason and left unchanged, not reported ok and not widened.
func TestSetupDirsRefusesNarrowMode(t *testing.T) {
	needRoot(t)
	base := setupBase(t)
	f := setupFile(t, base, "65532:65532", true)
	mkdirMode(t, filepath.Join(base, "run"), 0o755)
	st := mkdirMode(t, filepath.Join(base, "run", "sinetd"), 0o700)
	chown(t, st, 65532, 65532, 0o700)
	var out bytes.Buffer
	err := SetupDirs(f, true, &out)
	if Code(err) != "state_dir" || !strings.Contains(err.Error(), "is mode 0700, but upstream sockets beneath it need 0711") ||
		!strings.Contains(out.String(), "refuse "+st) || strings.Contains(out.String(), "ok "+st) {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if got := ownerMode(t, st); got != "65532:65532 0700 dir=true" {
		t.Errorf("changed: %s", got)
	}
}
