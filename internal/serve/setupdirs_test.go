package serve

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/afterdarksys/sinetd/internal/config"
)

// runStateDirCheck runs checkStateDir on each argument, as whatever
// identity started it, and prints "ok" or the error.
func runStateDirCheck(dirs []string) {
	for _, d := range dirs {
		if _, err := checkStateDir(d); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
	}
	fmt.Println("ok")
}

// setupBase is a root-owned 0755 directory under /tmp (sticky) for the
// root tests, or a temp dir otherwise.
func setupBase(t *testing.T) string {
	t.Helper()
	base, err := os.MkdirTemp("/tmp", "sinetd-setup-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	// macOS: /tmp is a link, which setup-dirs refuses on the way.
	real, err := filepath.EvalSymlinks(base)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

// selfRunAs is run_as for a test that cannot chown: as root 65532, else
// the test's own ids, so its temp directories pass as the daemon's.
func selfRunAs() (string, int, int) {
	if os.Geteuid() == 0 {
		return "65532:65532", 65532, 65532
	}
	return fmt.Sprintf("%d:%d", os.Geteuid(), os.Getegid()), os.Geteuid(), os.Getegid()
}

// setupFile is a parsed config whose state lives under run: a fleet file
// (grant socket, nonces, pid file and a named upstream_root in run/sinetd,
// a Unix metrics socket in run/sinetd/m), or a local one with a pid file
// and the metrics socket only.
func setupFile(t *testing.T, base, runAs string, fleet bool) *config.File {
	t.Helper()
	st := filepath.Join(base, "run", "sinetd")
	body := "version = \"sinetd/1\"\n\n[daemon]\n"
	if fleet {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pubPath := filepath.Join(base, "control.pub")
		writeMode(t, pubPath, []byte(base64.StdEncoding.EncodeToString(pub)), 0o644)
		body += fmt.Sprintf("source = \"fleet\"\nhost_id = \"h\"\ncontrol_pub_file = %q\ngrant_socket = %q\nnonce_file = %q\nupstream_root = %q\n",
			pubPath, filepath.Join(st, "grant.sock"), filepath.Join(st, "nonces"), filepath.Join(st, "upstreams"))
	} else {
		body += "source = \"local\"\n"
	}
	body += fmt.Sprintf("pid_file = %q\nmetrics = %q\n", filepath.Join(st, "sinetd.pid"), "unix:"+filepath.Join(st, "m", "metrics.sock"))
	if runAs != "" {
		body += fmt.Sprintf("run_as = %q\n", runAs)
	}
	f, err := config.Parse([]byte(body), filepath.Join(base, "sinetd.toml"))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func ownerMode(t *testing.T, p string) string {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		return err.Error()
	}
	st := fi.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("%d:%d %04o dir=%v", st.Uid, st.Gid, uint32(st.Mode)&0o7777, fi.IsDir())
}

func needRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
}

// --print, as root or not, changes nothing and prints what it would do and
// the tmpfiles lines.
func TestSetupDirsPrint(t *testing.T) {
	base := setupBase(t)
	runAs, uid, gid := selfRunAs()
	f := setupFile(t, base, runAs, false)
	var out bytes.Buffer
	if err := SetupDirs(f, false, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	run := filepath.Join(base, "run")
	if _, err := os.Lstat(run); !os.IsNotExist(err) {
		t.Fatalf("--print created %s: %v", run, err)
	}
	st := filepath.Join(run, "sinetd")
	ids := fmt.Sprintf("%d:%d", uid, gid)
	for _, l := range []string{"create " + run + " 0:0 0755", "create " + st + " " + ids + " 0700",
		"create " + filepath.Join(st, "m") + " " + ids + " 0700", "# systemd-tmpfiles equivalent:",
		fmt.Sprintf("d %s 0700 %d %d -", st, uid, gid)} {
		if !strings.Contains(out.String(), l+"\n") {
			t.Errorf("no %q in\n%s", l, out.String())
		}
	}
}

// Not root: it prints what is needed, changes nothing and fails.
func TestSetupDirsNotRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("runs as a user")
	}
	base := setupBase(t)
	runAs, _, _ := selfRunAs()
	f := setupFile(t, base, runAs, false)
	var out bytes.Buffer
	err := SetupDirs(f, true, &out)
	if Code(err) != "root_required" || !strings.Contains(out.String(), "create "+filepath.Join(base, "run")) {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if _, err := os.Lstat(filepath.Join(base, "run")); !os.IsNotExist(err) {
		t.Fatalf("created as a user: %v", err)
	}
}

// The owner comes from run_as, which must be set and not root.
func TestSetupDirsRunAs(t *testing.T) {
	base := setupBase(t)
	for runAs, want := range map[string]string{"": "run_as_required", "0:65532": "root_refused", "65532:0": "root_refused"} {
		var out bytes.Buffer
		if err := SetupDirs(setupFile(t, base, runAs, false), true, &out); Code(err) != want || out.Len() != 0 {
			t.Errorf("run_as %q: %v %q", runAs, err, out.String())
		}
	}
	if _, err := os.Lstat(filepath.Join(base, "run")); !os.IsNotExist(err) {
		t.Fatalf("created: %v", err)
	}
}

// The directories are those the daemon checks: grant socket and nonce file
// only in fleet mode, upstream_root only when used, 0711 above it.
func TestStateDirsList(t *testing.T) {
	list := func(f *config.File) string {
		var s []string
		for _, d := range stateDirs(f) {
			s = append(s, fmt.Sprintf("%s %04o", d.path, d.mode))
		}
		return strings.Join(s, ",")
	}
	f := &config.File{Source: "local", GrantSocket: "/run/g/grant.sock", NonceFile: "/run/n/nonces", PIDFile: "/run/p/sinetd.pid",
		MetricsNet: "unix", MetricsAddr: "/run/m/metrics.sock", UpstreamRoot: "/run/p/up"}
	if got := list(f); got != "/run/m 0700,/run/p 0700" {
		t.Errorf("local: %s", got)
	}
	f.UnixUpstream = true
	if got := list(f); got != "/run/m 0700,/run/p 0711,/run/p/up 0711" {
		t.Errorf("local with a Unix upstream: %s", got)
	}
	f.UnixUpstream, f.Source, f.MetricsNet = false, "fleet", "tcp"
	if got := list(f); got != "/run/g 0700,/run/n 0700,/run/p 0700" {
		t.Errorf("fleet: %s", got)
	}
	f.UpstreamRootSet = true
	if got := list(f); got != "/run/g 0700,/run/n 0700,/run/p 0711,/run/p/up 0711" {
		t.Errorf("fleet with upstream_root: %s", got)
	}
}

// PlanDirs's steps and tmpfiles lines are exactly the text SetupDirs
// prints, so the --json form built from them cannot disagree with it.
func TestPlanDirsMatchesText(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	uid, gid := os.Geteuid(), os.Getegid()
	if uid == 0 {
		uid, gid = 65532, 65532
	}
	if err := os.Mkdir(filepath.Join(dir, "exists"), 0o700); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(filepath.Join(dir, "exists"), uid, gid); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(dir, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	f := &config.File{Source: "fleet", RunAs: true, RunUID: uid, RunGID: gid,
		GrantSocket: filepath.Join(dir, "new", "g.sock"), NonceFile: filepath.Join(dir, "exists", "nonces"),
		MetricsNet: "unix", MetricsAddr: filepath.Join(dir, "link", "m.sock")}
	var buf bytes.Buffer
	plan, perr := PlanDirs(f, false, &buf)
	var want strings.Builder
	for _, s := range plan.Steps {
		switch s.Action {
		case "create":
			fmt.Fprintf(&want, "create %s %d:%d %04o\n", s.Path, s.UID, s.GID, s.Mode)
		case "ok":
			fmt.Fprintf(&want, "ok %s\n", s.Path)
		case "refuse":
			fmt.Fprintf(&want, "refuse %s\n", s.Message)
		default:
			t.Fatalf("action %q", s.Action)
		}
	}
	want.WriteString("# systemd-tmpfiles equivalent:\n")
	for _, l := range plan.Tmpfiles {
		want.WriteString(l + "\n")
	}
	actions := map[string]bool{}
	for _, s := range plan.Steps {
		actions[s.Action] = true
	}
	if !actions["create"] || !actions["ok"] || !actions["refuse"] {
		t.Fatalf("the plan does not cover every action: %+v", plan.Steps)
	}
	if buf.String() != want.String() || perr == nil {
		t.Fatalf("text %q\nplan %q (err %v)", buf.String(), want.String(), perr)
	}
}
