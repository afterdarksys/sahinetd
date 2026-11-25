package serve

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/afterdarksys/sinetd/internal/lease"
)

// mkdirMode makes path with the raw mode bits (01000 is sticky, which
// os.Chmod would not set).
func mkdirMode(t *testing.T, path string, mode os.FileMode) string {
	t.Helper()
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Chmod(path, uint32(mode)); err != nil {
		t.Fatal(err)
	}
	return path
}

// Batch P: a state directory a child could write, or replace through its
// parent, is state_dir; a missing one is created 0700.
func TestCheckStateDir(t *testing.T) {
	base := t.TempDir()
	missing := filepath.Join(base, "missing")
	if _, err := checkStateDir(missing); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(missing); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("created %v %v", fi, err)
	}
	for _, ok := range []os.FileMode{0o700, 0o711, 0o750, 0o755} {
		if _, err := checkStateDir(mkdirMode(t, filepath.Join(base, fmt.Sprintf("ok%o", ok)), ok)); err != nil {
			t.Errorf("mode %o: %v", ok, err)
		}
	}
	for _, bad := range []os.FileMode{0o720, 0o702, 0o770, 0o777, 0o1777} {
		if _, err := checkStateDir(mkdirMode(t, filepath.Join(base, fmt.Sprintf("bad%o", bad)), bad)); code(err) != "state_dir" {
			t.Errorf("mode %o: %v", bad, err)
		}
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(missing, link); err != nil {
		t.Fatal(err)
	}
	if _, err := checkStateDir(link); code(err) != "state_dir" {
		t.Errorf("symlink: %v", err)
	}
	file := filepath.Join(base, "file")
	writeMode(t, file, nil, 0o600)
	if _, err := checkStateDir(file); code(err) != "state_dir" {
		t.Errorf("file: %v", err)
	}
	if _, err := checkStateDir("relative/dir"); code(err) != "state_dir" {
		t.Errorf("relative: %v", err)
	}
	// A writable parent lets another user rename the directory away,
	// unless it is sticky.
	open := mkdirMode(t, filepath.Join(base, "open"), 0o777)
	if _, err := checkStateDir(filepath.Join(open, "run")); code(err) != "state_dir" {
		t.Errorf("under a writable parent: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(open, "run")); !os.IsNotExist(err) {
		t.Errorf("created under a writable parent: %v", err)
	}
	sticky := mkdirMode(t, filepath.Join(base, "sticky"), 0o1777)
	if _, err := checkStateDir(filepath.Join(sticky, "run")); err != nil {
		t.Errorf("under a sticky parent: %v", err)
	}
	if os.Geteuid() == 0 {
		other := mkdirMode(t, filepath.Join(base, "other"), 0o700)
		if err := os.Chown(other, 12345, 12345); err != nil {
			t.Fatal(err)
		}
		if _, err := checkStateDir(other); code(err) != "state_dir" {
			t.Errorf("owned by another uid: %v", err)
		}
		parent := mkdirMode(t, filepath.Join(base, "otherparent"), 0o755)
		if err := os.Chown(parent, 12345, 12345); err != nil {
			t.Fatal(err)
		}
		if _, err := checkStateDir(filepath.Join(parent, "run")); code(err) != "state_dir" {
			t.Errorf("parent owned by another uid: %v", err)
		}
	}
}

// Batch P recheck 4: a symlink in the state path is resolved once at start
// and the resolved path is used: repointing the link afterwards does not
// move where the nonce file is written.
func TestStateDirResolvedOnce(t *testing.T) {
	base := t.TempDir()
	real := mkdirMode(t, filepath.Join(base, "real"), 0o755)
	other := mkdirMode(t, filepath.Join(base, "other"), 0o755)
	run := mkdirMode(t, filepath.Join(real, "run"), 0o700)
	mkdirMode(t, filepath.Join(other, "run"), 0o700)
	warmNonces(t, run)
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	got, err := checkStateDir(filepath.Join(link, "run"))
	if want, _ := filepath.EvalSymlinks(run); err != nil || got != want {
		t.Fatalf("resolved %q %v, want %q", got, err, want)
	}
	nf := nonceFixture(t, filepath.Join(link, "run", "nonces"))
	s := nf.start(t)
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, link); err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyGrant(os.Getuid(), nf.frame(t, strings.Repeat("6", 32))); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(run, "nonces")); err != nil || !strings.Contains(string(b), strings.Repeat("6", 32)) {
		t.Fatalf("nonce not in the resolved directory: %q %v", b, err)
	}
	if _, err := os.Lstat(filepath.Join(other, "run", "nonces")); !os.IsNotExist(err) {
		t.Fatalf("the repointed link was followed: %v", err)
	}
}

// Each daemon state path is checked at start: the grant socket and the
// nonce file (fleet), the metrics socket, and the pid file (Run).
func TestStateDirAtEveryPath(t *testing.T) {
	loose := func(t *testing.T) string {
		return mkdirMode(t, filepath.Join(filepath.Dir(shortSock(t, "x")), "loose"), 0o770)
	}
	t.Run("grant", func(t *testing.T) {
		nf := nonceFixture(t, warmNonces(t, t.TempDir()))
		nf.cfg.GrantSocket = filepath.Join(loose(t), "grant.sock")
		s := &Server{File: nf.cfg, Log: slog.New(slog.DiscardHandler)}
		t.Cleanup(s.Close)
		if err := s.Start(context.Background()); code(err) != "state_dir" {
			t.Fatal(err)
		}
	})
	t.Run("nonce", func(t *testing.T) {
		nf := nonceFixture(t, filepath.Join(loose(t), "nonces"))
		s := &Server{File: nf.cfg, Log: slog.New(slog.DiscardHandler)}
		t.Cleanup(s.Close)
		if err := s.Start(context.Background()); code(err) != "state_dir" {
			t.Fatal(err)
		}
	})
	t.Run("metrics", func(t *testing.T) {
		f := localFile()
		f.MetricsNet, f.MetricsAddr = "unix", filepath.Join(loose(t), "metrics.sock")
		s := &Server{File: f, Log: slog.New(slog.DiscardHandler)}
		t.Cleanup(s.Close)
		if err := s.Start(context.Background()); code(err) != "state_dir" {
			t.Fatal(err)
		}
	})
	t.Run("pid", func(t *testing.T) {
		f := localFile()
		f.PIDFile = filepath.Join(loose(t), "sinetd.pid")
		s := &Server{File: f, Log: slog.New(slog.DiscardHandler)}
		// Bounded: were the check gone, Run would serve until the context ends.
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := s.Run(ctx); code(err) != "state_dir" {
			t.Fatal(err)
		}
		if _, err := os.Lstat(f.PIDFile); !os.IsNotExist(err) {
			t.Fatalf("pid file written: %v", err)
		}
	})
}

// Batch P: an exec service that would run as the daemon is refused when it
// is applied, whatever built it: a file built in code, and a signed row
// with uid "-". Nothing opens.
func TestDropRequiredAtApply(t *testing.T) {
	svc := echoSvc("127.0.0.1:0", "echo")
	svc.UID, svc.GID = -1, -1
	f := localFile(svc)
	f.LabExecAsDaemon = false
	s := &Server{File: f, Log: slog.New(slog.DiscardHandler)}
	t.Cleanup(s.Close)
	if err := s.Start(context.Background()); code(err) != "drop_required" {
		t.Fatalf("local: %v", err)
	}
	nf := nonceFixture(t, warmNonces(t, t.TempDir()))
	fs := nf.start(t)
	row := lease.Row{Name: "echo", Proto: "tcp", Bind: "loopback", Port: freePort(t), Backend: "exec", UID: -1, GID: -1,
		Instances: 1, Stderr: "socket", ProxyProtocol: "off", Command: []string{helperBin, "echo"}, Allow: []string{"127.0.0.0/8"}}
	table, err := lease.Canonical([]lease.Row{row})
	if err != nil {
		t.Fatal(err)
	}
	if err := fs.ApplyGrant(os.Getuid(), grantFrame(t, nf.priv, table, nf.clock.Load()+100, strings.Repeat("7", 32))); code(err) != "drop_required" {
		t.Fatalf("signed: %v", err)
	}
	if fs.LocalAddr("echo") != nil {
		t.Fatal("a listener opened")
	}
	// lab_exec_as_daemon in a fleet file that skipped Load does not lift
	// it either: a signed table is never the lab.
	fs.mu.Lock()
	lab := *fs.File
	lab.LabExecAsDaemon = true
	fs.File = &lab
	fs.mu.Unlock()
	if err := fs.ApplyGrant(os.Getuid(), grantFrame(t, nf.priv, table, nf.clock.Load()+100, strings.Repeat("8", 32))); code(err) != "drop_required" {
		t.Fatalf("signed, lab: %v", err)
	}
}
