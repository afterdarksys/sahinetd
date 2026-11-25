package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/afterdarksys/sinetd/internal/serve"
)

// TestMain runs this test binary as a helper when SINETD_PID_HELPER is set:
// "daemon" writes its pid to SINETD_PID_FILE and exits 0 on SIGHUP (or 7
// after 30 s), "reload" runs signalPID on SINETD_PID_FILE and prints the
// result's code. A helper is the same executable as the test, so the
// same-program check passes and only the check under test can refuse.
func TestMain(m *testing.M) {
	switch os.Getenv("SINETD_PID_HELPER") {
	case "daemon":
		hup := make(chan os.Signal, 1)
		signal.Notify(hup, syscall.SIGHUP)
		if err := serve.WritePID(os.Getenv("SINETD_PID_FILE"), os.Getpid()); err != nil {
			os.Exit(6)
		}
		select {
		case <-hup:
			os.Exit(0)
		case <-time.After(30 * time.Second):
			os.Exit(7)
		}
	case "reload":
		fmt.Print(serve.Code(signalPID(os.Getenv("SINETD_PID_FILE"))))
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// helperDaemon starts bin as a pid-file daemon, as cred when it is not nil,
// and waits for its pid file.
func helperDaemon(t *testing.T, bin, pidPath string, cred *syscall.Credential) chan error {
	t.Helper()
	cmd := exec.Command(bin, "-test.run=^$")
	cmd.Env = append(os.Environ(), "SINETD_PID_HELPER=daemon", "SINETD_PID_FILE="+pidPath)
	if cred != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() {
		if err := cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			t.Error(err)
		}
	})
	deadline := time.Now().Add(10 * time.Second)
	for {
		if b, err := os.ReadFile(pidPath); err == nil && string(b) == strconv.Itoa(cmd.Process.Pid)+"\n" {
			return done
		}
		if time.Now().After(deadline) {
			t.Fatal("helper daemon wrote no pid file")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// helperReload runs bin's signalPID on pidPath, as cred when it is not nil,
// and returns the code it printed ("" is success).
func helperReload(t *testing.T, bin, pidPath string, cred *syscall.Credential) string {
	t.Helper()
	cmd := exec.Command(bin, "-test.run=^$")
	cmd.Env = append(os.Environ(), "SINETD_PID_HELPER=reload", "SINETD_PID_FILE="+pidPath)
	if cred != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("reload helper: %v", err)
	}
	return string(out)
}

func stillRunning(t *testing.T, done chan error, what string) {
	t.Helper()
	select {
	case err := <-done:
		t.Fatalf("%s: the daemon was signalled (%v)", what, err)
	case <-time.After(200 * time.Millisecond):
	}
}

func hungUp(t *testing.T, done chan error, what string) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s: daemon exit %v", what, err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: the daemon was not signalled", what)
	}
}

// Review 1 L7: the pid file is written by rename, so a planted symlink is
// replaced rather than written through.
func TestPIDFileWrittenByRename(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("keep\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pidPath := filepath.Join(dir, "sinetd.pid")
	if err := os.Symlink(victim, pidPath); err != nil {
		t.Fatal(err)
	}
	if err := serve.WritePID(pidPath, 1234); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep\n" {
		t.Fatalf("written through the symlink: %q", b)
	}
	if st, err := os.Lstat(pidPath); err != nil || !st.Mode().IsRegular() {
		t.Fatalf("pid file not replaced: %v", err)
	}
}

// Review 1 L7 and recheck finding 1: reload refuses a symlinked pid file
// (config_symlink) and a group- or other-writable one (config_perm). The pid
// names a live process running this binary that exits on SIGHUP, so a read
// that skipped those checks (a plain os.ReadFile) would signal it and fail
// here (mutation N8b).
func TestReloadRefusesUntrustedPIDFile(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	pidPath := filepath.Join(dir, "sinetd.pid")
	done := helperDaemon(t, bin, pidPath, nil)
	link := filepath.Join(dir, "link.pid")
	if err := os.Symlink(pidPath, link); err != nil {
		t.Fatal(err)
	}
	if err := signalPID(link); serve.Code(err) != "config_symlink" {
		t.Fatalf("symlinked pid file: %v", err)
	}
	stillRunning(t, done, "symlink")
	for _, m := range []os.FileMode{0o664, 0o646, 0o666} {
		if err := os.Chmod(pidPath, m); err != nil {
			t.Fatal(err)
		}
		if err := signalPID(pidPath); serve.Code(err) != "config_perm" {
			t.Fatalf("pid file mode %o: %v", m, err)
		}
		stillRunning(t, done, fmt.Sprintf("mode %o", m))
	}
	if err := os.Chmod(pidPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := signalPID(pidPath); err != nil {
		t.Fatalf("the daemon's own pid file: %v", err)
	}
	hungUp(t, done, "own pid file")
}

// Review 1 L7: on Linux a pid that is not sinetd is pid_mismatch.
func TestReloadRefusesOtherProgram(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the same-program check reads /proc")
	}
	other := exec.Command("sleep", "30")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	defer other.Process.Kill()
	pidPath := filepath.Join(t.TempDir(), "sinetd.pid")
	if err := serve.WritePID(pidPath, other.Process.Pid); err != nil {
		t.Fatal(err)
	}
	if err := signalPID(pidPath); serve.Code(err) != "pid_mismatch" {
		t.Fatalf("pid %d of another program: %v", other.Process.Pid, err)
	}
}

// installCopy copies this test binary where uid 65532 can execute it, and
// returns it with a pid path in a directory 65532 owns. Every helper runs
// the copy, so the same-program check compares like with like.
func installCopy(t *testing.T) (string, string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// t.TempDir's parent is 0700, so the copy gets its own directory.
	dir, err := os.MkdirTemp("", "sinetd-pid-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	src, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	bin := filepath.Join(dir, "sinetd.test")
	dst, err := os.OpenFile(bin, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		t.Fatal(err)
	}
	if err := dst.Close(); err != nil {
		t.Fatal(err)
	}
	run := filepath.Join(dir, "run")
	if err := os.Mkdir(run, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(run, 65532, 65532); err != nil {
		t.Fatal(err)
	}
	return bin, filepath.Join(run, "sinetd.pid")
}

// Recheck finding 1: root reloads a daemon that runs as 65532 and wrote its
// own pid file. Root refuses a pid file whose owner is not the process's
// owner (pid_owner), root-owned included, and a group-writable one. A
// non-root caller keeps the old rule: 65534 cannot use 65532's pid file,
// and 65532 can.
func TestRootReloadsDaemonAs65532(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("needs Linux root")
	}
	bin, pidPath := installCopy(t)
	daemon := &syscall.Credential{Uid: 65532, Gid: 65532}
	done := helperDaemon(t, bin, pidPath, daemon)
	st, err := os.Stat(pidPath)
	if err != nil {
		t.Fatal(err)
	}
	if uid := st.Sys().(*syscall.Stat_t).Uid; uid != 65532 {
		t.Fatalf("pid file owner %d", uid)
	}

	if got := helperReload(t, bin, pidPath, &syscall.Credential{Uid: 65534, Gid: 65534}); got != "config_perm" {
		t.Fatalf("65534 with 65532's pid file: %q", got)
	}
	stillRunning(t, done, "65534 caller")

	for _, owner := range []int{65534, 0} {
		if err := os.Chown(pidPath, owner, owner); err != nil {
			t.Fatal(err)
		}
		if got := helperReload(t, bin, pidPath, nil); got != "pid_owner" {
			t.Fatalf("root, pid file of %d naming a 65532 process: %q", owner, got)
		}
		stillRunning(t, done, fmt.Sprintf("file owner %d", owner))
	}

	if err := os.Chown(pidPath, 65532, 65532); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(pidPath, 0o664); err != nil {
		t.Fatal(err)
	}
	if got := helperReload(t, bin, pidPath, nil); got != "config_perm" {
		t.Fatalf("root, group-writable pid file: %q", got)
	}
	stillRunning(t, done, "group-writable")
	if err := os.Chmod(pidPath, 0o644); err != nil {
		t.Fatal(err)
	}

	// Reading another uid's /proc/<pid>/exe needs CAP_SYS_PTRACE, which
	// root on a host has and a default container drops. Without it the
	// same-program check cannot pass and reload fails closed.
	pid, err := os.ReadFile(pidPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat("/proc/" + strings.TrimSpace(string(pid)) + "/exe"); errors.Is(err, os.ErrPermission) {
		if got := helperReload(t, bin, pidPath, nil); got != "pid_mismatch" {
			t.Fatalf("root without CAP_SYS_PTRACE: %q", got)
		}
		stillRunning(t, done, "no CAP_SYS_PTRACE")
		t.Skip("root lacks CAP_SYS_PTRACE: reload failed closed (pid_mismatch); run with --cap-add SYS_PTRACE for the success path")
	}
	if got := helperReload(t, bin, pidPath, nil); got != "" {
		t.Fatalf("root reload of the 65532 daemon: %q", got)
	}
	hungUp(t, done, "root reload")

	done = helperDaemon(t, bin, pidPath, daemon)
	if got := helperReload(t, bin, pidPath, daemon); got != "" {
		t.Fatalf("65532 reload of its own daemon: %q", got)
	}
	hungUp(t, done, "65532 reload")
}
