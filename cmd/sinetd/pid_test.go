package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"

	"github.com/afterdarksys/sinetd/internal/serve"
)

// Review 1 L7: the pid file is written by rename, so a planted symlink is
// replaced rather than written through, and reload refuses a symlinked or
// writable pid file and, on Linux, a pid that is not sinetd.
func TestPIDFile(t *testing.T) {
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
	link := filepath.Join(dir, "link.pid")
	if err := os.Symlink(pidPath, link); err != nil {
		t.Fatal(err)
	}
	if err := signalPID(link); err == nil {
		t.Fatal("a symlinked pid file was used")
	}
	if err := os.Chmod(pidPath, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := signalPID(pidPath); err == nil {
		t.Fatal("a writable pid file was used")
	}
	if runtime.GOOS != "linux" {
		return
	}
	other := exec.Command("sleep", "30")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	defer other.Process.Kill()
	if err := serve.WritePID(pidPath, other.Process.Pid); err != nil {
		t.Fatal(err)
	}
	if err := signalPID(pidPath); err == nil || err.Error() != "pid_mismatch" {
		t.Fatalf("pid %s of another program: %v", strconv.Itoa(other.Process.Pid), err)
	}
}
