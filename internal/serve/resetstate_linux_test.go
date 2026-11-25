//go:build linux

package serve

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// As root, reset-state removes the regular state file at nonce_file in a
// directory that passes the daemon's rules, and reports an absent one; a
// symlink or a directory at nonce_file, a symlinked or loose directory on
// the way, are refused and left as they were. A daemon started afterwards
// is cold.
func TestResetStateRoot(t *testing.T) {
	needRoot(t)
	base := setupBase(t)
	f := setupFile(t, base, "65532:65532", true)
	var out bytes.Buffer
	if err := ResetState(f, &out); err != nil || out.String() != "absent "+f.NonceFile+"\n" {
		t.Fatalf("no state directory: %v %q", err, out.String())
	}
	if err := SetupDirs(f, true, &out); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := ResetState(f, &out); err != nil || out.String() != "absent "+f.NonceFile+"\n" {
		t.Fatalf("no state file: %v %q", err, out.String())
	}
	writeMode(t, f.NonceFile, []byte("sinetd-state/2\n"), 0o600)
	chown(t, f.NonceFile, 65532, 65532, 0o600)
	out.Reset()
	if err := ResetState(f, &out); err != nil || out.String() != "removed "+f.NonceFile+"\n" {
		t.Fatalf("remove: %v %q", err, out.String())
	}
	if _, err := os.Lstat(f.NonceFile); !os.IsNotExist(err) {
		t.Fatalf("still there: %v", err)
	}

	victim := filepath.Join(base, "victim")
	writeMode(t, victim, []byte("keep"), 0o600)
	if err := os.Symlink(victim, f.NonceFile); err != nil {
		t.Fatal(err)
	}
	if err := ResetState(f, &out); code(err) != "state_dir" || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("symlink at nonce_file: %v", err)
	}
	if _, err := os.Lstat(f.NonceFile); err != nil {
		t.Fatalf("the link was removed: %v", err)
	}
	if b, err := os.ReadFile(victim); err != nil || string(b) != "keep" {
		t.Fatal("the link target was touched")
	}
	os.Remove(f.NonceFile)
	if err := os.Mkdir(f.NonceFile, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ResetState(f, &out); code(err) != "state_dir" {
		t.Fatalf("directory at nonce_file: %v", err)
	}
	os.Remove(f.NonceFile)

	// A loose state directory is refused (another uid could have swapped
	// what is in it), and the file stays.
	dir := filepath.Dir(f.NonceFile)
	writeMode(t, f.NonceFile, []byte("x"), 0o600)
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := ResetState(f, &out); code(err) != "state_dir" {
		t.Fatalf("writable state directory: %v", err)
	}
	if _, err := os.Lstat(f.NonceFile); err != nil {
		t.Fatalf("removed from a loose directory: %v", err)
	}
	if err := os.Chmod(dir, 0o711); err != nil {
		t.Fatal(err)
	}

	// A symlinked parent on the way is refused, never followed.
	real := filepath.Join(base, "run")
	moved := filepath.Join(base, "real-run")
	if err := os.Rename(real, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, real); err != nil {
		t.Fatal(err)
	}
	if err := ResetState(f, &out); code(err) != "state_dir" || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlinked parent: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(moved, "sinetd", "nonces")); err != nil {
		t.Fatalf("followed the link: %v", err)
	}
}
