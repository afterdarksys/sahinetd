package serve

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// reset-state refuses before touching anything: a local file, no run_as,
// run_as root, and (as a user) root_required, with the file left in place.
func TestResetStateRefusals(t *testing.T) {
	base := setupBase(t)
	ids, _, _ := selfRunAs()
	var out bytes.Buffer
	if err := ResetState(setupFile(t, base, ids, false), &out); code(err) != "source_local" {
		t.Fatalf("local: %v", err)
	}
	if err := ResetState(setupFile(t, base, "", true), &out); code(err) != "run_as_required" {
		t.Fatalf("no run_as: %v", err)
	}
	if err := ResetState(setupFile(t, base, "0:7", true), &out); code(err) != "root_refused" {
		t.Fatalf("run_as root: %v", err)
	}
	if os.Geteuid() != 0 {
		f := setupFile(t, base, ids, true)
		if err := os.MkdirAll(filepath.Dir(f.NonceFile), 0o700); err != nil {
			t.Fatal(err)
		}
		writeMode(t, f.NonceFile, []byte("x"), 0o600)
		if err := ResetState(f, &out); code(err) != "root_required" {
			t.Fatalf("as a user: %v", err)
		}
		if _, err := os.Lstat(f.NonceFile); err != nil {
			t.Fatalf("a refused reset removed the file: %v", err)
		}
	}
}
