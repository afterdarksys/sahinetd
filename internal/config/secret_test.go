package config

import (
	"os"
	"path/filepath"
	"testing"
)

// Review 1 L8: a private key readable by group or other is key_perm.
func TestReadSecretRefusesReadableKeys(t *testing.T) {
	p := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(p, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecret(p, 16); err != nil {
		t.Fatalf("0600: %v", err)
	}
	for _, m := range []os.FileMode{0o640, 0o604, 0o644} {
		if err := os.Chmod(p, m); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadSecret(p, 16); err == nil || err.Error() != "key_perm" {
			t.Errorf("%o: %v", m, err)
		}
		if _, err := ReadTrusted(p, 16); err != nil {
			t.Errorf("%o as a certificate: %v", m, err)
		}
	}
}
