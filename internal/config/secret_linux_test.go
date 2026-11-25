package config

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

// installCopy copies this test binary into a fresh 0755 directory, so uid
// 65532 can execute it and search the directory, and returns both.
func installCopy(t *testing.T) (string, string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "sinetd-key-")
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
	bin := filepath.Join(dir, "config.test")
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
	return bin, dir
}

// Recheck R2: for every key layout, `check` run as root with run_as
// 65532:65532 accepts it exactly when the daemon, running as 65532, can
// load it. Before the fix no layout passed both.
func TestKeyLayoutsMatchDaemon(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	bin, dir := installCopy(t)
	certPEM, keyPEM := genCert(t)
	cert, key := filepath.Join(dir, "web.crt"), filepath.Join(dir, "web.key")
	put(t, cert, certPEM, 0o644)
	put(t, key, keyPEM, 0o600)
	svc := fmt.Sprintf("[[service]]\nname = \"web\"\nlisten = \"tcp/127.0.0.1:9443\"\nbackend = \"proxy\"\nupstream = \"127.0.0.1:1\"\ntls = true\ncert = %q\nkey = %q\nallow = [\"127.0.0.0/8\"]\n", cert, key)
	cfg := filepath.Join(dir, "sinetd.toml")
	put(t, cfg, []byte("version = \"sinetd/1\"\n\n[daemon]\nsource = \"local\"\nrun_as = \"65532:65532\"\n\n"+svc), 0o644)
	bare := filepath.Join(dir, "bare.toml")
	put(t, bare, []byte(localConfig(svc)), 0o644)

	daemon := func() string {
		cmd := exec.Command(bin, "-test.run=^$")
		cmd.Env = append(os.Environ(), "SINETD_KEY_HELPER=run", "SINETD_CFG="+cfg)
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65532, Gid: 65532}}
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("daemon helper: %v", err)
		}
		return string(out)
	}
	for _, c := range []struct {
		uid, gid int
		mode     os.FileMode
		ok       bool
	}{
		{0, 65532, 0o640, true},
		{0, 65532, 0o440, true},
		{0, 65532, 0o040, true},
		{65532, 65532, 0o600, true},
		{65532, 65532, 0o400, true},
		{0, 0, 0o600, false},
		{0, 0, 0o640, false},
		{0, 65532, 0o644, false},
		{0, 65532, 0o604, false},
		{0, 65532, 0o600, false},
		{0, 65534, 0o640, false},
		{65532, 65532, 0o640, false},
		{65532, 0, 0o640, false},
		{65532, 65532, 0o200, false},
		{65534, 65532, 0o640, false},
		{65534, 65534, 0o600, false},
	} {
		if err := os.Chown(key, c.uid, c.gid); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(key, c.mode); err != nil {
			t.Fatal(err)
		}
		_, err := Load(cfg)
		check := tok(err)
		run := daemon()
		name := fmt.Sprintf("%d:%d %04o", c.uid, c.gid, c.mode)
		if (check == "") != c.ok || (run == "") != c.ok {
			t.Errorf("%s: check as root %q, run as 65532 %q, want accepted=%v", name, check, run, c.ok)
		}
		if c.uid == 0 && c.gid == 0 && c.mode == 0o640 {
			// A daemon whose own group is 0 still may not read a key
			// through group root.
			if _, err := readSecretAs(key, maxCert, 65532, 0); tok(err) != "key_perm" {
				t.Errorf("%s for a daemon in group 0: %v", name, err)
			}
		}
		if c.uid == 0 && c.gid == 0 && c.mode == 0o600 {
			// Without run_as, check as root speaks for a root daemon,
			// which can read this key; that is why run_as exists.
			if _, err := Load(bare); err != nil {
				t.Errorf("%s without run_as, as root: %v", name, err)
			}
		}
	}
	if err := os.Chown(key, 0, 65532); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(key, 0o640); err != nil {
		t.Fatal(err)
	}
	f, err := Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.CheckRunAs(); tok(err) != "run_as_mismatch" {
		t.Fatalf("root running a run_as 65532 config: %v", err)
	}
}
