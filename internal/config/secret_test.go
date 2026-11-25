package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/afterdarksys/sinetd/internal/lease"
)

// TestMain runs this test binary as a helper when SINETD_KEY_HELPER=run:
// it does what `sinetd run` does with private keys, as whatever uid it was
// started as: Load SINETD_CFG, CheckRunAs, and ServerTLS for each service,
// then prints the first refusal's code ("" is success).
func TestMain(m *testing.M) {
	if os.Getenv("SINETD_KEY_HELPER") == "run" {
		fmt.Print(tok(runKeys(os.Getenv("SINETD_CFG"))))
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func runKeys(path string) error {
	f, err := Load(path)
	if err != nil {
		return err
	}
	if err := f.CheckRunAs(); err != nil {
		return err
	}
	for _, svc := range f.Services {
		if _, err := ServerTLS(svc); err != nil {
			return err
		}
	}
	return nil
}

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

// Recheck R2: a key the reading identity owns must be owner-readable and
// not group-readable; a key another non-root uid owns is config_perm.
func TestReadSecretAsOwner(t *testing.T) {
	p := filepath.Join(t.TempDir(), "key.pem")
	put(t, p, []byte("k"), 0o600)
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	for m, want := range map[os.FileMode]string{0o600: "", 0o400: "", 0o640: "key_perm", 0o604: "key_perm", 0o440: "key_perm"} {
		if err := os.Chmod(p, m); err != nil {
			t.Fatal(err)
		}
		if _, err := readSecretAs(p, 16, uid, gid); tok(err) != want {
			t.Errorf("%o: %v, want %q", m, err, want)
		}
	}
	if uid != 0 {
		if err := os.Chmod(p, 0o200); err != nil {
			t.Fatal(err)
		}
		// The open itself fails here; as root it is key_perm (the
		// layout table in secret_linux_test.go).
		if _, err := readSecretAs(p, 16, uid, gid); err == nil {
			t.Error("0200, unreadable by its owner, was read")
		}
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if uid != 0 {
		if _, err := readSecretAs(p, 16, uid+1, gid); tok(err) != "config_perm" {
			t.Errorf("owned by another uid: %v", err)
		}
	}
}

// Recheck R2: run_as is "uid:gid" in decimal, and a process that is not
// run_as does not start (run_as_mismatch).
func TestRunAs(t *testing.T) {
	head := "version = \"sinetd/1\"\n\n[daemon]\nsource = \"local\"\n"
	for _, bad := range []string{"65532", "x:1", "1:x", "-1:5", "1:-1", "4294967295:1", "1:4294967295", "1:2:3", ":"} {
		if _, err := Parse([]byte(head+"run_as = \""+bad+"\"\n"), "x"); tok(err) != "bad_run_as" {
			t.Errorf("run_as %q: %v", bad, err)
		}
	}
	self := strconv.Itoa(os.Geteuid()) + ":" + strconv.Itoa(os.Getegid())
	f, err := Parse([]byte(head+"run_as = \""+self+"\"\n"), "x")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.CheckRunAs(); err != nil {
		t.Fatalf("run_as is this process: %v", err)
	}
	other := strconv.Itoa(os.Geteuid()+1) + ":" + strconv.Itoa(os.Getegid())
	if f, err = Parse([]byte(head+"run_as = \""+other+"\"\n"), "x"); err != nil {
		t.Fatal(err)
	}
	if err := f.CheckRunAs(); tok(err) != "run_as_mismatch" {
		t.Fatalf("another uid: %v", err)
	}
	other = strconv.Itoa(os.Geteuid()) + ":" + strconv.Itoa(os.Getegid()+1)
	if f, err = Parse([]byte(head+"run_as = \""+other+"\"\n"), "x"); err != nil {
		t.Fatal(err)
	}
	if err := f.CheckRunAs(); tok(err) != "run_as_mismatch" {
		t.Fatalf("another gid: %v", err)
	}
	if f, err = Parse([]byte(head), "x"); err != nil || f.CheckRunAs() != nil {
		t.Fatalf("no run_as: %v", err)
	}
}

// Recheck R2: every place a private key is read uses the secret rule, so a
// key mode 0644 is refused by check (local TLS, mutation N3e), by the
// listener's TLS config (N3c) and by a signed fleet row (N3d).
func TestKeyCallSitesReadSecret(t *testing.T) {
	dir := t.TempDir()
	certPEM, keyPEM := genCert(t)
	cert, key := filepath.Join(dir, "web.crt"), filepath.Join(dir, "web.key")
	put(t, cert, certPEM, 0o644)
	put(t, key, keyPEM, 0o644)

	cfg := filepath.Join(dir, "sinetd.toml")
	svc := "[[service]]\nname = \"web\"\nlisten = \"tcp/127.0.0.1:9443\"\nbackend = \"proxy\"\nupstream = \"127.0.0.1:1\"\ntls = true\ncert = %q\nkey = %q\nallow = [\"127.0.0.0/8\"]\n"
	put(t, cfg, []byte(localConfig(fmt.Sprintf(svc, cert, key))), 0o644)
	if _, err := Load(cfg); tok(err) != "bad_cert" || !strings.Contains(err.Error(), "key_perm") {
		t.Errorf("check, local TLS key 0644: %v", err)
	}

	if _, err := ServerTLS(Service{TLS: true, CertFile: cert, KeyFile: key}); tok(err) != "bad_cert" {
		t.Errorf("listener TLS, key 0644: %v", err)
	}

	row := lease.Row{Name: "web", CertSHA: sha(certPEM), KeySHA: sha(keyPEM)}
	var fs Service
	if err := loadFleetCerts(&fs, dir, row); tok(err) != "bad_cert" {
		t.Errorf("fleet row, key 0644: %v", err)
	}

	if err := os.Chmod(key, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(cfg); err != nil {
		t.Errorf("check, key 0600: %v", err)
	}
	if _, err := ServerTLS(Service{TLS: true, CertFile: cert, KeyFile: key}); err != nil {
		t.Errorf("listener TLS, key 0600: %v", err)
	}
	if err := loadFleetCerts(&fs, dir, row); err != nil {
		t.Errorf("fleet row, key 0600: %v", err)
	}
}

// localConfig is a lab file (lab_exec_as_daemon) around services. As root,
// where the lab never runs a child as root, every exec service gets user
// 65534.
func localConfig(services string) string {
	return "version = \"sinetd/1\"\n\n[daemon]\nsource = \"local\"\nlab_exec_as_daemon = true\n\n" + rootUser(services)
}

// rootUser adds user and group 65534 to every exec service when the tests
// run as root.
func rootUser(services string) string {
	if os.Geteuid() != 0 {
		return services
	}
	return strings.ReplaceAll(services, "backend = \"exec\"\n", "backend = \"exec\"\nuser = \"65534\"\ngroup = \"65534\"\n")
}

// testPolicy is a daemon running as 65532:65532 with no id lists.
var testPolicy = DropPolicy{UID: 65532, GID: 65532}
