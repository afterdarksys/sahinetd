package serve

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/afterdarksys/sinetd/internal/config"
	"github.com/afterdarksys/sinetd/internal/lease"
)

type nonceFleet struct {
	cfg   *config.File
	priv  ed25519.PrivateKey
	clock *atomic.Int64
	table string
}

// nonceFixture writes a fleet config whose nonce_file is nonces, without
// creating that file.
func nonceFixture(t *testing.T, nonces string) *nonceFleet {
	t.Helper()
	dir := t.TempDir()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(dir, "control.pub")
	writeMode(t, pubPath, []byte(base64.StdEncoding.EncodeToString(pub)), 0o600)
	cfgPath := filepath.Join(dir, "sinetd.toml")
	body := fmt.Sprintf("version = \"sinetd/1\"\n\n[daemon]\nsource = \"fleet\"\nhost_id = \"host-1\"\ncontrol_pub_file = %q\ngrant_socket = %q\nupstream_root = %q\ncert_dir = %q\nnonce_file = %q\n",
		pubPath, shortSock(t, "nonce"), dir, dir, nonces)
	writeMode(t, cfgPath, []byte(body), 0o644)
	f, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	clock := &atomic.Int64{}
	clock.Store(time.Now().Unix())
	return &nonceFleet{cfg: f, priv: priv, clock: clock, table: fleetTable(t, freePort(t))}
}

func (n *nonceFleet) start(t *testing.T) *Server {
	t.Helper()
	return start(t, n.cfg, func() time.Time { return time.Unix(n.clock.Load(), 0) })
}

func (n *nonceFleet) frame(t *testing.T, nonce string) []byte {
	t.Helper()
	return grantFrame(t, n.priv, n.table, n.clock.Load()+100, nonce)
}

// Hardening: a lease applied before a restart is replay after it, because
// its nonce was on disk before the lease took effect; a new lease applies.
func TestNonceSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	nf := nonceFixture(t, warmNonces(t, dir))
	a := nf.start(t)
	first := nf.frame(t, strings.Repeat("c", 32))
	if err := a.ApplyGrant(os.Getuid(), first); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(nf.cfg.NonceFile)
	if err != nil || !strings.Contains(string(body), strings.Repeat("c", 32)) {
		t.Fatalf("nonce not persisted: %q %v", body, err)
	}
	if st, err := os.Stat(nf.cfg.NonceFile); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode: %v %v", st.Mode(), err)
	}
	a.Close()
	b := nf.start(t)
	if err := b.ApplyGrant(os.Getuid(), first); code(err) != "replay" {
		t.Fatalf("replayed after restart: %v", err)
	}
	if b.LocalAddr("echo") != nil {
		t.Fatal("the replayed lease opened a listener")
	}
	if err := b.ApplyGrant(os.Getuid(), nf.frame(t, strings.Repeat("d", 32))); err != nil {
		t.Fatalf("fresh lease after restart: %v", err)
	}
}

// Hardening: a missing, malformed or symlinked state file makes the daemon
// cold. Every lease is lease_state_cold, and no file is written, so a
// restart while cold stays cold, until MaxTTL has passed since start; then
// a lease applies and its nonce is written.
func TestNonceColdStart(t *testing.T) {
	for name, prep := range map[string]func(t *testing.T, path string){
		"missing":   func(*testing.T, string) {},
		"malformed": func(t *testing.T, p string) { writeMode(t, p, []byte("sinetd-nonces/1\nnope\n"), 0o600) },
		"writable":  func(t *testing.T, p string) { writeMode(t, p, []byte("sinetd-nonces/1\n"), 0o622) },
		"symlink": func(t *testing.T, p string) {
			real := filepath.Join(filepath.Dir(p), "real")
			writeMode(t, real, []byte("sinetd-nonces/1\n"), 0o600)
			if err := os.Symlink(real, p); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "nonces")
			prep(t, path)
			before, _ := os.Lstat(path)
			nf := nonceFixture(t, path)
			s := nf.start(t)
			if err := s.ApplyGrant(os.Getuid(), nf.frame(t, strings.Repeat("e", 32))); code(err) != "lease_state_cold" {
				t.Fatalf("cold lease: %v", err)
			}
			after, _ := os.Lstat(path)
			if (before == nil) != (after == nil) || before != nil && !os.SameFile(before, after) {
				t.Fatal("a cold daemon wrote the state file")
			}
			s.Close()
			nf.clock.Add(int64(lease.MaxTTL.Seconds()) - 1)
			s = nf.start(t)
			if err := s.ApplyGrant(os.Getuid(), nf.frame(t, strings.Repeat("f", 32))); code(err) != "lease_state_cold" {
				t.Fatalf("restarted while cold: %v", err)
			}
			nf.clock.Add(int64(lease.MaxTTL.Seconds()) - 1)
			if err := s.ApplyGrant(os.Getuid(), nf.frame(t, strings.Repeat("f", 32))); code(err) != "lease_state_cold" {
				t.Fatalf("one second before the window ends: %v", err)
			}
			nf.clock.Add(1)
			if err := s.ApplyGrant(os.Getuid(), nf.frame(t, strings.Repeat("f", 32))); err != nil {
				t.Fatalf("after the window: %v", err)
			}
			body, err := os.ReadFile(path)
			if err != nil || !strings.Contains(string(body), strings.Repeat("f", 32)) {
				t.Fatalf("state after the window: %q %v", body, err)
			}
			if st, err := os.Lstat(path); err != nil || !st.Mode().IsRegular() {
				t.Fatal("state file not replaced by a regular file")
			}
		})
	}
}

// Hardening: when the nonce cannot be written the lease is refused
// (lease_state) and opens nothing.
func TestNonceWriteFailureRefuses(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	nf := nonceFixture(t, warmNonces(t, dir))
	s := nf.start(t)
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyGrant(os.Getuid(), nf.frame(t, strings.Repeat("9", 32))); code(err) != "lease_state" {
		t.Fatalf("unwritable state: %v", err)
	}
	if s.LocalAddr("echo") != nil || s.Expires() != 0 {
		t.Fatal("a lease whose nonce was not written took effect")
	}
}

// Hardening: nonce_file cannot change on reload.
func TestNonceFileReloadRestart(t *testing.T) {
	dir := t.TempDir()
	nf := nonceFixture(t, warmNonces(t, dir))
	s := nf.start(t)
	body, err := os.ReadFile(nf.cfg.Path)
	if err != nil {
		t.Fatal(err)
	}
	writeMode(t, nf.cfg.Path, []byte(strings.Replace(string(body), nf.cfg.NonceFile, filepath.Join(dir, "other"), 1)), 0o644)
	if err := s.Reload(); code(err) != "restart_required" {
		t.Fatalf("changed nonce_file: %v", err)
	}
}
