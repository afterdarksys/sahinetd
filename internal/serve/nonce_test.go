package serve

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log/slog"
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

func (n *nonceFleet) frameExp(t *testing.T, nonce string, exp int64) []byte {
	t.Helper()
	return grantFrame(t, n.priv, n.table, exp, nonce)
}

func sameEntry(t *testing.T, path string, before os.FileInfo) {
	t.Helper()
	after, _ := os.Lstat(path)
	if (before == nil) != (after == nil) || before != nil && !os.SameFile(before, after) {
		t.Fatal("a cold daemon wrote the state file")
	}
}

// Recheck 2, item 1: a missing, malformed, writable or symlinked state
// file makes the daemon cold with floor startUnix + MaxTTL. A lease
// expiring at the floor is lease_state_cold and spends no nonce; one
// expiring a second later (possible a second after start) applies, its
// nonce kept in memory only, so the file is not written and a restart is
// cold again. Once now reaches the floor a lease's nonce is written and
// the daemon is warm.
func TestNonceColdStart(t *testing.T) {
	floorTTL := int64(lease.MaxTTL.Seconds())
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
			start := nf.clock.Load()
			s := nf.start(t)
			atFloor := strings.Repeat("e", 32)
			if err := s.ApplyGrant(os.Getuid(), nf.frameExp(t, atFloor, start+floorTTL)); code(err) != "lease_state_cold" {
				t.Fatalf("expiry at the floor: %v", err)
			}
			if err := s.nonces.Remember(atFloor, time.Unix(start, 0)); err != nil {
				t.Fatalf("a cold refusal spent the nonce: %v", err)
			}
			nf.clock.Add(1)
			if err := s.ApplyGrant(os.Getuid(), nf.frameExp(t, strings.Repeat("e", 31)+"1", start+floorTTL)); code(err) != "lease_state_cold" {
				t.Fatalf("expiry at the floor, a second later: %v", err)
			}
			past := nf.frameExp(t, strings.Repeat("a", 32), start+floorTTL+1)
			if err := s.ApplyGrant(os.Getuid(), past); err != nil {
				t.Fatalf("expiry a second past the floor: %v", err)
			}
			if s.LocalAddr("echo") == nil {
				t.Fatal("the lease past the floor opened nothing")
			}
			if err := s.ApplyGrant(os.Getuid(), past); code(err) != "replay" {
				t.Fatalf("replayed in the same instance: %v", err)
			}
			sameEntry(t, path, before)

			s.Close()
			nf.clock.Add(10)
			restart := nf.clock.Load()
			s = nf.start(t)
			if err := s.ApplyGrant(os.Getuid(), past); code(err) != "lease_state_cold" {
				t.Fatalf("a lease from before the restart, replayed while cold: %v", err)
			}
			sameEntry(t, path, before)

			nf.clock.Store(restart + floorTTL)
			warm := strings.Repeat("f", 32)
			if err := s.ApplyGrant(os.Getuid(), nf.frame(t, warm)); err != nil {
				t.Fatalf("at the floor: %v", err)
			}
			body, err := os.ReadFile(path)
			if err != nil || !strings.Contains(string(body), warm) {
				t.Fatalf("state once warm: %q %v", body, err)
			}
			if st, err := os.Lstat(path); err != nil || !st.Mode().IsRegular() {
				t.Fatal("state file not replaced by a regular file")
			}
			later := strings.Repeat("f", 31) + "1"
			if err := s.ApplyGrant(os.Getuid(), nf.frameExp(t, later, nf.clock.Load()+5)); err != nil {
				t.Fatalf("a short lease once warm: %v", err)
			}
		})
	}
}

// Recheck 3: once a cold daemon has written the state file it stays warm.
// If the wall clock then steps back below the floor, a lease consumed
// after the step is still written, so a restart (valid file, warm) refuses
// its replay; and a lease at or below the floor is still cold.
func TestNonceWarmLatchSurvivesClockStepBack(t *testing.T) {
	dir := t.TempDir()
	nf := nonceFixture(t, filepath.Join(dir, "nonces"))
	start := nf.clock.Load()
	a := nf.start(t)
	nf.clock.Store(start + 301)
	if err := a.ApplyGrant(os.Getuid(), nf.frameExp(t, strings.Repeat("1", 32), start+331)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(nf.cfg.NonceFile); err != nil {
		t.Fatalf("not written once past the floor: %v", err)
	}
	nf.clock.Store(start + 250)
	if err := a.ApplyGrant(os.Getuid(), nf.frameExp(t, strings.Repeat("3", 32), start+300)); code(err) != "lease_state_cold" {
		t.Fatalf("a lease at the floor after the step back: %v", err)
	}
	l2 := nf.frameExp(t, strings.Repeat("2", 32), start+550)
	if err := a.ApplyGrant(os.Getuid(), l2); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(nf.cfg.NonceFile)
	if err != nil || !strings.Contains(string(body), strings.Repeat("2", 32)) {
		t.Fatalf("the lease after the step back was not written: %q %v", body, err)
	}
	a.Close()
	nf.clock.Store(start + 252)
	b := nf.start(t)
	if err := b.ApplyGrant(os.Getuid(), l2); code(err) != "replay" {
		t.Fatalf("replay after the restart: %v", err)
	}
}

// Recheck 2, item 4: crash-left .nonces-* temp files beside nonce_file are
// removed at start; a symlink or directory with that prefix, the files it
// would point to, and other names are left alone.
func TestNonceStaleTempsRemoved(t *testing.T) {
	dir := t.TempDir()
	path := warmNonces(t, dir)
	outside := filepath.Join(t.TempDir(), "victim")
	writeMode(t, outside, []byte("keep"), 0o600)
	for _, n := range []string{".nonces-1", ".nonces-abc"} {
		writeMode(t, filepath.Join(dir, n), []byte("x"), 0o600)
	}
	if err := os.Symlink(outside, filepath.Join(dir, ".nonces-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, ".nonces-dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeMode(t, filepath.Join(dir, "other"), []byte("x"), 0o600)
	nf := nonceFixture(t, path)
	nf.start(t)
	for n, want := range map[string]bool{".nonces-1": false, ".nonces-abc": false, ".nonces-link": true, ".nonces-dir": true, "other": true, "nonces": true} {
		if _, err := os.Lstat(filepath.Join(dir, n)); (err == nil) != want {
			t.Errorf("%s: present=%v, want %v", n, err == nil, want)
		}
	}
	if b, err := os.ReadFile(outside); err != nil || string(b) != "keep" {
		t.Fatalf("symlink target touched: %q %v", b, err)
	}
}

// Recheck 3: a .nonces-* temp file another uid owns is left alone (T2).
func TestNonceStaleTempsOtherOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to chown")
	}
	dir := t.TempDir()
	path := warmNonces(t, dir)
	other := filepath.Join(dir, ".nonces-other")
	writeMode(t, other, []byte("x"), 0o600)
	if err := os.Chown(other, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	mine := filepath.Join(dir, ".nonces-mine")
	writeMode(t, mine, []byte("x"), 0o600)
	nf := nonceFixture(t, path)
	nf.start(t)
	if _, err := os.Lstat(other); err != nil {
		t.Fatalf("another uid's temp file was removed: %v", err)
	}
	if _, err := os.Lstat(mine); err == nil {
		t.Fatal("this uid's temp file was kept")
	}
}

// Recheck 3: the cleanup does not follow a symlinked state directory (T6).
// Batch P: such a directory is now refused at start (state_dir), before the
// cleanup runs, and the leftover stays.
func TestNonceStaleTempsSymlinkedDir(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	warmNonces(t, real)
	leftover := filepath.Join(real, ".nonces-1")
	writeMode(t, leftover, []byte("x"), 0o600)
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	nf := nonceFixture(t, filepath.Join(link, "nonces"))
	srv := &Server{File: nf.cfg, Log: slog.New(slog.DiscardHandler)}
	t.Cleanup(srv.Close)
	if err := srv.Start(context.Background()); code(err) != "state_dir" {
		t.Fatalf("a symlinked state directory: %v", err)
	}
	if _, err := os.Lstat(leftover); err != nil {
		t.Fatalf("the cleanup followed a symlinked directory: %v", err)
	}
}

// Recheck 2, item 4: the scan reads at most maxTempScan entries.
func TestNonceStaleTempsBounded(t *testing.T) {
	dir := t.TempDir()
	path := warmNonces(t, dir)
	extra := 64
	for i := 0; i < maxTempScan+extra; i++ {
		writeMode(t, filepath.Join(dir, fmt.Sprintf(".nonces-%d", i)), nil, 0o600)
	}
	nf := nonceFixture(t, path)
	nf.start(t)
	left, err := filepath.Glob(filepath.Join(dir, ".nonces-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(left) < extra || len(left) == maxTempScan+extra {
		t.Fatalf("%d of %d left", len(left), maxTempScan+extra)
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
