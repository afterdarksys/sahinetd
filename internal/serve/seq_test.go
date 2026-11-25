package serve

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/afterdarksys/sinetd/internal/lease"
)

// Batch B tests: the signed seq orders leases, the high-water mark and the
// v2 latch persist with the nonces, and a lease is refused before its
// nonce is spent.

// seqFrame is a v2 lease for the fixture's table (or table, when set) at
// seq, expiring at exp.
func (n *nonceFleet) seqFrame(t *testing.T, table, nonce string, seq, exp int64) []byte {
	t.Helper()
	if table == "" {
		table = n.table
	}
	v2, err := lease.SeqTable(table, seq)
	if err != nil {
		t.Fatal(err)
	}
	return grantFrame(t, n.priv, v2, exp, nonce)
}

// us is a seq at unix second sec plus k microseconds.
func us(sec, k int64) int64 { return sec*1_000_000 + k }

func nonceOf(c byte) string { return strings.Repeat(string(c), 32) }

const emptyTable = "sinetd-listen-v1\nn=0\n"

func readState(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The reviewer's rollback probe (probe/m5.js): A opens the listener, B (a
// later revocation) closes it, then A' (issued before B, fresh nonce, later
// expiry than B) arrives. It is lease_stale and the listener stays closed.
func TestSeqRollbackRefused(t *testing.T) {
	nf := nonceFixture(t, warmNonces(t, t.TempDir()))
	s := nf.start(t)
	now := nf.clock.Load()
	stale := nf.seqFrame(t, "", nonceOf('a'), us(now, 1), now+300)
	if err := s.ApplyGrant(os.Getuid(), nf.seqFrame(t, "", nonceOf('b'), us(now, 0), now+300)); err != nil {
		t.Fatal(err)
	}
	if s.LocalAddr("echo") == nil {
		t.Fatal("A opened nothing")
	}
	nf.clock.Add(1)
	if err := s.ApplyGrant(os.Getuid(), nf.seqFrame(t, emptyTable, nonceOf('c'), us(now+1, 0), now+61)); err != nil {
		t.Fatal(err)
	}
	if s.LocalAddr("echo") != nil {
		t.Fatal("the revocation left the listener open")
	}
	err := s.ApplyGrant(os.Getuid(), stale)
	if code(err) != "lease_stale" {
		t.Fatalf("the earlier-issued lease after the revocation: %v", err)
	}
	// The receipt carries the stable token, not "backend".
	for _, c := range []string{"lease_stale", "bad_seq", "seq_required", "lease_state_legacy", "lease_state_mismatch"} {
		if r := s.grantResult(fmt.Errorf("%s: x", c)); r.OK || r.Error != c {
			t.Fatalf("receipt for %s: %+v", c, r)
		}
	}
	if s.LocalAddr("echo") != nil {
		t.Fatal("rolled back: the stale lease reopened the listener")
	}
	if err := s.nonces.Remember(nonceOf('a'), nf.now()); err != nil {
		t.Fatalf("a stale refusal spent the nonce: %v", err)
	}
	// Another lease at exactly the mark (a fresh nonce) is stale too.
	if err := s.ApplyGrant(os.Getuid(), nf.seqFrame(t, "", nonceOf('d'), us(now+1, 0), now+90)); code(err) != "lease_stale" {
		t.Fatalf("a lease at the mark: %v", err)
	}
}

func (n *nonceFleet) now() time.Time { return time.Unix(n.clock.Load(), 0) }

// A stale same-table renewal cannot shorten the deadline; a later seq with
// a shorter expiry is the control plane's choice and applies. Both keep
// the generation and rebind nothing, and the receipt names the payload.
func TestSeqRenewalOrder(t *testing.T) {
	nf := nonceFixture(t, warmNonces(t, t.TempDir()))
	s := nf.start(t)
	now := nf.clock.Load()
	old := nf.seqFrame(t, "", nonceOf('1'), us(now, 1), now+60)
	if err := s.ApplyGrant(os.Getuid(), nf.seqFrame(t, "", nonceOf('2'), us(now, 2), now+300)); err != nil {
		t.Fatal(err)
	}
	before := s.grantResult(nil)
	addr := s.LocalAddr("echo").String()
	if err := s.ApplyGrant(os.Getuid(), old); code(err) != "lease_stale" {
		t.Fatalf("stale shortening: %v", err)
	}
	if s.Expires() != now+300 {
		t.Fatalf("the stale renewal moved the deadline to %d", s.Expires())
	}
	nf.clock.Add(1)
	shorter, _ := lease.SeqTable(nf.table, us(now+1, 0))
	if err := s.ApplyGrant(os.Getuid(), grantFrame(t, nf.priv, shorter, now+40, nonceOf('3'))); err != nil {
		t.Fatalf("a later seq with a shorter expiry: %v", err)
	}
	after := s.grantResult(nil)
	sum := sha256.Sum256([]byte(shorter))
	if s.Expires() != now+40 || after.ExpiresUnix != now+40 {
		t.Fatalf("expiry %d", s.Expires())
	}
	if after.Generation != before.Generation || after.InstanceID != before.InstanceID {
		t.Fatalf("same-table renewal changed the generation: %d -> %d", before.Generation, after.Generation)
	}
	if after.TableSHA256 != hex.EncodeToString(sum[:]) || after.TableSHA256 == before.TableSHA256 {
		t.Fatalf("receipt hash %s, want the renewal's payload", after.TableSHA256)
	}
	if got := s.LocalAddr("echo"); got == nil || got.String() != addr {
		t.Fatal("same-table renewal rebound")
	}
	// The same rows as v1 are the same table too, but v1 is stale now.
	if err := s.ApplyGrant(os.Getuid(), nf.frameExp(t, nonceOf('4'), now+100)); code(err) != "lease_stale" {
		t.Fatalf("v1 after a v2 lease: %v", err)
	}
}

// A v1 table moving to v2 with the same rows keeps the generation.
func TestSeqV1ToV2SameTable(t *testing.T) {
	nf := nonceFixture(t, warmNonces(t, t.TempDir()))
	s := nf.start(t)
	now := nf.clock.Load()
	if err := s.ApplyGrant(os.Getuid(), nf.frame(t, nonceOf('1'))); err != nil {
		t.Fatal(err)
	}
	gen := s.grantResult(nil).Generation
	if err := s.ApplyGrant(os.Getuid(), nf.seqFrame(t, "", nonceOf('2'), us(now, 0), now+200)); err != nil {
		t.Fatal(err)
	}
	if g := s.grantResult(nil).Generation; g != gen {
		t.Fatalf("generation %d -> %d", gen, g)
	}
	if !strings.Contains(readState(t, nf.cfg.NonceFile), fmt.Sprintf("\nseq=%d\nv2=1\n", us(now, 0))) {
		t.Fatalf("state: %q", readState(t, nf.cfg.NonceFile))
	}
}

// The mark and the latch survive a restart: the applied lease replayed is
// refused, an older unseen lease is stale, and a v1 lease is stale.
func TestSeqRestart(t *testing.T) {
	nf := nonceFixture(t, warmNonces(t, t.TempDir()))
	a := nf.start(t)
	now := nf.clock.Load()
	older := nf.seqFrame(t, "", nonceOf('1'), us(now, 1), now+250)
	applied := nf.seqFrame(t, "", nonceOf('2'), us(now, 2), now+100)
	if err := a.ApplyGrant(os.Getuid(), applied); err != nil {
		t.Fatal(err)
	}
	body := readState(t, nf.cfg.NonceFile)
	pub, _ := testKeys()
	want := fmt.Sprintf("sinetd-state/2\nkey=%s\nhost=host-1\nseq=%d\nv2=1\n%s %d\n", keyFP(pub), us(now, 2), nonceOf('2'), now+100)
	if body != want {
		t.Fatalf("state %q, want %q", body, want)
	}
	a.Close()
	nf.clock.Add(5)
	b := nf.start(t)
	if err := b.ApplyGrant(os.Getuid(), applied); err == nil {
		t.Fatal("replayed after the restart")
	}
	if err := b.ApplyGrant(os.Getuid(), older); code(err) != "lease_stale" {
		t.Fatalf("an older lease after the restart: %v", err)
	}
	if err := b.ApplyGrant(os.Getuid(), nf.frame(t, nonceOf('3'))); code(err) != "lease_stale" {
		t.Fatalf("v1 after the restart: %v", err)
	}
	if b.LocalAddr("echo") != nil {
		t.Fatal("a refused lease opened a listener")
	}
	if err := b.ApplyGrant(os.Getuid(), nf.seqFrame(t, "", nonceOf('4'), us(now+5, 0), now+105)); err != nil {
		t.Fatalf("a later lease after the restart: %v", err)
	}
}

// seq must lie in the window its own expiry allows, checked before the
// nonce is spent, and the mark does not move.
func TestSeqOutsideWindow(t *testing.T) {
	nf := nonceFixture(t, warmNonces(t, t.TempDir()))
	s := nf.start(t)
	now := nf.clock.Load()
	exp := now + 100
	for i, seq := range []int64{exp*1_000_000 + 1, (exp-330)*1_000_000 - 1, lease.MaxSeq} {
		nonce := fmt.Sprintf("%032x", i+1)
		if err := s.ApplyGrant(os.Getuid(), nf.seqFrame(t, "", nonce, seq, exp)); code(err) != "bad_seq" {
			t.Fatalf("seq %d: %v", seq, err)
		}
		if err := s.nonces.Remember(nonce, nf.now()); err != nil {
			t.Fatalf("bad_seq spent the nonce: %v", err)
		}
	}
	for _, bad := range []string{"sinetd-listen-v2\nseq=01\nn=0\n", "sinetd-listen-v2\nn=0\n"} {
		if err := s.ApplyGrant(os.Getuid(), grantFrame(t, nf.priv, bad, exp, nonceOf('e'))); code(err) != "bad_seq" {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	// Edges of the window apply, in order.
	if err := s.ApplyGrant(os.Getuid(), nf.seqFrame(t, "", nonceOf('a'), (exp-330)*1_000_000, exp)); err != nil {
		t.Fatalf("seq at the low edge: %v", err)
	}
	if err := s.ApplyGrant(os.Getuid(), nf.seqFrame(t, "", nonceOf('b'), exp*1_000_000, exp)); err != nil {
		t.Fatalf("seq at the high edge: %v", err)
	}
}

// require_seq refuses v1 outright (seq_required, before the nonce) and
// accepts v2.
func TestRequireSeq(t *testing.T) {
	nf := nonceFixture(t, warmNonces(t, t.TempDir()))
	nf.cfg.RequireSeq = true
	s := nf.start(t)
	now := nf.clock.Load()
	if err := s.ApplyGrant(os.Getuid(), nf.frame(t, nonceOf('1'))); code(err) != "seq_required" {
		t.Fatalf("v1 with require_seq: %v", err)
	}
	if err := s.nonces.Remember(nonceOf('1'), nf.now()); err != nil {
		t.Fatalf("seq_required spent the nonce: %v", err)
	}
	if err := s.ApplyGrant(os.Getuid(), nf.seqFrame(t, "", nonceOf('2'), us(now, 0), now+100)); err != nil {
		t.Fatalf("v2 with require_seq: %v", err)
	}
}

// A state file for another control key or host, or the legacy nonce-only
// format, starts cold with no mark: a lease within the floor is
// lease_state_cold, and a lease past it applies even with a seq below the
// file's mark (the mark is not loaded).
func TestSeqStateMismatchCold(t *testing.T) {
	pub, _ := testKeys()
	high := func(now int64) int64 { return us(now+290, 0) }
	for name, prep := range map[string]func(t *testing.T, p string, now int64){
		"other key": func(t *testing.T, p string, now int64) {
			writeState(t, p, lease.State{Key: strings.Repeat("b", 64), Host: "host-1", Seq: high(now), V2: true})
		},
		"other host": func(t *testing.T, p string, now int64) {
			writeState(t, p, lease.State{Key: keyFP(pub), Host: "host-2", Seq: high(now), V2: true})
		},
		"legacy": func(t *testing.T, p string, now int64) {
			writeMode(t, p, []byte("sinetd-nonces/1\n"), 0o600)
		},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "nonces")
			nf := nonceFixture(t, path)
			now := nf.clock.Load()
			prep(t, path, now)
			before, _ := os.Lstat(path)
			s := nf.start(t)
			if err := s.ApplyGrant(os.Getuid(), nf.seqFrame(t, "", nonceOf('1'), us(now, 0), now+300)); code(err) != "lease_state_cold" {
				t.Fatalf("within the floor: %v", err)
			}
			nf.clock.Add(1)
			if err := s.ApplyGrant(os.Getuid(), nf.seqFrame(t, "", nonceOf('2'), us(now, 1), now+301)); err != nil {
				t.Fatalf("past the floor, below the file's mark: %v", err)
			}
			sameEntry(t, path, before)
		})
	}
	// The matching file is warm and its mark holds.
	path := filepath.Join(t.TempDir(), "nonces")
	nf := nonceFixture(t, path)
	now := nf.clock.Load()
	writeState(t, path, lease.State{Key: keyFP(pub), Host: "host-1", Seq: high(now), V2: true})
	s := nf.start(t)
	if err := s.ApplyGrant(os.Getuid(), nf.seqFrame(t, "", nonceOf('3'), us(now, 1), now+300)); code(err) != "lease_stale" {
		t.Fatalf("below the loaded mark: %v", err)
	}
	if err := s.ApplyGrant(os.Getuid(), nf.frame(t, nonceOf('4'))); code(err) != "lease_stale" {
		t.Fatalf("v1 with the loaded latch: %v", err)
	}
}

// While cold the mark and the latch are kept in memory and enforced, and
// nothing is written; the first warm write carries them.
func TestSeqColdThenWarm(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nonces")
	nf := nonceFixture(t, path)
	start := nf.clock.Load()
	s := nf.start(t)
	nf.clock.Add(3)
	older := nf.seqFrame(t, "", nonceOf('1'), us(start, 1), start+302)
	if err := s.ApplyGrant(os.Getuid(), nf.seqFrame(t, "", nonceOf('2'), us(start, 2), start+301)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("a cold daemon wrote the state: %v", err)
	}
	if err := s.ApplyGrant(os.Getuid(), older); code(err) != "lease_stale" {
		t.Fatalf("an older lease while cold: %v", err)
	}
	if err := s.ApplyGrant(os.Getuid(), nf.frameExp(t, nonceOf('3'), start+303)); code(err) != "lease_stale" {
		t.Fatalf("v1 after a v2 lease while cold: %v", err)
	}
	nf.clock.Store(start + 300)
	if err := s.ApplyGrant(os.Getuid(), nf.seqFrame(t, emptyTable, nonceOf('4'), us(start+300, 0), start+400)); err != nil {
		t.Fatal(err)
	}
	body := readState(t, path)
	if !strings.Contains(body, fmt.Sprintf("\nseq=%d\nv2=1\n", us(start+300, 0))) || !strings.Contains(body, nonceOf('2')) || !strings.Contains(body, nonceOf('4')) {
		t.Fatalf("first warm write: %q", body)
	}
}

// A state write that fails refuses the lease and leaves the mark where it
// was, so the next lease with a later seq still applies and one at the
// refused seq is not stale.
func TestSeqWriteFailureKeepsMark(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	nf := nonceFixture(t, warmNonces(t, dir))
	s := nf.start(t)
	now := nf.clock.Load()
	hidden := dir + ".gone"
	if err := os.Rename(dir, hidden); err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyGrant(os.Getuid(), nf.seqFrame(t, "", nonceOf('1'), us(now, 5), now+100)); code(err) != "lease_state" {
		t.Fatalf("unwritable state: %v", err)
	}
	if err := os.Rename(hidden, dir); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	hwm := s.hwm
	s.mu.Unlock()
	if hwm != 0 {
		t.Fatalf("a refused write moved the mark to %d", hwm)
	}
	if err := s.ApplyGrant(os.Getuid(), nf.seqFrame(t, "", nonceOf('2'), us(now, 5), now+100)); err != nil {
		t.Fatalf("the same seq after the failure: %v", err)
	}
}

// Recheck of batch B (the reviewer's clock-step probe): A opens the
// listener, B (a later revocation) closes it, and the daemon restarts with
// its clock 400 s behind, so the saved mark and A's nonce are beyond the
// clock plus 330 s. The daemon is cold but keeps the mark, the latch and
// the nonces: once its clock passes A's issue time A is lease_stale and
// A's nonce under a later seq is replay; refusals write nothing; the first
// warm write carries the loaded nonces, and a second restart still refuses
// both.
func TestSeqClockStepBackKeepsMark(t *testing.T) {
	nf := nonceFixture(t, warmNonces(t, t.TempDir()))
	a := nf.start(t)
	t0 := nf.clock.Load()
	opener := nf.seqFrame(t, "", nonceOf('a'), us(t0, 0), t0+300)
	reuse := nf.seqFrame(t, "", nonceOf('a'), us(t0+20, 0), t0+300)
	if err := a.ApplyGrant(os.Getuid(), opener); err != nil {
		t.Fatal(err)
	}
	nf.clock.Store(t0 + 10)
	if err := a.ApplyGrant(os.Getuid(), nf.seqFrame(t, emptyTable, nonceOf('b'), us(t0+10, 0), t0+70)); err != nil {
		t.Fatal(err)
	}
	if a.LocalAddr("echo") != nil {
		t.Fatal("the revocation left the listener open")
	}
	a.Close()
	nf.clock.Store(t0 + 10 - 400)
	b := nf.start(t)
	b.mu.Lock()
	hwm, v2, floor := b.hwm, b.v2, b.coldFloor
	b.mu.Unlock()
	if hwm != us(t0+10, 0) || !v2 || floor != t0+10-400+300 {
		t.Fatalf("after the step back: mark %d latch %v floor %d", hwm, v2, floor)
	}
	before, _ := os.Lstat(nf.cfg.NonceFile)
	nf.clock.Store(t0 + 2)
	if err := b.ApplyGrant(os.Getuid(), opener); code(err) != "lease_stale" {
		t.Fatalf("A after the step back: %v", err)
	}
	if err := b.ApplyGrant(os.Getuid(), reuse); code(err) != "replay" {
		t.Fatalf("A's nonce under a later seq: %v", err)
	}
	if b.LocalAddr("echo") != nil {
		t.Fatal("rolled back: A reopened the listener")
	}
	sameEntry(t, nf.cfg.NonceFile, before)
	if err := b.ApplyGrant(os.Getuid(), nf.seqFrame(t, emptyTable, nonceOf('c'), us(t0+20, 1), t0+100)); err != nil {
		t.Fatal(err)
	}
	body := readState(t, nf.cfg.NonceFile)
	for _, want := range []string{
		fmt.Sprintf("\nseq=%d\nv2=1\n", us(t0+20, 1)),
		fmt.Sprintf("\n%s %d\n", nonceOf('a'), t0+300),
		fmt.Sprintf("\n%s %d\n", nonceOf('b'), t0+70),
		fmt.Sprintf("\n%s %d\n", nonceOf('c'), t0+100),
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("first warm write %q lacks %q", body, want)
		}
	}
	b.Close()
	c := nf.start(t)
	if err := c.ApplyGrant(os.Getuid(), opener); code(err) != "lease_stale" {
		t.Fatalf("A after the second restart: %v", err)
	}
	if err := c.ApplyGrant(os.Getuid(), nf.seqFrame(t, "", nonceOf('a'), us(t0+30, 0), t0+300)); code(err) != "replay" {
		t.Fatalf("A's nonce after the second restart: %v", err)
	}
}

// Recheck of batch B: a file with no mark but a nonce beyond the clock plus
// 330 s is ahead too. The cold rule still applies on top (a lease expiring
// at the floor is lease_state_cold), the ahead nonce is still replay,
// nothing is written while cold, and the first warm write keeps it.
func TestSeqAheadNonceStaysCold(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nonces")
	nf := nonceFixture(t, path)
	now := nf.clock.Load()
	pub, _ := testKeys()
	body := lease.EncodeState(lease.State{Key: keyFP(pub), Host: "host-1"}, []byte(fmt.Sprintf("%s %d\n", nonceOf('a'), now+700)))
	writeMode(t, path, body, 0o600)
	before, _ := os.Lstat(path)
	s := nf.start(t)
	if err := s.ApplyGrant(os.Getuid(), nf.seqFrame(t, "", nonceOf('1'), us(now, 0), now+300)); code(err) != "lease_state_cold" {
		t.Fatalf("within the floor: %v", err)
	}
	nf.clock.Add(1)
	if err := s.ApplyGrant(os.Getuid(), nf.seqFrame(t, "", nonceOf('a'), us(now+1, 0), now+301)); code(err) != "replay" {
		t.Fatalf("the ahead nonce: %v", err)
	}
	if err := s.ApplyGrant(os.Getuid(), nf.seqFrame(t, "", nonceOf('2'), us(now+1, 1), now+301)); err != nil {
		t.Fatalf("past the floor: %v", err)
	}
	sameEntry(t, path, before)
	// The first warm write, with the nonce still beyond the clock plus
	// 330 s, keeps it, and a restart still refuses it.
	nf.clock.Store(now + 300)
	if err := s.ApplyGrant(os.Getuid(), nf.seqFrame(t, "", nonceOf('3'), us(now+300, 0), now+400)); err != nil {
		t.Fatal(err)
	}
	if got := readState(t, path); !strings.Contains(got, fmt.Sprintf("\n%s %d\n", nonceOf('a'), now+700)) {
		t.Fatalf("first warm write dropped the ahead nonce: %q", got)
	}
	s.Close()
	r := nf.start(t)
	nf.clock.Add(1)
	if err := r.ApplyGrant(os.Getuid(), nf.seqFrame(t, "", nonceOf('a'), us(now+301, 0), now+601)); code(err) != "replay" {
		t.Fatalf("the ahead nonce after the restart: %v", err)
	}
}
