package lease_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/afterdarksys/sinetd/internal/lease"
)

func nonceN(i int) string { return fmt.Sprintf("%032x", i) }

const (
	testKey  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testHost = "host-1"
	// hdr is the metadata of a state with no mark, for testKey and testHost.
	hdr = "sinetd-state/2\nkey=" + testKey + "\nhost=" + testHost + "\nseq=0\nv2=0\n"
)

func state(lines []byte) []byte {
	return lease.EncodeState(lease.State{Key: testKey, Host: testHost}, lines)
}

func load(n *lease.Nonces, body []byte, now time.Time) error {
	_, err := n.LoadState(body, now, testKey, testHost)
	return err
}

// Hardening: consumed nonces survive a restart through the state text, a
// restored nonce is replay, and a new one is not.
func TestNonceStateRoundTrip(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	a := lease.NewNonces()
	var lines []byte
	for i := 1; i <= 3; i++ {
		var err error
		if lines, err = a.Consume(nonceN(i), now.Unix()+100, now); err != nil {
			t.Fatal(err)
		}
	}
	st := state(lines)
	want := hdr + nonceN(1) + " 1700000100\n" + nonceN(2) + " 1700000100\n" + nonceN(3) + " 1700000100\n"
	if string(st) != want {
		t.Fatalf("state %q", st)
	}
	b := lease.NewNonces()
	if err := load(b, st, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		if _, err := b.Consume(nonceN(i), now.Unix()+100, now.Add(time.Minute)); code(err) != "replay" {
			t.Fatalf("restored nonce %d: %v", i, err)
		}
	}
	if _, err := b.Consume(nonceN(4), now.Unix()+100, now.Add(time.Minute)); err != nil {
		t.Fatalf("fresh nonce: %v", err)
	}
}

// Hardening: a nonce whose lease expired more than Skew ago is pruned from
// the state, on load and on the next write.
func TestNonceStatePrunes(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	n := lease.NewNonces()
	if _, err := n.Consume(nonceN(1), now.Unix()+10, now); err != nil {
		t.Fatal(err)
	}
	later := now.Add(10*time.Second + lease.Skew)
	state, err := n.Consume(nonceN(2), later.Unix()+10, later)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(state), nonceN(1)) {
		t.Fatal("pruned inside the skew margin")
	}
	later = later.Add(time.Second)
	if state, err = n.Consume(nonceN(3), later.Unix()+10, later); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(state), nonceN(1)) || !strings.Contains(string(state), nonceN(3)) {
		t.Fatalf("expired nonce kept: %q", state)
	}
	m := lease.NewNonces()
	old := hdr + nonceN(9) + " " + fmt.Sprint(now.Unix()-100) + "\n"
	if err := load(m, []byte(old), now); err != nil {
		t.Fatal(err)
	}
	if state, err = m.Consume(nonceN(8), now.Unix()+10, now); err != nil || strings.Contains(string(state), nonceN(9)) {
		t.Fatalf("expired entry loaded: %q %v", state, err)
	}
}

// Hardening: the state text is parsed strictly, and a refused text loads
// nothing.
func TestNonceStateStrict(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	exp := fmt.Sprint(now.Unix() + 100)
	line := nonceN(1) + " " + exp + "\n"
	for name, body := range map[string]string{
		"no header":          line,
		"other header":       "sinetd-state/3" + hdr[len("sinetd-state/2"):] + line,
		"no final newline":   hdr + strings.TrimSuffix(line, "\n"),
		"empty line":         hdr + "\n" + line,
		"crlf":               hdr + strings.TrimSuffix(line, "\n") + "\r\n",
		"upper hex":          hdr + strings.ToUpper(nonceN(10)) + " " + exp + "\n",
		"short nonce":        hdr + nonceN(1)[1:] + " " + exp + "\n",
		"long nonce":         hdr + "0" + nonceN(1) + " " + exp + "\n",
		"leading zero":       hdr + nonceN(1) + " 0" + exp + "\n",
		"zero expiry":        hdr + nonceN(1) + " 0\n",
		"negative":           hdr + nonceN(1) + " -" + exp + "\n",
		"two spaces":         hdr + nonceN(1) + "  " + exp + "\n",
		"extra field":        hdr + nonceN(1) + " " + exp + " x\n",
		"duplicate":          hdr + line + line,
		"overflow":           hdr + nonceN(1) + " 9999999999999999999\n",
		"ahead, then bad":    hdr + nonceN(1) + " " + fmt.Sprint(now.Unix()+int64((lease.MaxTTL+lease.Skew).Seconds())+1) + "\n" + nonceN(2) + " 0" + exp + "\n",
		"trailing bytes":     hdr + line + "x",
		"header only, no nl": strings.TrimSuffix(hdr, "\n"),
	} {
		n := lease.NewNonces()
		if err := load(n, []byte(body), now); code(err) != "lease_state_bad" {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if _, err := n.Consume(nonceN(1), now.Unix()+100, now); err != nil {
			t.Errorf("%s: a refused text loaded a nonce: %v", name, err)
		}
	}
	var b strings.Builder
	b.WriteString(hdr)
	for i := 0; i <= lease.NonceStateMax; i++ {
		b.WriteString(nonceN(i) + " " + exp + "\n")
	}
	if err := load(lease.NewNonces(), []byte(b.String()), now); code(err) != "lease_state_bad" {
		t.Errorf("%d entries: %v", lease.NonceStateMax+1, err)
	}
	ok := lease.NewNonces()
	if err := load(ok, []byte(hdr), now); err != nil {
		t.Errorf("empty state: %v", err)
	}
}

// Hardening: the persisted set is bounded. Past NonceStateMax live nonces a
// lease is lease_state_full and its nonce is not consumed; once one expires
// there is room again. The fullest state is within MaxNonceState and loads.
func TestNonceStateFull(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	n := lease.NewNonces()
	var lines []byte
	for i := 0; i < lease.NonceStateMax; i++ {
		exp := now.Unix() + 300
		if i == 0 {
			exp = now.Unix() + 1
		}
		var err error
		if lines, err = n.Consume(nonceN(i), exp, now); err != nil {
			t.Fatal(i, err)
		}
	}
	// The fullest state: the longest host and the largest mark.
	long := strings.Repeat("\U0010FFFF", 128)
	full := lease.EncodeState(lease.State{Key: testKey, Host: long, Seq: lease.MaxSeq, V2: true}, lines)
	if int64(len(full)) > lease.MaxNonceState {
		t.Fatalf("full state %d bytes, cap %d", len(full), lease.MaxNonceState)
	}
	if _, err := lease.NewNonces().LoadState(full, time.Unix(lease.MaxSeq/1_000_000, 0), testKey, long); err != nil {
		t.Fatalf("full state does not load: %v", err)
	}
	state := state(lines)
	if int64(len(state)) > lease.MaxNonceState {
		t.Fatalf("full state %d bytes, cap %d", len(state), lease.MaxNonceState)
	}
	if err := load(lease.NewNonces(), state, now); err != nil {
		t.Fatalf("full state does not load: %v", err)
	}
	extra := nonceN(lease.NonceStateMax)
	if _, err := n.Consume(extra, now.Unix()+300, now); code(err) != "lease_state_full" {
		t.Fatalf("over the cap: %v", err)
	}
	later := now.Add(lease.Skew + 2*time.Second)
	if _, err := n.Consume(extra, now.Unix()+300, later); err != nil {
		t.Fatalf("after one expired, the refused nonce: %v", err)
	}
}
