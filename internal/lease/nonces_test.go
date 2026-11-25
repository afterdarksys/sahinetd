package lease_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/afterdarksys/sinetd/internal/lease"
)

func nonceN(i int) string { return fmt.Sprintf("%032x", i) }

// Hardening: consumed nonces survive a restart through the state text, a
// restored nonce is replay, and a new one is not.
func TestNonceStateRoundTrip(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	a := lease.NewNonces()
	var state []byte
	for i := 1; i <= 3; i++ {
		var err error
		if state, err = a.Consume(nonceN(i), now.Unix()+100, now); err != nil {
			t.Fatal(err)
		}
	}
	want := "sinetd-nonces/1\n" + nonceN(1) + " 1700000100\n" + nonceN(2) + " 1700000100\n" + nonceN(3) + " 1700000100\n"
	if string(state) != want {
		t.Fatalf("state %q", state)
	}
	b := lease.NewNonces()
	if err := b.LoadState(state, now.Add(time.Minute)); err != nil {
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
	old := "sinetd-nonces/1\n" + nonceN(9) + " " + fmt.Sprint(now.Unix()-100) + "\n"
	if err := m.LoadState([]byte(old), now); err != nil {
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
		"other header":       "sinetd-nonces/2\n" + line,
		"no final newline":   "sinetd-nonces/1\n" + strings.TrimSuffix(line, "\n"),
		"empty line":         "sinetd-nonces/1\n\n" + line,
		"crlf":               "sinetd-nonces/1\n" + strings.TrimSuffix(line, "\n") + "\r\n",
		"upper hex":          "sinetd-nonces/1\n" + strings.ToUpper(nonceN(10)) + " " + exp + "\n",
		"short nonce":        "sinetd-nonces/1\n" + nonceN(1)[1:] + " " + exp + "\n",
		"long nonce":         "sinetd-nonces/1\n0" + nonceN(1) + " " + exp + "\n",
		"leading zero":       "sinetd-nonces/1\n" + nonceN(1) + " 0" + exp + "\n",
		"zero expiry":        "sinetd-nonces/1\n" + nonceN(1) + " 0\n",
		"negative":           "sinetd-nonces/1\n" + nonceN(1) + " -" + exp + "\n",
		"two spaces":         "sinetd-nonces/1\n" + nonceN(1) + "  " + exp + "\n",
		"extra field":        "sinetd-nonces/1\n" + nonceN(1) + " " + exp + " x\n",
		"duplicate":          "sinetd-nonces/1\n" + line + line,
		"overflow":           "sinetd-nonces/1\n" + nonceN(1) + " 9999999999999999999\n",
		"beyond any lease":   "sinetd-nonces/1\n" + nonceN(1) + " " + fmt.Sprint(now.Unix()+int64((lease.MaxTTL+lease.Skew).Seconds())+1) + "\n",
		"trailing bytes":     "sinetd-nonces/1\n" + line + "x",
		"header only, no nl": "sinetd-nonces/1",
	} {
		n := lease.NewNonces()
		if err := n.LoadState([]byte(body), now); code(err) != "lease_state_bad" {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if _, err := n.Consume(nonceN(1), now.Unix()+100, now); err != nil {
			t.Errorf("%s: a refused text loaded a nonce: %v", name, err)
		}
	}
	var b strings.Builder
	b.WriteString("sinetd-nonces/1\n")
	for i := 0; i <= lease.NonceStateMax; i++ {
		b.WriteString(nonceN(i) + " " + exp + "\n")
	}
	if err := lease.NewNonces().LoadState([]byte(b.String()), now); code(err) != "lease_state_bad" {
		t.Errorf("%d entries: %v", lease.NonceStateMax+1, err)
	}
	ok := lease.NewNonces()
	if err := ok.LoadState([]byte("sinetd-nonces/1\n"), now); err != nil {
		t.Errorf("empty state: %v", err)
	}
}

// Hardening: the persisted set is bounded. Past NonceStateMax live nonces a
// lease is lease_state_full and its nonce is not consumed; once one expires
// there is room again. The fullest state is within MaxNonceState and loads.
func TestNonceStateFull(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	n := lease.NewNonces()
	var state []byte
	for i := 0; i < lease.NonceStateMax; i++ {
		exp := now.Unix() + 300
		if i == 0 {
			exp = now.Unix() + 1
		}
		var err error
		if state, err = n.Consume(nonceN(i), exp, now); err != nil {
			t.Fatal(i, err)
		}
	}
	if int64(len(state)) > lease.MaxNonceState {
		t.Fatalf("full state %d bytes, cap %d", len(state), lease.MaxNonceState)
	}
	if err := lease.NewNonces().LoadState(state, now); err != nil {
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
