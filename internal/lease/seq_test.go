package lease_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/afterdarksys/sinetd/internal/lease"
)

// Batch B: a v2 payload carries seq on line 2 and is otherwise the v1
// table; SplitSeq returns that table, and anything else is refused.
func TestSplitSeq(t *testing.T) {
	v1 := "sinetd-listen-v1\nn=0\n"
	table, seq, v2, err := lease.SplitSeq(v1)
	if err != nil || table != v1 || seq != 0 || v2 {
		t.Fatalf("v1: %q %d %v %v", table, seq, v2, err)
	}
	table, seq, v2, err = lease.SplitSeq("sinetd-listen-v2\nseq=1800000000000000\nn=0\n")
	if err != nil || table != v1 || seq != 1800000000000000 || !v2 {
		t.Fatalf("v2: %q %d %v %v", table, seq, v2, err)
	}
	if _, seq, _, err = lease.SplitSeq("sinetd-listen-v2\nseq=9007199254740991\nn=0\n"); err != nil || seq != lease.MaxSeq {
		t.Fatalf("max: %d %v", seq, err)
	}
	for name, body := range map[string]string{
		"zero":          "sinetd-listen-v2\nseq=0\nn=0\n",
		"leading zero":  "sinetd-listen-v2\nseq=01\nn=0\n",
		"sign":          "sinetd-listen-v2\nseq=+1\nn=0\n",
		"negative":      "sinetd-listen-v2\nseq=-1\nn=0\n",
		"above max":     "sinetd-listen-v2\nseq=9007199254740992\nn=0\n",
		"17 digits":     "sinetd-listen-v2\nseq=10000000000000000\nn=0\n",
		"empty":         "sinetd-listen-v2\nseq=\nn=0\n",
		"space":         "sinetd-listen-v2\nseq= 1\nn=0\n",
		"hex":           "sinetd-listen-v2\nseq=0x1\nn=0\n",
		"no seq line":   "sinetd-listen-v2\nn=0\n",
		"other key":     "sinetd-listen-v2\nsequence=1\nn=0\n",
		"no newline":    "sinetd-listen-v2\nseq=1",
		"crlf":          "sinetd-listen-v2\nseq=1\r\nn=0\n",
		"trailing text": "sinetd-listen-v2\nseq=1x\nn=0\n",
	} {
		if _, _, _, err := lease.SplitSeq(body); code(err) != "bad_seq" {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, body := range map[string]string{
		"v3":       "sinetd-listen-v3\nseq=1\nn=0\n",
		"empty":    "",
		"no nl v2": "sinetd-listen-v2",
		"no nl v1": "sinetd-listen-v1",
	} {
		if _, _, _, err := lease.SplitSeq(body); code(err) != "bad_table" {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The rest is the v1 parser's: a v2 body that is not a v1 body fails Parse.
	table, _, _, err = lease.SplitSeq("sinetd-listen-v2\nseq=5\nseq=6\nn=0\n")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lease.Parse(table); err == nil {
		t.Fatal("a second seq line parsed as a table")
	}
}

// Batch B: seq must lie in (expires-MaxTTL-Skew)*1e6 .. expires*1e6.
func TestSeqWindow(t *testing.T) {
	exp := int64(1_800_000_060)
	low := (exp - 330) * 1_000_000
	high := exp * 1_000_000
	for _, c := range []struct {
		seq, exp int64
		ok       bool
	}{
		{low, exp, true}, {high, exp, true}, {low - 1, exp, false}, {high + 1, exp, false},
		{(exp - 60) * 1_000_000, exp, true}, {1, exp, false}, {lease.MaxSeq, exp, false},
		{0, exp, false}, {-1, exp, false}, {high, 0, false}, {lease.MaxSeq + 1, lease.MaxSeq / 1_000_000, false},
	} {
		if got := lease.SeqWindowOK(c.seq, c.exp); got != c.ok {
			t.Errorf("SeqWindowOK(%d, %d) = %v", c.seq, c.exp, got)
		}
	}
}

func TestSeqTable(t *testing.T) {
	got, err := lease.SeqTable("sinetd-listen-v1\nn=0\n", 42)
	if err != nil || got != "sinetd-listen-v2\nseq=42\nn=0\n" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := lease.SeqTable("sinetd-listen-v2\nseq=1\nn=0\n", 2); code(err) != "bad_table" {
		t.Fatal(err)
	}
	if _, err := lease.SeqTable("sinetd-listen-v1\nn=0\n", 0); code(err) != "bad_seq" {
		t.Fatal(err)
	}
	if _, err := lease.SeqTable("sinetd-listen-v1\nn=0\n", lease.MaxSeq+1); code(err) != "bad_seq" {
		t.Fatal(err)
	}
}

// Batch B: the state file names the control key and host it belongs to,
// the mark and the v2 latch. Another key or host, the legacy nonce-only
// format, or an inconsistent mark loads nothing.
func TestStateMetadata(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	seq := now.Unix() * 1_000_000
	st := lease.State{Key: testKey, Host: testHost, Seq: seq, V2: true}
	n := lease.NewNonces()
	lines, err := n.Consume(nonceN(1), now.Unix()+100, now)
	if err != nil {
		t.Fatal(err)
	}
	body := lease.EncodeState(st, lines)
	want := fmt.Sprintf("sinetd-state/2\nkey=%s\nhost=%s\nseq=%d\nv2=1\n%s %d\n", testKey, testHost, seq, nonceN(1), now.Unix()+100)
	if string(body) != want {
		t.Fatalf("%q", body)
	}
	got, err := lease.NewNonces().LoadState(body, now, testKey, testHost)
	if err != nil || got != st {
		t.Fatalf("%+v %v", got, err)
	}
	other := strings.Repeat("b", 64)
	for name, c := range map[string]struct{ key, host, want string }{
		"other key":  {other, testHost, "lease_state_mismatch"},
		"other host": {testKey, "host-2", "lease_state_mismatch"},
		"host case":  {testKey, "Host-1", "lease_state_mismatch"},
	} {
		m := lease.NewNonces()
		if _, err := m.LoadState(body, now, c.key, c.host); code(err) != c.want {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := m.Consume(nonceN(1), now.Unix()+100, now); err != nil {
			t.Errorf("%s: a refused state loaded a nonce: %v", name, err)
		}
	}
	if _, err := lease.NewNonces().LoadState([]byte("sinetd-nonces/1\n"), now, testKey, testHost); code(err) != "lease_state_legacy" {
		t.Errorf("legacy: %v", err)
	}
	ceiling := (now.Unix() + int64((lease.MaxTTL + lease.Skew).Seconds())) * 1_000_000
	for name, text := range map[string]string{
		"latch without mark": "sinetd-state/2\nkey=" + testKey + "\nhost=" + testHost + "\nseq=0\nv2=1\n",
		"mark without latch": "sinetd-state/2\nkey=" + testKey + "\nhost=" + testHost + "\nseq=5\nv2=0\n",
		"ahead, no latch":    fmt.Sprintf("sinetd-state/2\nkey=%s\nhost=%s\nseq=%d\nv2=0\n", testKey, testHost, ceiling+1),
		"mark above max":     "sinetd-state/2\nkey=" + testKey + "\nhost=" + testHost + "\nseq=9007199254740992\nv2=1\n",
		"mark leading zero":  "sinetd-state/2\nkey=" + testKey + "\nhost=" + testHost + "\nseq=05\nv2=1\n",
		"latch 2":            "sinetd-state/2\nkey=" + testKey + "\nhost=" + testHost + "\nseq=5\nv2=2\n",
		"upper key":          "sinetd-state/2\nkey=" + strings.ToUpper(testKey) + "\nhost=" + testHost + "\nseq=0\nv2=0\n",
		"short key":          "sinetd-state/2\nkey=" + testKey[1:] + "\nhost=" + testHost + "\nseq=0\nv2=0\n",
		"empty host":         "sinetd-state/2\nkey=" + testKey + "\nhost=\nseq=0\nv2=0\n",
		"no host line":       "sinetd-state/2\nkey=" + testKey + "\nseq=0\nv2=0\n",
		"swapped lines":      "sinetd-state/2\nhost=" + testHost + "\nkey=" + testKey + "\nseq=0\nv2=0\n",
		"no latch line":      "sinetd-state/2\nkey=" + testKey + "\nhost=" + testHost + "\nseq=0\n",
	} {
		if _, err := lease.NewNonces().LoadState([]byte(text), now, testKey, testHost); code(err) != "lease_state_bad" {
			t.Errorf("%s: %v", name, err)
		}
	}
	at := fmt.Sprintf("sinetd-state/2\nkey=%s\nhost=%s\nseq=%d\nv2=1\n", testKey, testHost, ceiling)
	if _, err := lease.NewNonces().LoadState([]byte(at), now, testKey, testHost); err != nil {
		t.Errorf("mark at the ceiling: %v", err)
	}
}

// Recheck of batch B: a well-formed state whose mark or a nonce expiry is
// beyond the clock plus MaxTTL and Skew was written before the clock
// stepped back. It is lease_state_ahead, and the mark, the latch and every
// nonce are kept, not discarded: an ahead nonce is still replay, and is not
// pruned while the clock is behind it. Another key or host, or any
// malformation, still loads nothing.
func TestStateAhead(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	ceil := now.Unix() + int64((lease.MaxTTL + lease.Skew).Seconds())
	meta := func(seq int64, key string) string {
		v2 := 0
		if seq > 0 {
			v2 = 1
		}
		return fmt.Sprintf("sinetd-state/2\nkey=%s\nhost=%s\nseq=%d\nv2=%d\n", key, testHost, seq, v2)
	}
	nonces := fmt.Sprintf("%s %d\n%s %d\n%s %d\n", nonceN(1), now.Unix()+10, nonceN(2), ceil, nonceN(3), ceil+400)
	for name, c := range map[string]struct {
		body string
		seq  int64
	}{
		"mark ahead":  {meta((ceil+1)*1_000_000, testKey) + nonces, (ceil + 1) * 1_000_000},
		"nonce ahead": {meta(0, testKey) + nonces, 0},
	} {
		n := lease.NewNonces()
		st, err := n.LoadState([]byte(c.body), now, testKey, testHost)
		if code(err) != "lease_state_ahead" || st.Seq != c.seq || st.V2 != (c.seq > 0) || st.Key != testKey || st.Host != testHost {
			t.Errorf("%s: %+v %v", name, st, err)
			continue
		}
		// Still behind the ahead nonce: kept, and replay, through to the
		// time its lease could apply.
		for _, r := range []struct {
			i  int
			at int64
		}{{2, now.Unix() + 60}, {3, now.Unix() + 60}, {3, ceil + 400 - 300}, {3, ceil + 400 + 30}} {
			at := time.Unix(r.at, 0)
			if _, err := n.Consume(nonceN(r.i), at.Unix()+100, at); code(err) != "replay" {
				t.Errorf("%s: nonce %d at %d: %v", name, r.i, r.at, err)
			}
		}
	}
	// A mark ahead in a file for another key, or with any malformation, is
	// not kept.
	for name, body := range map[string]string{
		"other key":   meta((ceil+1)*1_000_000, strings.Repeat("b", 64)) + nonces,
		"bad line":    meta((ceil+1)*1_000_000, testKey) + nonces + "x\n",
		"ahead nonce": meta((ceil+1)*1_000_000, testKey) + nonceN(9) + " 0" + fmt.Sprint(ceil+5) + "\n",
	} {
		n := lease.NewNonces()
		st, err := n.LoadState([]byte(body), now, testKey, testHost)
		if err == nil || code(err) == "lease_state_ahead" || st != (lease.State{}) {
			t.Errorf("%s: %+v %v", name, st, err)
		}
		if _, err := n.Consume(nonceN(3), now.Unix()+100, now); err != nil {
			t.Errorf("%s: a refused state loaded a nonce: %v", name, err)
		}
	}
}

// Recheck of batch B: ahead nonces count toward NonceStateMax. A full set
// of them loads, a new nonce is lease_state_full while they are live, and
// there is room once the clock passes their expiry by Skew. One more than
// the cap is lease_state_bad.
func TestStateAheadCap(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	exp := now.Unix() + 1000
	var b strings.Builder
	b.WriteString(fmt.Sprintf("sinetd-state/2\nkey=%s\nhost=%s\nseq=%d\nv2=1\n", testKey, testHost, exp*1_000_000))
	for i := 0; i < lease.NonceStateMax; i++ {
		b.WriteString(fmt.Sprintf("%s %d\n", nonceN(i), exp))
	}
	n := lease.NewNonces()
	if _, err := n.LoadState([]byte(b.String()), now, testKey, testHost); code(err) != "lease_state_ahead" {
		t.Fatal(err)
	}
	if _, err := n.Consume(nonceN(lease.NonceStateMax), now.Unix()+100, now); code(err) != "lease_state_full" {
		t.Fatalf("past the cap with ahead nonces: %v", err)
	}
	at := time.Unix(exp, 0).Add(lease.Skew + time.Second)
	lines, err := n.Consume(nonceN(lease.NonceStateMax), at.Unix()+100, at)
	if err != nil || strings.Count(string(lines), "\n") != 1 {
		t.Fatalf("after they expired: %d lines, %v", strings.Count(string(lines), "\n"), err)
	}
	b.WriteString(fmt.Sprintf("%s %d\n", nonceN(lease.NonceStateMax), exp))
	if _, err := lease.NewNonces().LoadState([]byte(b.String()), now, testKey, testHost); code(err) != "lease_state_bad" {
		t.Fatalf("%d ahead entries: %v", lease.NonceStateMax+1, err)
	}
}
