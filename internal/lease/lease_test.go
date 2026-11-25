package lease_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"github.com/afterdarksys/sinetd/internal/lease"
)

func minRow(name string) lease.Row {
	return lease.Row{
		Name:          name,
		Proto:         "tcp",
		Bind:          "loopback",
		Port:          9,
		Backend:       "exec",
		UID:           -1,
		GID:           -1,
		Wait:          false,
		Instances:     1,
		Stderr:        "socket",
		ProxyProtocol: "off",
		Command:       []string{"/bin/cat"},
		Allow:         []string{"127.0.0.0/8"},
	}
}

func code(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	if i := strings.IndexByte(s, ':'); i >= 0 {
		s = s[:i]
	}
	return s
}

func TestOrderAndDuplicate(t *testing.T) {
	echo, err := lease.Canonical([]lease.Row{minRow("echo")})
	if err != nil {
		t.Fatal(err)
	}
	git, err := lease.Canonical([]lease.Row{minRow("git")})
	if err != nil {
		t.Fatal(err)
	}
	const prefix = "sinetd-listen-v1\nn=1\n"
	bodyEcho := strings.TrimPrefix(echo, prefix)
	bodyGit := strings.TrimPrefix(git, prefix)
	_, err = lease.Parse("sinetd-listen-v1\nn=2\n" + bodyGit + bodyEcho)
	if code(err) != "bad_order" {
		t.Fatal(err)
	}
	_, err = lease.Parse("sinetd-listen-v1\nn=2\n" + bodyEcho + bodyEcho)
	if code(err) != "duplicate_name" {
		t.Fatal(err)
	}
}

func TestVerifyBoundaries(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	table, err := lease.Canonical([]lease.Row{minRow("echo")})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0)
	nonce := strings.Repeat("a", 31) + "1"
	sign := func(exp int64) lease.Lease {
		t.Helper()
		l, err := lease.Sign(priv, "host-1", table, exp, nonce)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	if err := lease.Verify(pub, ptr(sign(now.Unix()-30)), "host-1", table, now); err != nil {
		t.Fatal(err)
	}
	if code(lease.Verify(pub, ptr(sign(now.Unix()-31)), "host-1", table, now)) != "expired" {
		t.Fatal("now-31")
	}
	if err := lease.Verify(pub, ptr(sign(now.Unix()+300)), "host-1", table, now); err != nil {
		t.Fatal(err)
	}
	if code(lease.Verify(pub, ptr(sign(now.Unix()+301)), "host-1", table, now)) != "expiry_too_far" {
		t.Fatal("now+301")
	}

	bad := sign(now.Unix() + 100)
	bad.V = 2
	if code(lease.Verify(pub, &bad, "host-1", table, now)) != "malformed" {
		t.Fatal("v2")
	}
	bad = sign(now.Unix() + 100)
	bad.IntentSHA = "abc"
	if code(lease.Verify(pub, &bad, "host-1", table, now)) != "malformed" {
		t.Fatal("intent")
	}
	bad = sign(now.Unix() + 100)
	bad.Action = "tcp:open"
	if code(lease.Verify(pub, &bad, "host-1", table, now)) != "bad_action" {
		t.Fatal(errText(lease.Verify(pub, &bad, "host-1", table, now)))
	}
	if code(lease.Verify(pub, ptr(sign(now.Unix()+100)), "host-2", table, now)) != "bad_host" {
		t.Fatal("host")
	}
	if code(lease.Verify(pub, ptr(sign(now.Unix()+100)), "host-1", table+"\n", now)) != "payload_mismatch" {
		t.Fatal("payload")
	}

	flipped := sign(now.Unix() + 100)
	raw, err := base64.StdEncoding.DecodeString(flipped.Signature)
	if err != nil {
		t.Fatal(err)
	}
	raw[0] ^= 0xff
	flipped.Signature = base64.StdEncoding.EncodeToString(raw)
	if code(lease.Verify(pub, &flipped, "host-1", table, now)) != "bad_signature" {
		t.Fatal("sig")
	}
}

func TestHashEqual(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	if !lease.HashEqual(sum, sum) {
		t.Fatal("equal")
	}
	if lease.HashEqual(strings.ToUpper(sum), sum) {
		t.Fatal("upper")
	}
}

func TestDecodeFrame(t *testing.T) {
	var zero [4]byte
	if _, _, err := lease.DecodeFrame(zero[:]); code(err) != "oversized" {
		t.Fatal(err)
	}
	var big [4]byte
	binary.BigEndian.PutUint32(big[:], uint32(lease.MaxFrame+1))
	if _, _, err := lease.DecodeFrame(big[:]); code(err) != "oversized" {
		t.Fatal(err)
	}
	var shortf [4]byte
	binary.BigEndian.PutUint32(shortf[:], 1)
	if _, _, err := lease.DecodeFrame(shortf[:]); code(err) != "malformed" {
		t.Fatal(err)
	}
}

func TestReplay(t *testing.T) {
	n := lease.NewNonces()
	now := time.Unix(1_700_000_000, 0)
	nonce := strings.Repeat("b", 32)
	if err := n.Remember(nonce, now); err != nil {
		t.Fatal(err)
	}
	if code(n.Remember(nonce, now)) != "replay" {
		t.Fatal("second")
	}
}

func ptr(l lease.Lease) *lease.Lease { return &l }

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
