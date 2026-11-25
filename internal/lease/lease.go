// Package lease verifies a systemapi-lease-v1 listen grant.
//
// Threats: an unsigned or swapped listen table, a lease minted for another
// host or another action, an expired lease, a lease whose expiry is past the
// 300s cap, a nonce replayed inside the cache window, and a v2 (intent) lease
// presented to this v1 verifier. Verification rejects tampered, expired,
// oversized, wrong-key, wrong-host, wrong-action, and replayed input.
// The nonce cache is memory only and does not survive a restart (the TTL cap
// is 300s). A control public key that changes after the first pin is
// control_pubkey_changed. This package does not dial, bind, or spawn.
package lease

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
	"strconv"
	"sync"
	"time"
)

const (
	// Prefix is the systemapi-lease-v1 canonical text prefix.
	Prefix = "systemapi-lease-v1\n"
	// Action is the only action this daemon accepts. systemapi must add it
	// to ACTIONS and SESSION_ACTIONS before it will sign one. The payload
	// hash is SHA-256("listen\n" + canonical table), matching payloadFor
	// for channel actions.
	Action = "listen"
	// MaxTTL is the hard cap copied from the control plane.
	MaxTTL = 300 * time.Second
	// Skew is how far in the past an expiry may be and still verify.
	Skew = 30 * time.Second
	// NonceTTL is how long a consumed nonce is remembered.
	NonceTTL = 10 * time.Minute
	// MaxFrame is the grant frame body cap.
	MaxFrame = 64 * 1024
)

var (
	nonceHexRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hashHexRe  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Lease is the v1 envelope. IntentSHA must be empty; a v2 lease is malformed.
type Lease struct {
	V           int    `json:"v"`
	HostID      string `json:"host_id"`
	Action      string `json:"action"`
	ExpiresUnix int64  `json:"expires_unix"`
	NonceHex    string `json:"nonce_hex"`
	PayloadSHA  string `json:"payload_sha256"`
	IntentSHA   string `json:"intent_sha256,omitempty"`
	Signature   string `json:"signature"`
}

// CanonicalLease is the exact signed string.
func CanonicalLease(hostID, action string, expiresUnix int64, nonceHex, payloadSHA string) string {
	return Prefix + hostID + "\n" + action + "\n" + strconv.FormatInt(expiresUnix, 10) + "\n" + nonceHex + "\n" + payloadSHA + "\n"
}

// PayloadHash is SHA-256("listen\n" + canonicalTable), hex encoded.
func PayloadHash(canonicalTable string) string {
	sum := sha256.Sum256([]byte(Action + "\n" + canonicalTable))
	return hex.EncodeToString(sum[:])
}

// TableHash is SHA-256 of the canonical table alone. A renewal with the same
// hash extends the deadline and does not rebind.
func TableHash(canonicalTable string) [32]byte {
	return sha256.Sum256([]byte(canonicalTable))
}

// HashEqual compares two SHA-256 hex strings in constant time.
// A value that is not 64 lowercase hex digits does not match.
func HashEqual(a, b string) bool { return hashEqual(a, b) }

func hashEqual(a, b string) bool {
	if !hashHexRe.MatchString(a) || !hashHexRe.MatchString(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// Verify checks a v1 listen lease against canonicalTable. It does not record
// the nonce; the caller does that after every other check has succeeded.
// A v2 lease, or a v1 lease carrying intent_sha256, is malformed.
func Verify(pub ed25519.PublicKey, l *Lease, expectedHost, canonicalTable string, now time.Time) error {
	if l == nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("malformed")
	}
	if l.V != 1 || l.IntentSHA != "" {
		return errors.New("malformed")
	}
	if expectedHost == "" || subtle.ConstantTimeCompare([]byte(l.HostID), []byte(expectedHost)) != 1 {
		return errors.New("bad_host")
	}
	if l.Action != Action {
		return errors.New("bad_action")
	}
	if l.ExpiresUnix <= 0 {
		return errors.New("bad_expiry")
	}
	if !nonceHexRe.MatchString(l.NonceHex) {
		return errors.New("bad_nonce")
	}
	nowUnix := now.Unix()
	if l.ExpiresUnix < nowUnix-int64(Skew.Seconds()) {
		return errors.New("expired")
	}
	if l.ExpiresUnix > nowUnix+int64(MaxTTL.Seconds()) {
		return errors.New("expiry_too_far")
	}
	if len(canonicalTable) > MaxFrame {
		return errors.New("oversized")
	}
	if !hashEqual(PayloadHash(canonicalTable), l.PayloadSHA) {
		return errors.New("payload_mismatch")
	}
	sig, err := base64.StdEncoding.DecodeString(l.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("bad_signature")
	}
	msg := CanonicalLease(l.HostID, l.Action, l.ExpiresUnix, l.NonceHex, l.PayloadSHA)
	if !ed25519.Verify(pub, []byte(msg), sig) {
		return errors.New("bad_signature")
	}
	return nil
}

// Sign builds a v1 listen lease. nonceHex empty draws 16 bytes from crypto/rand.
// Tests and a future issuer use this; the daemon never signs a grant.
func Sign(priv ed25519.PrivateKey, hostID, canonicalTable string, expiresUnix int64, nonceHex string) (Lease, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return Lease{}, errors.New("bad_key")
	}
	if nonceHex == "" {
		var buf [16]byte
		if _, err := rand.Read(buf[:]); err != nil {
			return Lease{}, err
		}
		nonceHex = hex.EncodeToString(buf[:])
	}
	if !nonceHexRe.MatchString(nonceHex) {
		return Lease{}, errors.New("bad_nonce")
	}
	sum := PayloadHash(canonicalTable)
	msg := CanonicalLease(hostID, Action, expiresUnix, nonceHex, sum)
	sig := ed25519.Sign(priv, []byte(msg))
	return Lease{
		V:           1,
		HostID:      hostID,
		Action:      Action,
		ExpiresUnix: expiresUnix,
		NonceHex:    nonceHex,
		PayloadSHA:  sum,
		Signature:   base64.StdEncoding.EncodeToString(sig),
	}, nil
}

// Pin decodes a base64 raw 32-byte Ed25519 public key. A second call with a
// different key returns control_pubkey_changed. The fingerprint is the hex
// SHA-256 of the raw key; callers log that and not the key.
func Pin(existing ed25519.PublicKey, b64 string) (ed25519.PublicKey, string, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, "", errors.New("bad_control_pubkey")
	}
	if len(existing) == ed25519.PublicKeySize {
		if subtle.ConstantTimeCompare(existing, raw) != 1 {
			return nil, "", errors.New("control_pubkey_changed")
		}
		sum := sha256.Sum256(raw)
		return existing, hex.EncodeToString(sum[:]), nil
	}
	key := ed25519.PublicKey(append([]byte(nil), raw...))
	sum := sha256.Sum256(raw)
	return key, hex.EncodeToString(sum[:]), nil
}

// Nonces remembers consumed nonces for NonceTTL.
type Nonces struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

// NewNonces returns an empty cache.
func NewNonces() *Nonces {
	return &Nonces{seen: map[string]time.Time{}}
}

// Remember returns replay if nonce was already consumed and not yet expired.
func (n *Nonces) Remember(nonce string, now time.Time) error {
	if n == nil {
		return errors.New("replay")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.seen == nil {
		n.seen = map[string]time.Time{}
	}
	cutoff := now.Add(-NonceTTL)
	for k, seen := range n.seen {
		if seen.Before(cutoff) {
			delete(n.seen, k)
		}
	}
	if _, ok := n.seen[nonce]; ok {
		return errors.New("replay")
	}
	n.seen[nonce] = now
	return nil
}
