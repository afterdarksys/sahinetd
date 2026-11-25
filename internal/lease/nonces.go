package lease

import (
	"bytes"
	"errors"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"
)

// Threats: a lease replayed after the daemon restarts. Every consumed
// nonce is kept with its lease's expiry, and the caller persists that set
// before the lease takes effect, so a restarted daemon can still refuse it.
// The state text is parsed strictly and is bounded: NonceStateMax live
// entries, each a 32-hex nonce and a decimal expiry. Entries whose lease
// can no longer be applied are pruned. This does not order leases (a stale
// but unexpired lease with a fresh nonce is batch B) and does not protect
// the file from a writer with the daemon's uid (batch P).

// NonceStateMax is the most unexpired nonces kept. A control plane that
// signs more than this many leases inside one lease lifetime (300 s, more
// than 13 a second) is refused with lease_state_full.
const NonceStateMax = 4096

const nonceStateHeader = "sinetd-nonces/1\n"

var nonceLineRe = regexp.MustCompile(`^[0-9a-f]{32} [1-9][0-9]{0,18}$`)

// MaxNonceState is the largest state text: the header and NonceStateMax
// lines of 32 + 1 + 19 + 1 bytes.
const MaxNonceState = int64(len(nonceStateHeader) + NonceStateMax*53)

// Nonces remembers consumed nonces: for NonceTTL after use, and until its
// lease's expiry for the persisted set.
type Nonces struct {
	mu   sync.Mutex
	seen map[string]time.Time
	exp  map[string]int64
}

// NewNonces returns an empty cache.
func NewNonces() *Nonces {
	return &Nonces{seen: map[string]time.Time{}, exp: map[string]int64{}}
}

// Remember returns replay if nonce was already consumed and not yet expired.
func (n *Nonces) Remember(nonce string, now time.Time) error {
	_, err := n.Consume(nonce, 0, now)
	return err
}

// Consume records nonce, from a lease expiring at expires (0 when the
// caller does not persist), and returns the state text to persist before
// the lease takes effect. A nonce already consumed is replay. A nonce that
// would make the persisted set exceed NonceStateMax is lease_state_full and
// is not consumed.
func (n *Nonces) Consume(nonce string, expires int64, now time.Time) ([]byte, error) {
	if n == nil {
		return nil, errors.New("replay")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.seen == nil {
		n.seen = map[string]time.Time{}
	}
	if n.exp == nil {
		n.exp = map[string]int64{}
	}
	cutoff := now.Add(-NonceTTL)
	for k, seen := range n.seen {
		if seen.Before(cutoff) {
			delete(n.seen, k)
		}
	}
	n.pruneLocked(now)
	if _, ok := n.seen[nonce]; ok {
		return nil, errors.New("replay")
	}
	if _, ok := n.exp[nonce]; ok {
		return nil, errors.New("replay")
	}
	if expires > 0 && len(n.exp) >= NonceStateMax {
		return nil, errors.New("lease_state_full")
	}
	n.seen[nonce] = now
	if expires > 0 {
		n.exp[nonce] = expires
	}
	return encodeNonceState(n.exp), nil
}

// pruneLocked drops persisted nonces whose lease expired more than Skew
// ago: the daemon refuses a lease at or past its expiry, and the margin
// covers a small backward clock step.
func (n *Nonces) pruneLocked(now time.Time) {
	floor := now.Unix() - int64(Skew.Seconds())
	for k, e := range n.exp {
		if e < floor {
			delete(n.exp, k)
		}
	}
}

// LoadState restores the persisted set from state text read at start. It
// is strict: a wrong header, a malformed or duplicate line, an empty line,
// a missing final newline, more than NonceStateMax entries or an expiry
// later than now plus MaxTTL and Skew (no lease could carry it) is
// lease_state_bad, and nothing is loaded.
func (n *Nonces) LoadState(body []byte, now time.Time) error {
	m, err := parseNonceState(body, now)
	if err != nil {
		return err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.exp == nil {
		n.exp = map[string]int64{}
	}
	for k, e := range m {
		n.exp[k] = e
	}
	n.pruneLocked(now)
	return nil
}

func parseNonceState(body []byte, now time.Time) (map[string]int64, error) {
	bad := errors.New("lease_state_bad")
	if int64(len(body)) > MaxNonceState || !bytes.HasPrefix(body, []byte(nonceStateHeader)) {
		return nil, bad
	}
	rest := body[len(nonceStateHeader):]
	m := map[string]int64{}
	if len(rest) == 0 {
		return m, nil
	}
	if rest[len(rest)-1] != '\n' {
		return nil, bad
	}
	ceiling := now.Unix() + int64(MaxTTL.Seconds()) + int64(Skew.Seconds())
	for _, line := range bytes.Split(rest[:len(rest)-1], []byte("\n")) {
		if !nonceLineRe.Match(line) || len(m) >= NonceStateMax {
			return nil, bad
		}
		nonce, expText, _ := bytes.Cut(line, []byte(" "))
		e, err := strconv.ParseInt(string(expText), 10, 64)
		if err != nil || e > ceiling {
			return nil, bad
		}
		if _, dup := m[string(nonce)]; dup {
			return nil, bad
		}
		m[string(nonce)] = e
	}
	return m, nil
}

func encodeNonceState(m map[string]int64) []byte {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b bytes.Buffer
	b.WriteString(nonceStateHeader)
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte(' ')
		b.WriteString(strconv.FormatInt(m[k], 10))
		b.WriteByte('\n')
	}
	return b.Bytes()
}
