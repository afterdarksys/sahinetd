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

// Threats: a lease replayed after the daemon restarts, and a lease applied
// out of order after it restarts. Every consumed nonce is kept with its
// lease's expiry, and the caller persists that set, the sequence
// high-water mark and the v2 latch together, in one file, before the lease
// takes effect, so a restarted daemon can still refuse a replay or a stale
// lease. The state text is parsed strictly and is bounded: a fixed header
// naming the control key and host it belongs to, then NonceStateMax live
// entries, each a 32-hex nonce and a decimal expiry. Entries whose lease
// can no longer be applied are pruned. A file for another control key or
// host loads nothing (the daemon is then cold). This does not protect the
// file from a writer with the daemon's uid (batch P keeps every child off
// that uid).

// NonceStateMax is the most unexpired nonces kept. A control plane that
// signs more than this many leases inside one lease lifetime (300 s, more
// than 13 a second) is refused with lease_state_full.
const NonceStateMax = 4096

// stateHeader starts the state file. The older nonce-only format
// (sinetd-nonces/1) carries no high-water mark, so it is not migrated: it
// is lease_state_legacy and the daemon starts cold, which refuses every
// lease an earlier instance could have applied.
const (
	// StateFormat is the state file's format, which `sinetd version` lists.
	StateFormat       = "sinetd-state/2"
	stateHeader       = StateFormat + "\n"
	legacyStateHeader = "sinetd-nonces/1\n"
)

var (
	nonceLineRe = regexp.MustCompile(`^[0-9a-f]{32} [1-9][0-9]{0,18}$`)
	stateKeyRe  = regexp.MustCompile(`^key=[0-9a-f]{64}$`)
	stateSeqRe  = regexp.MustCompile(`^seq=(0|[1-9][0-9]{0,15})$`)
)

// maxStateHost is the longest host line value: config's host_id is at most
// 128 runes of up to 4 bytes.
const maxStateHost = 512

// MaxNonceState is the largest state text: the header lines and
// NonceStateMax lines of 32 + 1 + 19 + 1 bytes.
const MaxNonceState = int64(len(stateHeader)+len("key=")+64+1+len("host=")+maxStateHost+1+len("seq=")+16+1+len("v2=1\n")) + NonceStateMax*53

// State is the metadata line block of the state file: the control key's
// fingerprint (hex SHA-256 of the raw key) and host it belongs to, the
// highest sequence applied (0: none), and whether any v2 lease has
// applied (once set, a v1 lease is stale).
type State struct {
	Key  string
	Host string
	Seq  int64
	V2   bool
}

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
// caller does not persist), and returns the nonce lines to persist, with
// EncodeState, before the lease takes effect. A nonce already consumed is replay. A nonce that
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
	return encodeNonceLines(n.exp), nil
}

// pruneLocked drops persisted nonces whose lease expired more than Skew
// ago: the daemon refuses a lease at or past its expiry, and the margin
// covers a small backward clock step. An expiry ahead of the clock, even
// one loaded after a larger step back (lease_state_ahead), is live: its
// lease applies once the clock reaches expiry minus MaxTTL, so it is kept
// until it expires and counts toward NonceStateMax meanwhile.
func (n *Nonces) pruneLocked(now time.Time) {
	floor := now.Unix() - int64(Skew.Seconds())
	for k, e := range n.exp {
		if e < floor {
			delete(n.exp, k)
		}
	}
}

// LoadState restores the persisted set from state text read at start, if
// the text belongs to key (the control key's fingerprint) and host, and
// returns its metadata. It is strict: a wrong header, a malformed,
// missing or duplicate line, an empty line, a missing final newline, more
// than NonceStateMax entries, or a sequence without the v2 latch (or the
// latch without one) is lease_state_bad; the older nonce-only format is
// lease_state_legacy; another key or host is lease_state_mismatch. In each
// case nothing is loaded.
//
// A well-formed file whose sequence or any expiry is later than now plus
// MaxTTL and Skew (no lease this clock accepts could carry it) was written
// before the daemon's clock stepped back. It is lease_state_ahead, and,
// unlike the others, the state is returned and every nonce is loaded: the
// mark comes from the control plane's clock and is the protection left
// when the cold rule's no-step-back assumption is broken. The caller goes
// cold and keeps them.
func (n *Nonces) LoadState(body []byte, now time.Time, key, host string) (State, error) {
	st, m, ahead, err := parseState(body, now)
	if err != nil {
		return State{}, err
	}
	if st.Key != key || st.Host != host {
		return State{}, errors.New("lease_state_mismatch")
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
	if ahead {
		return st, errors.New("lease_state_ahead")
	}
	return st, nil
}

func parseState(body []byte, now time.Time) (State, map[string]int64, bool, error) {
	bad := errors.New("lease_state_bad")
	if int64(len(body)) > MaxNonceState {
		return State{}, nil, false, bad
	}
	if bytes.HasPrefix(body, []byte(legacyStateHeader)) {
		return State{}, nil, false, errors.New("lease_state_legacy")
	}
	if !bytes.HasPrefix(body, []byte(stateHeader)) || body[len(body)-1] != '\n' {
		return State{}, nil, false, bad
	}
	lines := bytes.Split(body[len(stateHeader):len(body)-1], []byte("\n"))
	if len(lines) < 4 {
		return State{}, nil, false, bad
	}
	ceiling := now.Unix() + int64(MaxTTL.Seconds()) + int64(Skew.Seconds())
	ahead := false
	var st State
	if !stateKeyRe.Match(lines[0]) {
		return State{}, nil, false, bad
	}
	st.Key = string(lines[0][len("key="):])
	host, ok := bytes.CutPrefix(lines[1], []byte("host="))
	if !ok || len(host) == 0 || len(host) > maxStateHost {
		return State{}, nil, false, bad
	}
	st.Host = string(host)
	if !stateSeqRe.Match(lines[2]) {
		return State{}, nil, false, bad
	}
	seq, err := strconv.ParseInt(string(lines[2][len("seq="):]), 10, 64)
	if err != nil || seq > MaxSeq {
		return State{}, nil, false, bad
	}
	if seq > ceiling*1_000_000 {
		ahead = true
	}
	st.Seq = seq
	switch string(lines[3]) {
	case "v2=0":
	case "v2=1":
		st.V2 = true
	default:
		return State{}, nil, false, bad
	}
	if st.V2 != (st.Seq > 0) {
		return State{}, nil, false, bad
	}
	m := map[string]int64{}
	if len(lines) == 4 {
		return st, m, ahead, nil
	}
	for _, line := range lines[4:] {
		if !nonceLineRe.Match(line) || len(m) >= NonceStateMax {
			return State{}, nil, false, bad
		}
		nonce, expText, _ := bytes.Cut(line, []byte(" "))
		e, err := strconv.ParseInt(string(expText), 10, 64)
		if err != nil {
			return State{}, nil, false, bad
		}
		if e > ceiling {
			ahead = true
		}
		if _, dup := m[string(nonce)]; dup {
			return State{}, nil, false, bad
		}
		m[string(nonce)] = e
	}
	return st, m, ahead, nil
}

// EncodeState is the state text for st and nonce lines from Consume.
func EncodeState(st State, nonceLines []byte) []byte {
	var b bytes.Buffer
	b.WriteString(stateHeader)
	b.WriteString("key=" + st.Key + "\n")
	b.WriteString("host=" + st.Host + "\n")
	b.WriteString("seq=" + strconv.FormatInt(st.Seq, 10) + "\n")
	if st.V2 {
		b.WriteString("v2=1\n")
	} else {
		b.WriteString("v2=0\n")
	}
	b.Write(nonceLines)
	return b.Bytes()
}

func encodeNonceLines(m map[string]int64) []byte {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b bytes.Buffer
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte(' ')
		b.WriteString(strconv.FormatInt(m[k], 10))
		b.WriteByte('\n')
	}
	return b.Bytes()
}
