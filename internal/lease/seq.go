package lease

import (
	"errors"
	"strconv"
	"strings"
)

// Threats: a signed table delivered out of order. An earlier-issued lease
// delivered after a later one would roll the table back (a revocation
// undone), and a stale same-table renewal would move the deadline. The
// control plane signs a per-host sequence inside the canonical table (v2),
// so the payload hash, and the receipt's table_sha256, cover it. The
// daemon keeps the highest applied sequence (the high-water mark) and
// refuses anything at or below it. The sequence is tied to the lease's own
// expiry (SeqWindowOK), so a sequence cannot be minted far ahead of its
// lease and burn the high-water mark. This file only parses; the order is
// enforced by the caller (serve.applyGrantLocked). It does not order v1
// tables, which carry no sequence.

// PayloadV2 is the first line of a v2 (sequenced) listen table, the
// payload name `sinetd version` lists.
const PayloadV2 = "sinetd-listen-v2"

const (
	// tablePrefixV2 starts a sequenced table: line 2 is seq=<n>, then the
	// v1 body (n=<count> and the rows) exactly as v1.
	tablePrefixV2 = PayloadV2 + "\n"
	// MaxSeq is the largest sequence: 2^53-1, the largest integer the
	// control plane's JavaScript represents exactly.
	MaxSeq = 9007199254740991
)

// SplitSeq returns the v1-equivalent table of a canonical payload, its
// sequence, and whether it is v2. A v1 payload is returned as it is with
// seq 0. A v2 payload ("sinetd-listen-v2\nseq=<n>\n" then the v1 body) is
// returned as "sinetd-listen-v1\n" plus that body. seq is decimal, 1
// through MaxSeq, without leading zeros or a sign; anything else after the
// v2 header is bad_seq. A payload with neither header is bad_table. The
// rows are not parsed here (Parse does that on the returned table).
func SplitSeq(payload string) (string, int64, bool, error) {
	if strings.HasPrefix(payload, tablePrefix) {
		return payload, 0, false, nil
	}
	if !strings.HasPrefix(payload, tablePrefixV2) {
		return "", 0, false, errors.New("bad_table")
	}
	rest := payload[len(tablePrefixV2):]
	line, body, ok := strings.Cut(rest, "\n")
	if !ok || !strings.HasPrefix(line, "seq=") {
		return "", 0, false, errors.New("bad_seq")
	}
	digits := line[len("seq="):]
	if len(digits) == 0 || len(digits) > 16 || digits[0] == '0' {
		return "", 0, false, errors.New("bad_seq")
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return "", 0, false, errors.New("bad_seq")
		}
	}
	seq, err := strconv.ParseInt(digits, 10, 64)
	if err != nil || seq < 1 || seq > MaxSeq {
		return "", 0, false, errors.New("bad_seq")
	}
	return tablePrefix + body, seq, true, nil
}

// SeqWindowOK reports whether seq lies in the window its lease's expiry
// allows: (expires - MaxTTL - Skew) * 1e6 <= seq <= expires * 1e6. The
// control plane's seq is its issue time in microseconds, raised to stay
// strictly increasing per host, and expires is that issue time plus a ttl
// of at most MaxTTL, so a correctly issued lease is inside. A seq above
// expires*1e6 would let one lease push the high-water mark past every
// later lease; a seq below the floor was not issued with this expiry.
func SeqWindowOK(seq, expires int64) bool {
	if expires <= 0 || seq < 1 || seq > MaxSeq {
		return false
	}
	low := (expires - int64(MaxTTL.Seconds()) - int64(Skew.Seconds())) * 1_000_000
	high := expires * 1_000_000
	return seq >= low && seq <= high
}

// SeqTable returns the v2 payload for a v1 table and seq: the v1 header
// replaced by "sinetd-listen-v2\nseq=<seq>\n". Tests and a future issuer
// use it; the daemon never builds a payload.
func SeqTable(v1 string, seq int64) (string, error) {
	if !strings.HasPrefix(v1, tablePrefix) {
		return "", errors.New("bad_table")
	}
	if seq < 1 || seq > MaxSeq {
		return "", errors.New("bad_seq")
	}
	return tablePrefixV2 + "seq=" + strconv.FormatInt(seq, 10) + "\n" + v1[len(tablePrefix):], nil
}
