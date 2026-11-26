package lease

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Threats: a canonical listen table is untrusted until the lease signature
// verifies, and it is still untrusted as a program. The parser rejects
// unknown keys, duplicate keys, unsorted names, control bytes, oversized
// fields, argv on a proxy row, an upstream on an exec row, and a bind that
// is not loopback or public. It does not resolve addresses or open files.

// PayloadV1 is the first line of a v1 listen table, the payload name
// `sinetd version` lists.
const PayloadV1 = "sinetd-listen-v1"

const (
	tablePrefix = PayloadV1 + "\n"
	maxServices = 64
	maxArgv     = 32
	maxArg      = 256
	maxAllow    = 32
	maxName     = 63
)

// Row is one signed listen service. User and group are numeric; the signed
// blob does not carry names, so it does not depend on NSS. Bind is the
// keyword loopback or public, never a free-form address.
type Row struct {
	Name          string
	Proto         string
	Bind          string
	Port          int
	Backend       string
	UID           int // -1 unset
	GID           int // -1 unset
	Wait          bool
	Instances     int
	CPSN          int
	CPSPause      time.Duration
	Idle          time.Duration
	Stderr        string
	TLS           bool
	ProxyProtocol string
	CertSHA       string
	KeySHA        string
	ClientCASHA   string
	Command       []string
	Upstream      string
	Allow         []string
}

// Canonical encodes rows into the signed text. Names are sorted. The same
// rows always produce the same bytes.
func Canonical(rows []Row) (string, error) {
	if len(rows) > maxServices {
		return "", errors.New("too_many_services")
	}
	cp := append([]Row(nil), rows...)
	sort.Slice(cp, func(i, j int) bool { return cp[i].Name < cp[j].Name })
	var b strings.Builder
	b.WriteString(tablePrefix)
	fmt.Fprintf(&b, "n=%d\n", len(cp))
	prev := ""
	for i := range cp {
		if err := validateRow(&cp[i]); err != nil {
			return "", err
		}
		if cp[i].Name <= prev && prev != "" {
			return "", errors.New("duplicate_name")
		}
		// validateRow requires a non-empty name. Equal names are duplicates;
		// sort already grouped them, and a second copy of the same name fails
		// the <= check when prev is set. The first row has prev empty.
		if cp[i].Name == prev {
			return "", errors.New("duplicate_name")
		}
		prev = cp[i].Name
		writeRow(&b, &cp[i])
	}
	return b.String(), nil
}

func writeRow(b *strings.Builder, r *Row) {
	uid, gid := "-", "-"
	if r.UID >= 0 {
		uid = strconv.Itoa(r.UID)
	}
	if r.GID >= 0 {
		gid = strconv.Itoa(r.GID)
	}
	wait := "0"
	if r.Wait {
		wait = "1"
	}
	tls := "0"
	if r.TLS {
		tls = "1"
	}
	cps := "-"
	if r.CPSN > 0 {
		cps = strconv.Itoa(r.CPSN) + "/" + strconv.Itoa(int(r.CPSPause.Seconds()))
	}
	idle := "-"
	if r.Idle > 0 {
		idle = strconv.Itoa(int(r.Idle.Seconds()))
	}
	up := r.Upstream
	if up == "" {
		up = "-"
	}
	fmt.Fprintf(b, "name=%s\nproto=%s\nbind=%s\nport=%d\nbackend=%s\nuid=%s\ngid=%s\nwait=%s\ninstances=%d\ncps=%s\nidle=%s\nstderr=%s\ntls=%s\nproxy_protocol=%s\ncert_sha256=%s\nkey_sha256=%s\nclient_ca_sha256=%s\nargv=%d\n",
		r.Name, r.Proto, r.Bind, r.Port, r.Backend, uid, gid, wait, r.Instances, cps, idle, r.Stderr, tls, r.ProxyProtocol, dash(r.CertSHA), dash(r.KeySHA), dash(r.ClientCASHA), len(r.Command))
	for _, a := range r.Command {
		b.WriteString(a)
		b.WriteByte('\n')
	}
	fmt.Fprintf(b, "upstream=%s\nallow=%d\n", up, len(r.Allow))
	for _, c := range r.Allow {
		b.WriteString(c)
		b.WriteByte('\n')
	}
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// Parse decodes a canonical table. The text must be exactly what Canonical
// emits, including service order and the spelling of every number, so
// Canonical(Parse(text)) == text.
func Parse(text string) ([]Row, error) {
	if len(text) > MaxFrame {
		return nil, errors.New("oversized")
	}
	if !strings.HasPrefix(text, tablePrefix) {
		return nil, errors.New("bad_table")
	}
	lines := strings.Split(text, "\n")
	// Split leaves a trailing empty line because the text ends in \n.
	if len(lines) == 0 || lines[len(lines)-1] != "" {
		return nil, errors.New("bad_table")
	}
	lines = lines[:len(lines)-1]
	if len(lines) < 2 || lines[0] != PayloadV1 {
		return nil, errors.New("bad_table")
	}
	n, err := parseHeaderCount(lines[1], "n")
	if err != nil {
		return nil, err
	}
	if n > maxServices {
		return nil, errors.New("too_many_services")
	}
	rows := make([]Row, 0, n)
	rest := lines[2:]
	var prev string
	for i := 0; i < n; i++ {
		row, used, err := parseRow(rest)
		if err != nil {
			return nil, err
		}
		if prev != "" && row.Name == prev {
			return nil, errors.New("duplicate_name")
		}
		if prev != "" && row.Name < prev {
			return nil, errors.New("bad_order")
		}
		if err := validateRow(&row); err != nil {
			return nil, err
		}
		prev = row.Name
		rows = append(rows, row)
		rest = rest[used:]
	}
	if len(rest) != 0 {
		return nil, errors.New("bad_table")
	}
	return rows, nil
}

func parseHeaderCount(line, key string) (int, error) {
	v, err := valueLine(line, key)
	if err != nil {
		return 0, err
	}
	n, ok := number(v)
	if !ok {
		return 0, errors.New("bad_table")
	}
	return n, nil
}

func parseRow(lines []string) (Row, int, error) {
	need := []string{
		"name", "proto", "bind", "port", "backend", "uid", "gid", "wait",
		"instances", "cps", "idle", "stderr", "tls", "proxy_protocol",
		"cert_sha256", "key_sha256", "client_ca_sha256", "argv",
	}
	if len(lines) < len(need) {
		return Row{}, 0, errors.New("bad_table")
	}
	vals := make([]string, len(need))
	for i, key := range need {
		v, err := valueLine(lines[i], key)
		if err != nil {
			return Row{}, 0, err
		}
		vals[i] = v
	}
	used := len(need)
	argvN, ok := number(vals[17])
	if !ok || argvN > maxArgv {
		return Row{}, 0, errors.New("bad_argv")
	}
	if used+argvN > len(lines) {
		return Row{}, 0, errors.New("bad_table")
	}
	args := append([]string(nil), lines[used:used+argvN]...)
	used += argvN
	if used >= len(lines) {
		return Row{}, 0, errors.New("bad_table")
	}
	up, err := valueLine(lines[used], "upstream")
	if err != nil {
		return Row{}, 0, err
	}
	used++
	if used >= len(lines) {
		return Row{}, 0, errors.New("bad_table")
	}
	allowN, err := parseHeaderCount(lines[used], "allow")
	if err != nil {
		return Row{}, 0, err
	}
	used++
	if allowN > maxAllow || used+allowN > len(lines) {
		return Row{}, 0, errors.New("bad_allow")
	}
	allow := append([]string(nil), lines[used:used+allowN]...)
	used += allowN
	port, ok := number(vals[3])
	if !ok {
		return Row{}, 0, errors.New("bad_port")
	}
	uid, err := parseID(vals[5])
	if err != nil {
		return Row{}, 0, err
	}
	gid, err := parseID(vals[6])
	if err != nil {
		return Row{}, 0, err
	}
	wait, err := parseBit(vals[7])
	if err != nil {
		return Row{}, 0, err
	}
	inst, ok := number(vals[8])
	if !ok || inst < 1 || inst > 4096 {
		return Row{}, 0, errors.New("bad_instances")
	}
	cpsN, pause, err := parseCPSField(vals[9])
	if err != nil {
		return Row{}, 0, err
	}
	idle, err := parseIdleField(vals[10])
	if err != nil {
		return Row{}, 0, err
	}
	tls, err := parseBit(vals[12])
	if err != nil {
		return Row{}, 0, err
	}
	row := Row{
		Name: vals[0], Proto: vals[1], Bind: vals[2], Port: port, Backend: vals[4],
		UID: uid, GID: gid, Wait: wait, Instances: inst,
		CPSN: cpsN, CPSPause: pause, Idle: idle, Stderr: vals[11],
		TLS: tls, ProxyProtocol: vals[13],
		CertSHA: undash(vals[14]), KeySHA: undash(vals[15]), ClientCASHA: undash(vals[16]),
		Command: args, Upstream: undash(up), Allow: allow,
	}
	return row, used, nil
}

func valueLine(line, key string) (string, error) {
	prefix := key + "="
	if !strings.HasPrefix(line, prefix) {
		return "", errors.New("bad_table")
	}
	v := strings.TrimPrefix(line, prefix)
	if strings.Contains(line, "\x00") || strings.ContainsAny(v, "\r") {
		return "", errors.New("bad_table")
	}
	return v, nil
}

func undash(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

func parseID(s string) (int, error) {
	if s == "-" {
		return -1, nil
	}
	n, ok := number(s)
	if !ok || !ValidID(n) {
		return 0, errors.New("bad_id")
	}
	return n, nil
}

func parseBit(s string) (bool, error) {
	switch s {
	case "0":
		return false, nil
	case "1":
		return true, nil
	default:
		return false, errors.New("bad_table")
	}
}

func parseCPSField(s string) (int, time.Duration, error) {
	if s == "-" {
		return 0, 0, nil
	}
	a, b, ok := strings.Cut(s, "/")
	if !ok {
		return 0, 0, errors.New("bad_cps")
	}
	n, ok1 := number(a)
	p, ok2 := number(b)
	if !ok1 || !ok2 || n < 1 || n > 1_000_000 || p < 1 || p > 86400 {
		return 0, 0, errors.New("bad_cps")
	}
	return n, time.Duration(p) * time.Second, nil
}

func parseIdleField(s string) (time.Duration, error) {
	if s == "-" {
		return 0, nil
	}
	n, ok := number(s)
	if !ok || n < 1 || n > 86400 {
		return 0, errors.New("bad_idle")
	}
	return time.Duration(n) * time.Second, nil
}

// number parses a decimal in the one spelling Canonical emits: ASCII
// digits only (no sign, no space), no leading zero except "0" itself, at
// most 10 digits. Two spellings of one value would hash differently, so a
// renewal spelled the other way would rebind instead of extend.
func number(s string) (int, bool) {
	if !digits(s) || len(s) > 10 || len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	return n, err == nil
}

func digits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func validateRow(r *Row) error {
	if !nameOK(r.Name) {
		return errors.New("bad_name")
	}
	if r.Proto != "tcp" && r.Proto != "udp" {
		return errors.New("bad_proto")
	}
	if r.Bind != "loopback" && r.Bind != "public" {
		return errors.New("bad_bind")
	}
	if r.Port < 1 || r.Port > 65535 {
		return errors.New("bad_port")
	}
	if r.Backend != "exec" && r.Backend != "proxy" {
		return errors.New("bad_backend")
	}
	if r.Stderr != "socket" && r.Stderr != "log" {
		return errors.New("bad_stderr")
	}
	if r.ProxyProtocol != "off" && r.ProxyProtocol != "v2" {
		return errors.New("bad_proxy_protocol")
	}
	if r.Instances < 1 || r.Instances > 4096 {
		return errors.New("bad_instances")
	}
	if (r.UID != -1 && !ValidID(r.UID)) || (r.GID != -1 && !ValidID(r.GID)) {
		return errors.New("bad_id")
	}
	if (r.UID < 0) != (r.GID < 0) {
		return errors.New("bad_id")
	}
	if r.Proto == "udp" && !r.Wait {
		return errors.New("udp_nowait")
	}
	if r.Proto == "udp" && r.TLS {
		return errors.New("udp_tls")
	}
	if r.TLS {
		if !hashHexRe.MatchString(r.CertSHA) || !hashHexRe.MatchString(r.KeySHA) {
			return errors.New("bad_cert")
		}
		if r.ClientCASHA != "" && !hashHexRe.MatchString(r.ClientCASHA) {
			return errors.New("bad_cert")
		}
	} else if r.CertSHA != "" || r.KeySHA != "" || r.ClientCASHA != "" {
		return errors.New("bad_cert")
	}
	if r.ProxyProtocol == "v2" && r.Backend != "proxy" {
		return errors.New("bad_proxy_protocol")
	}
	switch r.Backend {
	case "exec":
		if r.Upstream != "" {
			return errors.New("upstream_on_exec")
		}
		if len(r.Command) == 0 || len(r.Command) > maxArgv {
			return errors.New("bad_argv")
		}
		for _, a := range r.Command {
			if err := fieldText(a, maxArg); err != nil {
				return err
			}
		}
		if !strings.HasPrefix(r.Command[0], "/") || strings.Contains(r.Command[0], "..") {
			return errors.New("exec_relative")
		}
	case "proxy":
		if len(r.Command) != 0 {
			return errors.New("argv_on_proxy")
		}
		if r.Upstream == "" {
			return errors.New("bad_upstream")
		}
		if err := fieldText(r.Upstream, maxArg); err != nil {
			return err
		}
	}
	if r.Bind == "public" && len(r.Allow) == 0 {
		return errors.New("public_allow")
	}
	if len(r.Allow) > maxAllow {
		return errors.New("bad_allow")
	}
	for _, c := range r.Allow {
		if err := fieldText(c, 128); err != nil {
			return errors.New("bad_allow")
		}
		if _, _, err := net.ParseCIDR(c); err != nil {
			return errors.New("bad_allow")
		}
	}
	return nil
}

func nameOK(s string) bool {
	if s == "" || len(s) > maxName || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for _, r := range s {
		if r != '-' && (r < 'a' || r > 'z') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

func fieldText(s string, max int) error {
	if s == "" || len(s) > max {
		return errors.New("bad_field")
	}
	for _, r := range s {
		if r == '\n' || r == '\r' || unicode.IsControl(r) {
			return errors.New("bad_field")
		}
	}
	return nil
}

// ValidID excludes the all-ones sentinel and IDs that truncate in Linux credentials.
func ValidID(n int) bool { return n >= 0 && uint64(n) < uint64(1<<32-1) }
