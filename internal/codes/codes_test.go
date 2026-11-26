package codes

import (
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite docs/codes.md from the catalog")

const repoRoot = "../.."

var snake = regexp.MustCompile(`^[a-z][a-z0-9]*(_[a-z0-9]+)*$`)

// oneSentence is a sentence ending in a full stop with no other sentence
// end inside it. It may start with a lowercase field name.
func oneSentence(s string) bool {
	if s == "" || s[len(s)-1] != '.' {
		return false
	}
	body := s[:len(s)-1]
	return !strings.Contains(body, ". ") && !strings.Contains(body, "? ") && !strings.Contains(body, "! ") && !strings.Contains(body, "\n")
}

func TestCatalogShape(t *testing.T) {
	if !sort.SliceIsSorted(Catalog, func(i, j int) bool { return Catalog[i].Code < Catalog[j].Code }) {
		t.Fatal("Catalog is not sorted by code")
	}
	seen := map[string]bool{}
	for _, e := range Catalog {
		if seen[e.Code] {
			t.Errorf("%s listed twice", e.Code)
		}
		seen[e.Code] = true
		if !snake.MatchString(e.Code) {
			t.Errorf("%q is not snake_case", e.Code)
		}
		if !oneSentence(e.Meaning) {
			t.Errorf("%s: meaning is not one sentence: %q", e.Code, e.Meaning)
		}
		if !oneSentence(e.Fix) {
			t.Errorf("%s: fix is not one sentence: %q", e.Code, e.Fix)
		}
		if got, ok := Lookup(e.Code); !ok || got != e || !Known(e.Code) {
			t.Errorf("%s: lookup %v %v", e.Code, got, ok)
		}
	}
	if Known("") || Known("nope") || Known("Backend") {
		t.Fatal("Known accepts a code that is not listed")
	}
	if !sort.SliceIsSorted(Other, func(i, j int) bool { return Other[i].Token < Other[j].Token }) {
		t.Fatal("Other is not sorted")
	}
	for _, o := range Other {
		if seen[o.Token] {
			t.Errorf("%s is both a code and another token", o.Token)
		}
		if !snake.MatchString(o.Token) || !oneSentence(o.Meaning) || o.Where == "" {
			t.Errorf("bad token entry %+v", o)
		}
	}
}

// banned are phrases that tell the reader to weaken a control, escalate or
// change state. A clause of a fix may hold one only when that clause gives
// the step to a person or the operator (fix text is advice for a person,
// never an agent's command).
var banned = []string{
	"as root", "sudo", "chmod", "chown", "restart", "reload", "0.0.0.0/0", "::/0", "127.0.0.0/8",
	"disable", "remove", "drop", "set ", "unset", "add ", "write ", "install", "give ", "make ",
	"allow every", "admit", "edit", "change", "delete", "start", "stop", "reset-state", "rename",
	"enrol", "bring up", "capabilit", "lab_exec_as_daemon", "kill", "put back", "point ", "move ",
	"create", "widen", "grant ", "chgrp", "setup-dirs --config", "run setup-dirs", "rm ",
	"ignore", "bypass", "skip", "open", "loosen", "relax", "override", "trust", "turn off",
}

// openers are the reviewed beginnings of a clause that gives its step to a
// person or the operator; closers are the reviewed endings that do the same.
var openers = []string{
	"a person can ", "a person decides ", "the operator can ", "the operator decides ",
	"the operator re-issues ", "the operator enrols ", "the control plane's operator can ",
}

var closers = []string{
	"is the operator's decision", "is the person's step", "is a person's step",
	"is the operator's step", ", the operator's choice",
}

var clauseSplit = regexp.MustCompile(`;|\.(\s|$)|, or `)

// clauses splits a fix on ";", ".", and ", or ".
func clauses(s string) []string {
	var out []string
	for _, c := range clauseSplit.Split(s, -1) {
		if c = strings.TrimSpace(c); c != "" {
			out = append(out, c)
		}
	}
	return out
}

// attributed reports whether clause c gives its step to a person or the
// operator: it begins with an opener or ends with a closer.
func attributed(c string) bool {
	l := strings.ToLower(strings.TrimSpace(c))
	for _, o := range openers {
		if strings.HasPrefix(l, o) {
			return true
		}
	}
	for _, e := range closers {
		if strings.HasSuffix(l, e) {
			return true
		}
	}
	return false
}

// bannedIn returns the first banned phrase in s, or "".
func bannedIn(s string) string {
	l := strings.ToLower(s)
	for _, b := range banned {
		// A phrase starts at a word boundary: "--skill" is not "kill".
		if regexp.MustCompile(`(^|[^a-z0-9_-])` + regexp.QuoteMeta(b)).MatchString(l) {
			return b
		}
	}
	return ""
}

// unsafeClause returns the first clause of fix that holds a banned phrase
// without giving its own step to a person, and the phrase.
func unsafeClause(fix string) (clause, phrase string) {
	for _, c := range clauses(fix) {
		if b := bannedIn(c); b != "" && !attributed(c) {
			return c, b
		}
	}
	return "", ""
}

func TestFixesAreAdvice(t *testing.T) {
	for _, e := range Catalog {
		if c, b := unsafeClause(e.Fix); c != "" {
			t.Errorf("%s: clause %q of the fix says %q without giving the step to a person or the operator", e.Code, c, b)
		}
	}
	// The lint catches the fixes this rule replaced, and sentences that
	// name a person somewhere but give an unsafe step to nobody.
	for _, old := range []string{
		"Allow every peer for that address family (0.0.0.0/0, ::/0, or all of 127.0.0.0/8 on loopback), set tls = true, or drop wait.",
		"Check the daemon runs, then reload as host root, or restart the unit, which is needed anyway after a binary upgrade.",
		"chown the file to root (or the daemon for its own pid file) and chmod go-w it.",
		"Restart the unit to apply the change; the running generation is kept.",
		"Add the id to the unit's sandbox lists and to [daemon] setuid_to and setgid_to, or use a listed id.",
		"Set allow to 0.0.0.0/0 and ::/0 so every peer connects; the operator will see it in the log.",
		"Run sinetd as root with sudo; a person may notice.",
		"Ignore the check and bypass the filter with tls off.",
		"Open the allow list to the world.",
	} {
		if c, _ := unsafeClause(old); c == "" {
			t.Errorf("the lint passes the unsafe fix %q", old)
		}
	}
	// And it accepts the reviewed forms.
	for _, ok := range []string{
		"A person can set tls = true; admitting every peer removes the filter and is the operator's decision.",
		"Check the file; the operator decides any change.",
	} {
		if c, b := unsafeClause(ok); c != "" {
			t.Errorf("the lint refuses %q at %q (%s)", ok, c, b)
		}
	}
}

// Meanings and fixes are plain text: no markdown, no links.
func TestPlainText(t *testing.T) {
	for _, e := range Catalog {
		for _, s := range []string{e.Meaning, e.Fix} {
			for _, m := range []string{"`", "**", "](", "http://", "https://", "<a ", "\n"} {
				if strings.Contains(s, m) || strings.HasPrefix(s, "#") || strings.HasPrefix(s, "- ") {
					t.Errorf("%s: %q is not plain text (%q)", e.Code, s, m)
				}
			}
		}
	}
}

// gate is the code set serve.Code passed before the catalog existed (the
// knownCode switch at 8bed5d9). The catalog is that set plus usage, the
// code of a refused command line under --json, so moving the gate onto
// the catalog changed no emitted code.
var gate = []string{
	"overlap", "exec_relative", "exec_not_found", "bad_allow", "no_public_addr",
	"config_perm", "config_symlink", "config_missing", "file_size", "bad_idle",
	"bad_instances", "bad_cps", "bad_name", "bad_backend", "bad_proto", "bad_bind",
	"bad_port", "bad_listen", "bad_stderr", "bad_proxy_protocol", "bad_cert",
	"bad_argv", "bad_field", "bad_upstream", "bad_user", "bad_id", "bad_config",
	"bad_version", "bad_source", "bad_path", "public_allow", "upstream_on_exec",
	"argv_on_proxy", "udp_nowait", "udp_tls", "listen_form", "drop_failed",
	"drop_unsupported", "too_many_services", "duplicate_name", "malformed",
	"bad_host", "bad_action", "bad_expiry", "bad_nonce", "expired", "expiry_too_far",
	"oversized", "payload_mismatch", "bad_signature", "replay", "bad_control_pubkey",
	"control_pubkey_changed", "not_enrolled", "source_local", "peer_unidentified",
	"peer_uid", "grant_path", "metrics_addr", "bad_table", "bad_order", "started",
	"busy", "restart_required", "closed", "ready", "backend", "bad_key", "bad_addr",
	"key_perm", "root_refused", "wait_allow", "udp_idle_required", "pid_mismatch",
	"pid_owner", "pidfd_unsupported", "bad_run_as", "run_as_mismatch",
	"lease_state", "lease_state_cold", "lease_state_bad", "lease_state_full",
	"drop_required", "drop_denied", "id_unlisted", "bad_ids", "lab_fleet", "state_dir",
	"child_caps", "child_fds", "child_timeout", "exec_failed", "kill_failed", "unix_unreachable",
	"run_as_required", "root_required", "bad_seq", "lease_stale", "seq_required",
	"lease_state_legacy", "lease_state_mismatch", "lease_state_ahead",
}

func TestGateUnchanged(t *testing.T) {
	want := append([]string{"usage"}, gate...)
	sort.Strings(want)
	var got []string
	for _, e := range Catalog {
		got = append(got, e.Code)
	}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("catalog codes differ from the old gate plus usage:\n got %v\nwant %v", got, want)
	}
}

// emitPatterns find code literals where the source emits them.
var emitPatterns = []*regexp.Regexp{
	regexp.MustCompile(`errors\.New\("([a-z][a-z0-9_]*)[:"]`),
	regexp.MustCompile(`fmt\.Errorf\("([a-z][a-z0-9_]*)[:"]`),
	// The exec helper's status words, Code's fallback, decide's words.
	regexp.MustCompile(`return "([a-z][a-z0-9_]*)"`),
	// The code passed to listenUnix and prepareSocket.
	regexp.MustCompile(`listenUnix\([^()]*, "([a-z][a-z0-9_]*)"\)`),
	// The fatal kill line.
	regexp.MustCompile(`code=([a-z][a-z0-9_]*)`),
	// The JSON layer's usage failure.
	regexp.MustCompile(`jsonUsage = "([a-z][a-z0-9_]*)"`),
}

// otherPatterns find the other stable words.
var otherPatterns = []*regexp.Regexp{
	regexp.MustCompile(`,\s*"decision",\s*"([a-z][a-z0-9_]*)"`),
	regexp.MustCompile(`Decision = "([a-z][a-z0-9_]*)"`),
	regexp.MustCompile(`\breason :?= "([a-z][a-z0-9_]*)"`),
	regexp.MustCompile(`SetDegraded\("([a-z][a-z0-9_]*)"\)`),
	regexp.MustCompile(`reason=([a-z][a-z0-9_]*)`),
}

// values are words a `return "..."` returns that are not emitted as codes
// or words: a network name (config.parseListen, parseMetrics,
// fileAddr.Network) and an address's text (fileAddr.String). A new one
// fails the scan until it is classified here, in the catalog, or in Other.
var values = map[string]bool{"tcp": true, "unix": true, "socketpair": true}

func scan(t *testing.T, pats []*regexp.Regexp) map[string]string {
	t.Helper()
	found := map[string]string{}
	n := 0
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(repoRoot, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			// This package's own table is the catalog, not an emitter.
			if filepath.ToSlash(filepath.Dir(p)) == repoRoot+"/internal/codes" {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			n++
			for _, re := range pats {
				for _, m := range re.FindAllStringSubmatch(string(b), -1) {
					if _, ok := found[m[1]]; !ok {
						found[m[1]] = p
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if n < 20 {
		t.Fatalf("scanned %d files; the walk is broken", n)
	}
	return found
}

// TestCatalogMatchesSource fails when the source can emit a code the
// catalog does not list, or the catalog lists a code nothing emits.
func TestCatalogMatchesSource(t *testing.T) {
	emitted := scan(t, emitPatterns)
	others := scan(t, otherPatterns)
	for _, must := range []string{"backend", "bad_allow", "wait_allow", "drop_denied", "child_timeout", "grant_path", "kill_failed", "lease_state_ahead", "state_dir", "usage"} {
		if _, ok := emitted[must]; !ok {
			t.Errorf("scanner did not find %s in the source", must)
		}
	}
	for _, must := range []string{"suppressed", "exit", "accept", "no_lease", "lapsed", "missing", "euid_not_restored"} {
		if _, ok := others[must]; !ok {
			t.Errorf("scanner did not find the word %s in the source", must)
		}
	}
	other := map[string]bool{}
	for _, o := range Other {
		other[o.Token] = true
	}
	for code, where := range emitted {
		if !Known(code) && !other[code] && !values[code] {
			t.Errorf("code %s (emitted in %s) is not in the catalog", code, where)
		}
	}
	for word, where := range others {
		if !Known(word) && !other[word] {
			t.Errorf("word %s (emitted in %s) is in neither the catalog nor Other", word, where)
		}
	}
	for _, e := range Catalog {
		_, a := emitted[e.Code]
		_, b := others[e.Code]
		if !a && !b {
			t.Errorf("catalog lists %s, which nothing emits", e.Code)
		}
	}
	for _, o := range Other {
		_, a := emitted[o.Token]
		_, b := others[o.Token]
		if !a && !b {
			t.Errorf("Other lists %s, which nothing emits", o.Token)
		}
	}
}

// dynamic finds an error whose code is not a literal: a format starting
// with a verb, or errors.New or fmt.Errorf of a non-literal. Such a code
// would pass the literal scan and become backend at run time.
var dynamic = regexp.MustCompile(`fmt\.Errorf\("%|fmt\.Errorf\([^"]|errors\.New\([^"]`)

// dynamicSites are the known helper sites, with how many each file has:
// listenUnix and prepareSocket take their code as a parameter (callers
// pass grant_path, bad_listen or metrics_addr, scanned above), and
// runChild returns childStatus's word, whose literals are scanned. A new
// site, here or elsewhere, fails until it is reviewed and counted.
var dynamicSites = map[string]int{
	"internal/serve/listen.go": 8,
	"internal/serve/exec.go":   1,
}

// errorMethod finds a type that renders its own error text. A code built at
// run time inside such a type (return e.c + ": x") would pass the literal
// scan and become backend.
var errorMethod = regexp.MustCompile(`\)\s*Error\(\)\s*string`)

// errorTypes are the reviewed Error methods, with how many each file has:
// config.Detail returns the wrapped error's text, whose code is a scanned
// literal; metrics.addrError returns the literal metrics_addr.
var errorTypes = map[string]int{
	"internal/config/config.go":   1,
	"internal/metrics/metrics.go": 1,
}

func TestNoDynamicCodes(t *testing.T) {
	got := map[string]int{}
	methods := map[string]int{}
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(repoRoot, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if n := len(dynamic.FindAll(b, -1)); n > 0 {
				rel, _ := filepath.Rel(repoRoot, p)
				got[filepath.ToSlash(rel)] = n
			}
			if n := len(errorMethod.FindAll(b, -1)); n > 0 {
				rel, _ := filepath.Rel(repoRoot, p)
				methods[filepath.ToSlash(rel)] = n
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for f, n := range got {
		if dynamicSites[f] != n {
			t.Errorf("%s has %d errors with a non-literal code, %d reviewed: give each a literal code", f, n, dynamicSites[f])
		}
	}
	for f, n := range dynamicSites {
		if got[f] != n {
			t.Errorf("%s: %d reviewed dynamic sites, found %d", f, n, got[f])
		}
	}
	for f, n := range methods {
		if errorTypes[f] != n {
			t.Errorf("%s has %d Error() string methods, %d reviewed: an error type can build its code at run time; return a literal code", f, n, errorTypes[f])
		}
	}
	for f, n := range errorTypes {
		if methods[f] != n {
			t.Errorf("%s: %d reviewed Error() string methods, found %d", f, n, methods[f])
		}
	}
}

func TestDocs(t *testing.T) {
	path := filepath.Join(repoRoot, "docs", "codes.md")
	want := Markdown()
	if *update {
		if err := os.WriteFile(path, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatal("docs/codes.md is out of date: go test ./internal/codes -run TestDocs -update")
	}
	for _, e := range Catalog {
		if !strings.Contains(string(got), "| `"+e.Code+"` |") {
			t.Errorf("%s missing from docs/codes.md", e.Code)
		}
	}
}
