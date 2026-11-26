package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/afterdarksys/sinetd/internal/codes"
	"github.com/afterdarksys/sinetd/internal/config"
	"github.com/afterdarksys/sinetd/internal/lease"
	"github.com/afterdarksys/sinetd/internal/policy"
)

var update = flag.Bool("update", false, "rewrite testdata/json golden files")

// jsonCase is one --json command line, with the exit code it must have.
type jsonCase struct {
	name string
	args []string
	code int
}

// jsonCases builds every golden case under dir. ids is the run_as used for
// setup-dirs (the caller's ids, or 65532:65532 as root).
func jsonCases(t *testing.T, dir, ids string) []jsonCase {
	t.Helper()
	cfg := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	git := localGit()
	two := strings.Replace(git, `allow = ["127.0.0.0/8"]`, `allow = ["10.0.0.0/8", "127.0.0.0/8"]`, 1)
	empty := strings.Replace(git, `allow = ["127.0.0.0/8"]`, `allow = []`, 1)
	badAllow := strings.Replace(git, `allow = ["127.0.0.0/8"]`, `allow = ["nope"]`, 1)
	daemon := "version = \"sinetd/1\"\n\n[daemon]\nsource = \"local\"\n"
	st := filepath.Join(dir, "state")
	pidOne := filepath.Join(dir, "pid1")
	if err := os.WriteFile(pidOne, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(pidOne, 0o644); err != nil {
		t.Fatal(err)
	}
	c := cfg("git.toml", two)
	return []jsonCase{
		{"check_ok", []string{"check", "--config", c, "--json"}, 0},
		{"check_bad_allow", []string{"check", "--json", "--config", cfg("bad_allow.toml", badAllow)}, 1},
		{"check_bad_path", []string{"check", "--json", "--config", cfg("bad_path.toml", daemon+"nonce_file = \"rel\"\n")}, 1},
		{"check_unknown_field", []string{"check", "--json", "--config", cfg("unknown.toml", daemon+"nope = 1\n")}, 1},
		{"check_missing", []string{"check", "--json", "--config", filepath.Join(dir, "absent.toml")}, 1},
		{"debug_accept", []string{"debug", "--json", "--config", c, "--service", "git", "--peer", "127.0.0.9"}, 0},
		{"debug_no_match", []string{"debug", "--json", "--config", c, "--service", "git", "--peer", "192.0.2.1"}, 0},
		{"debug_bad_peer", []string{"debug", "--json", "--config", c, "--service", "git", "--peer", "nope"}, 0},
		{"debug_empty_allow", []string{"debug", "--json", "--config", cfg("empty.toml", empty), "--service", "git", "--peer", "127.0.0.1"}, 0},
		{"debug_bad_name", []string{"debug", "--json", "--config", c, "--service", "svn", "--peer", "127.0.0.1"}, 1},
		{"debug_bad_config", []string{"debug", "--json", "--config", cfg("bad_allow2.toml", badAllow), "--service", "git", "--peer", "127.0.0.1"}, 1},
		{"reload_no_pid", []string{"reload", "--json", "--config", c}, 1},
		{"reload_pid_one", []string{"reload", "--json", "--pid", pidOne}, 1},
		{"setup_print", []string{"setup-dirs", "--print", "--json", "--config", cfg("dirs.toml", daemon+"run_as = \""+ids+"\"\npid_file = \""+filepath.Join(st, "sinetd.pid")+"\"\n")}, 0},
		{"setup_run_as_required", []string{"setup-dirs", "--print", "--json", "--config", cfg("norunas.toml", daemon+"pid_file = \""+filepath.Join(st, "sinetd.pid")+"\"\n")}, 1},
		{"usage_setup_no_print", []string{"setup-dirs", "--json", "--config", c}, 2},
		{"usage_run", []string{"run", "--json", "--config", c}, 2},
		{"usage_reset_state", []string{"reset-state", "--json", "--config", c}, 2},
		{"usage_unknown_flag", []string{"check", "--json", "--nope"}, 2},
		{"usage_no_command", []string{"--json"}, 2},
		{"usage_extra", []string{"codes", "--json", "extra"}, 2},
	}
}

// normalise replaces what varies between runs and hosts.
func normalise(s, dir, ids string) string {
	s = strings.ReplaceAll(s, dir, "$DIR")
	s = strings.ReplaceAll(s, `"`+ids+`"`, `"$IDS"`)
	s = strings.ReplaceAll(s, " "+strings.Replace(ids, ":", " ", 1)+" -", " $IDS -")
	return s
}

func caseDir(t *testing.T) (string, string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ids := strconv.Itoa(os.Geteuid()) + ":" + strconv.Itoa(os.Getegid())
	if os.Geteuid() == 0 {
		ids = "65532:65532"
	}
	return dir, ids
}

// checkObject asserts the envelope: one line, one object, v 1 first, ok
// second, code exactly on failure, no ANSI.
func checkObject(t *testing.T, name, out string, code int) map[string]any {
	t.Helper()
	if !strings.HasSuffix(out, "\n") || strings.Count(out, "\n") != 1 || strings.Contains(out, "\x1b") {
		t.Fatalf("%s: not one plain line: %q", name, out)
	}
	if !strings.HasPrefix(out, `{"v":1,"ok":true,`) && !strings.HasPrefix(out, `{"v":1,"ok":false,"code":"`) {
		t.Fatalf("%s: envelope %q", name, out)
	}
	dec := json.NewDecoder(strings.NewReader(out))
	var m map[string]any
	if err := dec.Decode(&m); err != nil || dec.More() {
		t.Fatalf("%s: not one JSON object: %v %q", name, err, out)
	}
	ok := m["ok"] == true
	if _, has := m["code"]; has == ok || ok != (code == 0) {
		t.Fatalf("%s: ok %v, code %v, exit %d", name, m["ok"], m["code"], code)
	}
	if !ok {
		c, _ := m["code"].(string)
		e, found := codes.Lookup(c)
		if !found || m["message"] != e.Meaning {
			t.Fatalf("%s: code %q message %q not the catalog's", name, c, m["message"])
		}
		if (c == "usage") != (code == 2) {
			t.Fatalf("%s: code %q with exit %d", name, c, code)
		}
	}
	return m
}

// Every --json shape is pinned by a golden file; the text form of the
// same command line has the same exit code and the same stderr.
func TestJSONGolden(t *testing.T) {
	dir, ids := caseDir(t)
	for _, c := range jsonCases(t, dir, ids) {
		code, out, errText := runCapture(t, c.args...)
		if code != c.code {
			t.Fatalf("%s: exit %d, want %d (stdout %q stderr %q)", c.name, code, c.code, out, errText)
		}
		checkObject(t, c.name, out, code)
		got := normalise(out, dir, ids)
		path := filepath.Join("testdata", "json", c.name+".json")
		if *update {
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if got != string(want) {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, want)
		}
		// The text form: same exit code and stderr, and (for usage) no
		// stdout. A text-form usage error is a different line, so it is
		// compared as the JSON-less command line.
		var plain []string
		for _, a := range c.args {
			if a != "--json" {
				plain = append(plain, a)
			}
		}
		if c.code == 2 {
			if c.name == "usage_setup_no_print" || c.name == "usage_run" || c.name == "usage_reset_state" {
				continue // without --json these are not usage errors (run would serve)
			}
			pc, pout, perr := runCapture(t, plain...)
			if pc != 2 || pout != "" || perr != errText {
				t.Errorf("%s: text form %d %q %q, json stderr %q", c.name, pc, pout, perr, errText)
			}
			continue
		}
		pc, _, perr := runCapture(t, plain...)
		if pc != code || perr != errText {
			t.Errorf("%s: text form exit %d stderr %q, json form %d %q", c.name, pc, perr, code, errText)
		}
	}
}

func TestCodesJSON(t *testing.T) {
	code, out, errText := runCapture(t, "codes", "--json")
	if code != 0 || errText != "" {
		t.Fatalf("%d %q", code, errText)
	}
	checkObject(t, "codes", out, code)
	if !strings.HasPrefix(out, `{"v":1,"ok":true,"codes":[{"code":"argv_on_proxy","meaning":"`) {
		t.Fatalf("shape %q", out[:80])
	}
	dec := json.NewDecoder(strings.NewReader(out))
	dec.DisallowUnknownFields()
	var got codesResult
	if err := dec.Decode(&got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Codes, codes.Catalog) || got.V != 1 || !got.OK {
		t.Fatal("codes --json is not the catalog")
	}
	code, out, _ = runCapture(t, "codes")
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if code != 0 || len(lines) != len(codes.Catalog)+1 || !strings.HasPrefix(lines[0], "CODE ") {
		t.Fatalf("codes: %d, %d lines", code, len(lines))
	}
	for i, e := range codes.Catalog {
		if f := strings.Fields(lines[i+1]); len(f) == 0 || f[0] != e.Code || !strings.Contains(lines[i+1], e.Meaning) || !strings.HasSuffix(lines[i+1], e.Fix) {
			t.Errorf("codes line %d: %q", i+1, lines[i+1])
		}
	}
}

func TestVersion(t *testing.T) {
	code, out, errText := runCapture(t, "version", "--json")
	if code != 0 || errText != "" {
		t.Fatalf("%d %q", code, errText)
	}
	checkObject(t, "version", out, code)
	var got versionResult
	dec := json.NewDecoder(strings.NewReader(out))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.Name != "sinetd" || got.Version == "" || got.Commit == "" || got.Go != runtime.Version() {
		t.Fatalf("%+v", got)
	}
	// The lists are the constants the parsers use.
	if !reflect.DeepEqual(got.ConfigSchemas, []string{config.Schema}) ||
		!reflect.DeepEqual(got.LeasePayloads, []string{lease.PayloadV1, lease.PayloadV2}) ||
		!reflect.DeepEqual(got.StateFormats, []string{lease.StateFormat}) {
		t.Fatalf("lists %+v", got)
	}
	want := `{"v":1,"ok":true,"name":"sinetd","version":"$V","commit":"$C","go":"$GO","config_schemas":["sinetd/1"],"lease_payloads":["sinetd-listen-v1","sinetd-listen-v2"],"state_formats":["sinetd-state/2"],"features":["codes","json","lab_exec_as_daemon","require_seq","reset_state","run_as","setuid_to","setup_dirs","skill","version"]}` + "\n"
	norm := strings.Replace(strings.Replace(strings.Replace(out, `"version":"`+got.Version+`"`, `"version":"$V"`, 1), `"commit":"`+got.Commit+`"`, `"commit":"$C"`, 1), `"go":"`+got.Go+`"`, `"go":"$GO"`, 1)
	if norm != want {
		t.Fatalf("version --json\n got %s\nwant %s", norm, want)
	}
	// The parsers accept exactly these names.
	if _, err := config.Parse([]byte("version = \""+config.Schema+"\"\n\n[daemon]\nsource = \"local\"\n"), "/x"); err != nil {
		t.Fatal(err)
	}
	if _, _, v2, err := lease.SplitSeq(lease.PayloadV2 + "\nseq=1\nn=0\n"); err != nil || !v2 {
		t.Fatalf("v2 payload: %v %v", v2, err)
	}
	if _, _, v2, err := lease.SplitSeq(lease.PayloadV1 + "\nn=0\n"); err != nil || v2 {
		t.Fatalf("v1 payload: %v %v", v2, err)
	}
	if !strings.HasPrefix(string(lease.EncodeState(lease.State{}, nil)), lease.StateFormat+"\n") {
		t.Fatal("state format")
	}
	// Features are sorted, unique, and each a command, a flag or a field.
	fields := map[string]bool{}
	for _, f := range config.Fields() {
		fields[f] = true
	}
	flags := sourceFlags(t)
	for i, f := range features {
		if i > 0 && features[i-1] >= f {
			t.Errorf("features not sorted and unique at %s", f)
		}
		_, cmd := commands[strings.ReplaceAll(f, "_", "-")]
		if !cmd && !flags[f] && !fields[f] {
			t.Errorf("feature %s is not a command, flag or config field", f)
		}
	}
	code, out, _ = runCapture(t, "version")
	if code != 0 || out != "sinetd "+got.Version+" (commit "+got.Commit+", "+got.Go+")\n" {
		t.Fatalf("version: %d %q", code, out)
	}
}

// debug --json's rule agrees with the decision policy.Allow makes.
func TestDebugRuleAgrees(t *testing.T) {
	path := writeConfig(t, strings.Replace(localGit(), `allow = ["127.0.0.0/8"]`, `allow = ["127.0.0.0/8", "::1/128", "127.0.0.1/32"]`, 1))
	f, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, peer := range []string{"127.0.0.1", "127.255.0.1", "::1", "::ffff:127.0.0.1", "10.0.0.1", "", "x", "::2", "128.0.0.1"} {
		if peer == "" {
			continue
		}
		code, out, _ := runCapture(t, "debug", "--json", "--config", path, "--service", "git", "--peer", peer)
		var r debugResult
		if code != 0 || json.Unmarshal([]byte(out), &r) != nil {
			t.Fatalf("%s: %d %q", peer, code, out)
		}
		want := policy.Allow(net.ParseIP(peer), f.Services[0].Nets)
		if (r.Decision == "accept") != want || (r.Rule == ruleAllow) != want {
			t.Errorf("%s: %+v, policy %v", peer, r, want)
		}
		if r.Rule == ruleAllow && (r.Index == nil || f.Services[0].Nets[*r.Index].String() != r.Net) {
			t.Errorf("%s: index %v net %q", peer, r.Index, r.Net)
		}
	}
}

func TestWantJSON(t *testing.T) {
	yes := [][]string{{"--json"}, {"-json"}, {"check", "--json=true"}, {"x", "-json=1"}, {"a", "--json", "--", "b"}}
	no := [][]string{nil, {"json"}, {"--json=false"}, {"--json=x"}, {"--", "--json"}, {"--jsonx"}, {"---json"}}
	for _, a := range yes {
		if !wantJSON(a) {
			t.Errorf("%q: want JSON", a)
		}
	}
	for _, a := range no {
		if wantJSON(a) {
			t.Errorf("%q: want no JSON", a)
		}
	}
}

// parseSetup reads every line serve.SetupDirs writes and refuses others.
func TestParseSetup(t *testing.T) {
	in := "create /a b/c 0:0 0755\nok /x\nrefuse /y is a symlink\n# systemd-tmpfiles equivalent:\nd /x 0700 1 2 -\n"
	steps, tmp, err := parseSetup([]byte(in))
	if err != nil || len(steps) != 3 || steps[0] != (setupStep{Action: "create", Path: "/a b/c", Owner: "0:0", Mode: "0755"}) ||
		steps[1] != (setupStep{Action: "ok", Path: "/x"}) || steps[2] != (setupStep{Action: "refuse", Message: "/y is a symlink"}) ||
		len(tmp) != 1 || tmp[0] != "d /x 0700 1 2 -" {
		t.Fatalf("%+v %q %v", steps, tmp, err)
	}
	for _, bad := range []string{"nope\n", "create /a\n", "# systemd-tmpfiles equivalent:\nok /x\n", "d /x 0700 1 2 -\n"} {
		if _, _, err := parseSetup([]byte(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	var buf bytes.Buffer
	if _, _, err := parseSetup(buf.Bytes()); err != nil {
		t.Fatal(err)
	}
}
