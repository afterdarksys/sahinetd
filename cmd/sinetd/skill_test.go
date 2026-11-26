package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/afterdarksys/sinetd/internal/codes"
	"github.com/afterdarksys/sinetd/internal/config"
	"github.com/afterdarksys/sinetd/internal/lease"
	"github.com/afterdarksys/sinetd/skills"
)

func exitCode(err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	if err != nil {
		return -1
	}
	return 0
}

// --skill prints the embedded guide byte for byte, reads nothing from the
// working directory, and refuses every other flag, command and argument.
func TestBinarySkill(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "sinetd")
	build := exec.Command("go", "build", "-o", bin, ".")
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		t.Fatal(err)
	}
	cwd := t.TempDir()
	if err := os.MkdirAll(filepath.Join(cwd, "skills", "sinetd"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cwd, "skills", "sinetd", "SKILL.md"), []byte("DECOY\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := writeConfig(t, localGit())
	run := func(args ...string) (string, string, int) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		var out, errb bytes.Buffer
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Dir = cwd
		cmd.Stdout, cmd.Stderr = &out, &errb
		code := exitCode(cmd.Run())
		if ctx.Err() != nil {
			t.Fatalf("%q did not finish: it ran something", args)
		}
		return out.String(), errb.String(), code
	}
	want, err := os.ReadFile(filepath.Join("..", "..", "skills", filepath.FromSlash(skills.Path)))
	if err != nil {
		t.Fatal(err)
	}
	if stdout, stderr, code := run("--skill"); code != 0 || stdout != string(want) || stderr != "" {
		t.Fatalf("--skill: %d %q, stdout equal: %v", code, stderr, stdout == string(want))
	}
	for _, args := range [][]string{
		{"--skill", "--skill"}, {"--skill", "SKILL.md"}, {"--skill", ""}, {"--skill", "../SKILL.md"}, {"--skill", "/etc/passwd"},
		{"--skill", "--list"}, {"--skill", "check"}, {"check", "--skill"}, {"--skill", "--config", cfg}, {"check", "--config", cfg, "--skill"},
		{"run", "--skill"}, {"run", "--config", cfg, "--skill"}, {"reload", "--skill"}, {"reset-state", "--skill"}, {"setup-dirs", "--skill"},
		{"debug", "--service", "git", "--peer", "127.0.0.1", "--config", cfg, "--skill"}, {"--skill", "-"}, {"--skill", "--bogus"},
	} {
		stdout, stderr, code := run(args...)
		if code != 2 || stdout != "" || !strings.Contains(stderr, "usage") || strings.Contains(stdout+stderr, "DECOY") {
			t.Errorf("%q: code %d stdout %q stderr %q", args, code, stdout, stderr)
		}
	}
	// With --json the refusal is the usage object, and only that.
	for _, args := range [][]string{{"--skill", "--json"}, {"--json", "--skill"}} {
		stdout, stderr, code := run(args...)
		if code != 2 || !strings.HasPrefix(stdout, `{"v":1,"ok":false,"code":"usage",`) || !strings.Contains(stderr, "usage") {
			t.Errorf("%q: code %d stdout %q stderr %q", args, code, stdout, stderr)
		}
	}
	if _, stderr, code := run("--bogus"); code != 2 || !strings.Contains(stderr, "sinetd --skill") {
		t.Fatalf("usage names --skill: %d %q", code, stderr)
	}
}

// configValues are the enumerated values the guide quotes for config
// fields; each is checked to be one the parser accepts for its field.
var configValues = map[string][2]string{
	"exec":     {"backend", ""},
	"proxy":    {"backend", ""},
	"local":    {"source", ""},
	"fleet":    {"source", ""},
	"loopback": {"bind", ""},
	"public":   {"bind", ""},
}

// extras are the other code spans the guide may use, each with what it is.
var extras = map[string]string{
	config.Schema:              "the config schema",
	"msg=stderr":               "the log record a child's stderr line becomes (serve/childlog.go)",
	"systemd-tmpfiles":         "the tool whose lines setup-dirs prints",
	"kernel.yama.ptrace_scope": "the sysctl the README requires",
	"sinetd":                   "the binary",
	"unix:":                    "the listen and metrics prefix of a Unix socket (config.parseListen, parseMetrics)",
}

var (
	codeSpan  = regexp.MustCompile("`([^`\n]+)`")
	ident     = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	quotedKey = regexp.MustCompile(`^"([a-z_]+)"`)
)

// jsonKeys are every key a --json object can carry.
func jsonKeys() map[string]bool {
	out := map[string]bool{}
	for _, v := range []any{usageResult{}, checkResult{}, debugResult{}, reloadResult{}, setupStep{}, setupResult{}, codesResult{}, versionResult{}, codes.Entry{}} {
		rt := reflect.TypeOf(v)
		for i := 0; i < rt.NumField(); i++ {
			name, _, _ := strings.Cut(rt.Field(i).Tag.Get("json"), ",")
			out[name] = true
		}
	}
	return out
}

// TestSkillHonest checks every command, flag, config field, code and JSON
// key the guide names against the binary and the schema, and runs every
// example command line against a temp config.
func TestSkillHonest(t *testing.T) {
	body, err := skills.Main()
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	flags := sourceFlags(t)
	fields := map[string]bool{}
	for _, f := range config.Fields() {
		fields[f] = true
	}
	keys := jsonKeys()
	vocab := map[string]string{}
	for _, e := range codes.Catalog {
		vocab[e.Code] = "code"
	}
	for _, o := range codes.Other {
		vocab[o.Token] = "word"
	}
	for f := range fields {
		vocab[f] = "config field"
	}
	for k := range keys {
		vocab[k] = "json key"
	}
	for _, v := range []string{ruleAllow, ruleNoMatch, ruleEmptyAllow, ruleBadPeer, "create", "ok", "refuse"} {
		vocab[v] = "json value"
	}
	for c := range commands {
		vocab[c] = "command"
	}
	for _, f := range features {
		vocab[f] = "feature"
	}
	for v := range configValues {
		vocab[v] = "config value"
	}
	for _, s := range []string{lease.PayloadV1, lease.PayloadV2, lease.StateFormat} {
		extras[s] = "a format name"
	}

	checkLine := func(where, line string) []string {
		t.Helper()
		// A shell redirection or pipe ends the command line.
		for _, op := range []string{" > ", " | "} {
			line, _, _ = strings.Cut(line, op)
		}
		words := strings.Fields(line)
		if words[0] == "sinetd" {
			words = words[1:]
		}
		if len(words) == 0 {
			t.Errorf("%s: empty command %q", where, line)
			return nil
		}
		if words[0] == "--skill" {
			if len(words) != 1 {
				t.Errorf("%s: %q: --skill takes nothing else", where, line)
			}
			return words
		}
		if _, ok := commands[words[0]]; !ok {
			t.Errorf("%s: %q: no command %s", where, line, words[0])
		}
		for _, w := range words[1:] {
			if strings.HasPrefix(w, "-") {
				name, _, _ := strings.Cut(strings.TrimLeft(w, "-"), "=")
				if !flags[name] {
					t.Errorf("%s: %q: no flag %s", where, line, w)
				}
			}
		}
		return words
	}
	checkSpan := func(s string) {
		t.Helper()
		first := strings.Fields(s)[0]
		_, isCmd := commands[first]
		switch {
		case first == "sinetd" && len(strings.Fields(s)) > 1, isCmd && strings.Contains(s, " "):
			checkLine("span", s)
		case strings.HasPrefix(s, "--"):
			name, _, _ := strings.Cut(strings.TrimLeft(s, "-"), "=")
			if !flags[name] {
				t.Errorf("span `%s`: no such flag", s)
			}
		case isCmd:
			// A command name alone.
		case strings.HasPrefix(s, "/"):
			// An absolute path on the host.
		case strings.HasPrefix(s, "skills/"):
			if _, err := os.Stat(filepath.Join("..", "..", s)); err != nil {
				t.Errorf("span `%s`: no such file in the checkout", s)
			}
		case strings.HasPrefix(s, `"`):
			m := quotedKey.FindStringSubmatch(s)
			if m == nil || !keys[m[1]] {
				t.Errorf("span `%s`: no such JSON key", s)
			}
		case strings.Contains(s, " = "):
			k, v, _ := strings.Cut(s, " = ")
			if !fields[k] {
				t.Errorf("span `%s`: no config field %s", s, k)
			}
			if uq, err := strconv.Unquote(v); err == nil {
				if cv, ok := configValues[uq]; !ok || cv[0] != k {
					t.Errorf("span `%s`: %q is not a listed value of %s", s, uq, k)
				}
			}
		case strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]"):
			if !fields[strings.Trim(s, "[]")] {
				t.Errorf("span `%s`: no such table", s)
			}
		case ident.MatchString(s):
			if _, ok := vocab[s]; !ok {
				t.Errorf("span `%s`: not a code, field, key, command or feature", s)
			}
		default:
			if _, ok := extras[s]; !ok {
				t.Errorf("span `%s`: unclassified; add it to extras with what it is, or drop it", s)
			}
		}
	}

	// The temp host the examples run against.
	dir, ids := caseDir(t)
	cfgBody := strings.Replace(localGit(), `allow = ["127.0.0.0/8"]`, `allow = ["10.8.0.0/24", "127.0.0.0/8"]`, 1)
	cfgBody = strings.Replace(cfgBody, "lab_exec_as_daemon = true\n", "lab_exec_as_daemon = true\nrun_as = \""+ids+"\"\npid_file = \""+filepath.Join(dir, "state", "sinetd.pid")+"\"\n", 1)
	cfgPath := filepath.Join(dir, "sinetd.toml")
	if err := os.WriteFile(cfgPath, []byte(cfgBody), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfgPath, 0o644); err != nil {
		t.Fatal(err)
	}

	printed := map[string]string{}
	ran, spans := 0, 0
	inFence, lang, mark, blockMark := false, "", "", ""
	listed := map[string]string{}
	for i, line := range strings.Split(text, "\n") {
		where := "line " + strconv.Itoa(i+1)
		if line == "<!-- read-only -->" || line == "<!-- state-changing -->" {
			mark = strings.TrimSuffix(strings.TrimPrefix(line, "<!-- "), " -->")
			continue
		}
		if strings.HasPrefix(line, "```") {
			if !inFence {
				blockMark, mark = mark, ""
				if strings.TrimPrefix(line, "```") == "sh" && blockMark == "" {
					t.Errorf("%s: an sh block must be marked read-only or state-changing", where)
				}
			}
			if inFence {
				inFence = false
			} else {
				inFence, lang = true, strings.TrimPrefix(line, "```")
				if lang != "sh" && lang != "json" {
					t.Errorf("%s: fence %q: only sh and json blocks are checked", where, lang)
				}
			}
			continue
		}
		if inFence {
			if strings.TrimSpace(line) == "" {
				continue
			}
			switch lang {
			case "sh":
				words := checkLine(where, line)
				if len(words) == 0 {
					continue
				}
				if readOnly(words) != (blockMark == "read-only") {
					t.Errorf("%s: %q is listed %s, but readOnly says %v", where, line, blockMark, readOnly(words))
				}
				listed[words[0]] = blockMark
				if words[0] == "run" {
					continue // listed, never run: it is the daemon
				}
				args := make([]string, len(words))
				for j, w := range words {
					args[j] = strings.ReplaceAll(w, defaultConfig, cfgPath)
				}
				code, out, errText := runCapture(t, args...)
				ran++
				if code == 2 {
					t.Errorf("%s: %q is a usage error: %q", where, line, errText)
				}
				if wantJSON(args) {
					checkObject(t, line, out, code)
					printed[args[0]] = strings.TrimSuffix(strings.ReplaceAll(out, cfgPath, defaultConfig), "\n")
				}
			case "json":
				var m map[string]any
				dec := json.NewDecoder(strings.NewReader(line))
				if err := dec.Decode(&m); err != nil || dec.More() {
					t.Errorf("%s: not one JSON object: %v", where, err)
					continue
				}
				var walk func(v any)
				walk = func(v any) {
					switch x := v.(type) {
					case map[string]any:
						for k, e := range x {
							if !keys[k] {
								t.Errorf("%s: no JSON key %q", where, k)
							}
							walk(e)
						}
					case []any:
						for _, e := range x {
							walk(e)
						}
					}
				}
				walk(m)
				if m["v"] != float64(1) {
					t.Errorf("%s: v is not 1", where)
				}
				if c, ok := m["code"].(string); ok {
					if e, found := codes.Lookup(c); !found || m["message"] != e.Meaning {
						t.Errorf("%s: code %q with a message that is not the catalog's", where, c)
					}
				}
			}
			continue
		}
		for _, m := range codeSpan.FindAllStringSubmatch(line, -1) {
			spans++
			checkSpan(m[1])
		}
	}
	if ran < 8 || spans < 60 {
		t.Fatalf("ran %d examples and checked %d spans; the parser is broken", ran, spans)
	}
	// The check and debug example objects are what the binary prints.
	for _, cmd := range []string{"check", "debug"} {
		if out := printed[cmd]; out == "" || !strings.Contains(text, "\n"+out+"\n") {
			t.Errorf("no JSON example line is what the %s example prints: %q", cmd, out)
		}
	}
	// Every command is listed, and every command that refuses --json is
	// listed as state-changing (and readOnly says so).
	for c := range commands {
		if _, ok := listed[c]; !ok {
			t.Errorf("command %s is in no marked list", c)
		}
	}
	if listed["--skill"] != "read-only" {
		t.Error("--skill is not in the read-only list")
	}
	probe := map[string][]string{"debug": {"--service", "git", "--peer", "127.0.0.1"}}
	for c := range commands {
		args := append([]string{c, "--json", "--config", cfgPath}, probe[c]...)
		if c == "codes" || c == "version" {
			args = []string{c, "--json"}
		}
		code, _, _ := runCapture(t, args...)
		if code == 2 && (readOnly([]string{c}) || listed[c] == "read-only") {
			t.Errorf("%s refuses --json but is listed read-only", c)
		}
	}
	// Codes are looked up and their fix proposed to the person, never
	// followed by the agent.
	if !strings.Contains(text, "propose its `fix` to the person") || strings.Contains(strings.ToLower(text), "follow its") {
		t.Error("the skill must say to propose a code's fix to the person, not follow it")
	}
	// The debug rules are described as the binary documents them.
	if !strings.Contains(text, "`decision` is `accept` or `deny`") {
		t.Error("decision values")
	}
	for r, doc := range ruleDoc {
		if !strings.Contains(text, "`"+r+"` ("+doc+")") {
			t.Errorf("rule %s is not described as %q", r, doc)
		}
	}
	// Each listed config value is one its field accepts.
	for v, fv := range configValues {
		if !strings.Contains(text, v) {
			continue
		}
		if !acceptsValue(t, fv[0], v) {
			t.Errorf("config value %q is not accepted for %s", v, fv[0])
		}
	}
}

// acceptsValue reports whether the parser accepts value for field.
func acceptsValue(t *testing.T, field, value string) bool {
	base := "version = \"sinetd/1\"\n\n[daemon]\nsource = \"local\"\nlab_exec_as_daemon = true\n\n[[service]]\nname = \"x\"\n"
	var body string
	switch field {
	case "source":
		body = "version = \"sinetd/1\"\n\n[daemon]\nsource = \"" + value + "\"\nhost_id = \"h\"\n"
		_, err := config.LoadDirs(writeConfig(t, body))
		return err == nil
	case "backend":
		if value == "exec" {
			body = base + "listen = \"tcp/127.0.0.1:1\"\nbackend = \"exec\"\ncommand = [\"/bin/sh\"]\n"
		} else {
			body = base + "listen = \"tcp/127.0.0.1:1\"\nbackend = \"proxy\"\nupstream = \"127.0.0.1:2\"\n"
		}
	case "bind":
		body = base + "bind = \"" + value + "\"\nport = 1\nproto = \"tcp\"\nbackend = \"proxy\"\nupstream = \"127.0.0.1:2\"\nallow = [\"10.0.0.0/8\"]\n"
		old := config.PrimaryIPv4
		config.PrimaryIPv4 = func() (net.IP, error) { return net.IPv4(192, 0, 2, 1), nil }
		defer func() { config.PrimaryIPv4 = old }()
	default:
		return false
	}
	if os.Geteuid() == 0 {
		body += "user = \"65534\"\ngroup = \"65534\"\n"
	}
	_, err := config.Parse([]byte(body), "/x.toml")
	return err == nil
}
