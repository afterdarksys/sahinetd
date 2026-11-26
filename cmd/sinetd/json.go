package main

// --json results for agents and scripts (docs/plans/2026-11-26-agent-ux-contract.md).
//
// Every object is one line on stdout: "v" 1, "ok", then on failure
// "code" and "message", then the command's fields, in the order of the
// struct fields below. Exit codes and stderr are the text form's.
//
// Threats: a result that leaks what it should not, or that an agent
// misreads. "message" is the catalog's fixed sentence for the code, never
// the error's text, which can quote the config file (a TOML parse error
// shows the line), name a key's path or carry an OS error. Detail comes
// only from structured fields (config.Detail, the parsed setup-dirs
// steps) and from the caller's own arguments. No key, certificate,
// token or file content is read into a result.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/afterdarksys/sinetd/internal/codes"
	"github.com/afterdarksys/sinetd/internal/config"
	"github.com/afterdarksys/sinetd/internal/serve"
)

// jsonUsage is the code of a refused command line.
const jsonUsage = "usage"

// The rules debug --json reports.
const (
	ruleAllow      = "allow"
	ruleNoMatch    = "no_match"
	ruleEmptyAllow = "empty_allow"
	ruleBadPeer    = "bad_peer"
)

type usageResult struct {
	V       int    `json:"v"`
	OK      bool   `json:"ok"`
	Code    string `json:"code"`
	Message string `json:"message"`
	Usage   string `json:"usage"`
}

type checkResult struct {
	V        int    `json:"v"`
	OK       bool   `json:"ok"`
	Code     string `json:"code,omitempty"`
	Message  string `json:"message,omitempty"`
	Config   string `json:"config"`
	Source   string `json:"source,omitempty"`
	Services *int   `json:"services,omitempty"`
	Service  string `json:"service,omitempty"`
	Field    string `json:"field,omitempty"`
}

type debugResult struct {
	V        int    `json:"v"`
	OK       bool   `json:"ok"`
	Code     string `json:"code,omitempty"`
	Message  string `json:"message,omitempty"`
	Config   string `json:"config"`
	Service  string `json:"service"`
	Field    string `json:"field,omitempty"`
	Peer     string `json:"peer,omitempty"`
	Decision string `json:"decision,omitempty"`
	Rule     string `json:"rule,omitempty"`
	Net      string `json:"net,omitempty"`
	Index    *int   `json:"index,omitempty"`
}

type reloadResult struct {
	V       int    `json:"v"`
	OK      bool   `json:"ok"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
	Config  string `json:"config,omitempty"`
	PIDFile string `json:"pid_file,omitempty"`
	Field   string `json:"field,omitempty"`
}

type setupStep struct {
	Action  string `json:"action"`
	Path    string `json:"path,omitempty"`
	Owner   string `json:"owner,omitempty"`
	Mode    string `json:"mode,omitempty"`
	Message string `json:"message,omitempty"`
}

type setupResult struct {
	V        int         `json:"v"`
	OK       bool        `json:"ok"`
	Code     string      `json:"code,omitempty"`
	Message  string      `json:"message,omitempty"`
	Config   string      `json:"config"`
	Field    string      `json:"field,omitempty"`
	Apply    bool        `json:"apply"`
	Steps    []setupStep `json:"steps"`
	Tmpfiles []string    `json:"tmpfiles"`
}

type codesResult struct {
	V     int           `json:"v"`
	OK    bool          `json:"ok"`
	Codes []codes.Entry `json:"codes"`
}

type versionResult struct {
	V             int      `json:"v"`
	OK            bool     `json:"ok"`
	Name          string   `json:"name"`
	Version       string   `json:"version"`
	Commit        string   `json:"commit"`
	Go            string   `json:"go"`
	ConfigSchemas []string `json:"config_schemas"`
	LeasePayloads []string `json:"lease_payloads"`
	StateFormats  []string `json:"state_formats"`
	Features      []string `json:"features"`
}

// writeJSON writes v as one line: no HTML escaping, a final newline.
func writeJSON(v any) {
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// wantJSON reports whether --json (in any spelling the flag package
// accepts as true) is on the command line before a "--" terminator. It
// decides only how a usage error is reported.
func wantJSON(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		name, val, hasVal := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(a, "-"), "-"), "=")
		if !strings.HasPrefix(a, "-") || name != "json" {
			continue
		}
		if !hasVal {
			return true
		}
		if b, err := strconv.ParseBool(val); err == nil && b {
			return true
		}
	}
	return false
}

func usageJSON() usageResult {
	return usageResult{V: 1, Code: jsonUsage, Message: meaning(jsonUsage), Usage: usageLine}
}

// meaning is the catalog's sentence for code.
func meaning(code string) string {
	e, _ := codes.Lookup(code)
	return e.Meaning
}

// detail returns the service and field the error is about, from the
// config.Detail wrappers in its chain (the outermost of each wins).
func detail(err error) (service, field string) {
	for e := err; e != nil; e = errors.Unwrap(e) {
		if d, ok := e.(*config.Detail); ok {
			if service == "" {
				service = d.Service
			}
			if field == "" {
				field = d.Field
			}
		}
	}
	return service, field
}

func checkJSON(cfg string, f *config.File, err error) int {
	res := checkResult{V: 1, Config: cfg}
	if err != nil {
		res.Code = serve.Code(err)
		res.Message = meaning(res.Code)
		res.Service, res.Field = detail(err)
		writeJSON(res)
		return fail(err)
	}
	n := len(f.Services)
	res.OK, res.Source, res.Services = true, f.Source, &n
	writeJSON(res)
	return 0
}

func debugJSON(cfg string, f *config.File, err error, name, peer string) int {
	res := debugResult{V: 1, Config: cfg, Service: name}
	var d string
	if err == nil {
		d, err = decide(f, name, peer)
	}
	if err != nil {
		res.Code = serve.Code(err)
		res.Message = meaning(res.Code)
		if svc, field := detail(err); svc != "" {
			res.Service, res.Field = svc, field
		} else {
			res.Field = field
		}
		writeJSON(res)
		return fail(err)
	}
	res.OK, res.Decision = true, d
	ip := net.ParseIP(peer)
	if ip != nil {
		res.Peer = ip.String()
	}
	svc := findService(f, name)
	switch {
	case ip == nil:
		res.Rule = ruleBadPeer
	case len(svc.Nets) == 0:
		res.Rule = ruleEmptyAllow
	default:
		res.Rule = ruleNoMatch
		for i, n := range svc.Nets {
			if n.Contains(ip) {
				idx := i
				res.Rule, res.Net, res.Index = ruleAllow, n.String(), &idx
				break
			}
		}
	}
	writeJSON(res)
	return 0
}

func reloadJSON(res reloadResult, err error) int {
	if err != nil {
		res.Code = serve.Code(err)
		res.Message = meaning(res.Code)
		_, res.Field = detail(err)
		writeJSON(res)
		return fail(err)
	}
	res.OK = true
	writeJSON(res)
	return 0
}

// setupJSON runs setup-dirs --print into a buffer and reports the steps
// and tmpfiles lines it wrote. It never applies: --json needs --print.
func setupJSON(cfg string, f *config.File, err error) int {
	res := setupResult{V: 1, Config: cfg, Steps: []setupStep{}, Tmpfiles: []string{}}
	if err != nil {
		res.Code = serve.Code(err)
		res.Message = meaning(res.Code)
		_, res.Field = detail(err)
		writeJSON(res)
		return fail(err)
	}
	var buf bytes.Buffer
	err = serve.SetupDirs(f, false, &buf)
	steps, tmpfiles, perr := parseSetup(buf.Bytes())
	if perr != nil {
		res.Code = serve.Code(perr)
		res.Message = meaning(res.Code)
		writeJSON(res)
		return fail(perr)
	}
	res.Steps, res.Tmpfiles = steps, tmpfiles
	if err != nil {
		res.Code = serve.Code(err)
		res.Message = meaning(res.Code)
		writeJSON(res)
		return setupFail(err)
	}
	res.OK = true
	writeJSON(res)
	return 0
}

// parseSetup reads the lines serve.SetupDirs writes: "create PATH U:G
// MODE", "ok PATH", "refuse MESSAGE", then a "# systemd-tmpfiles" header
// and "d ..." lines. Any other line is an error (backend), so the two
// forms cannot drift apart silently.
func parseSetup(b []byte) ([]setupStep, []string, error) {
	steps, tmpfiles := []setupStep{}, []string{}
	inTmpfiles := false
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := sc.Text()
		switch {
		case inTmpfiles && strings.HasPrefix(line, "d "):
			tmpfiles = append(tmpfiles, line)
		case !inTmpfiles && line == "# systemd-tmpfiles equivalent:":
			inTmpfiles = true
		case !inTmpfiles && strings.HasPrefix(line, "create "):
			rest := strings.TrimPrefix(line, "create ")
			i := strings.LastIndexByte(rest, ' ')
			j := -1
			if i > 0 {
				j = strings.LastIndexByte(rest[:i], ' ')
			}
			if j <= 0 {
				return nil, nil, fmt.Errorf("setup-dirs line %q", line)
			}
			steps = append(steps, setupStep{Action: "create", Path: rest[:j], Owner: rest[j+1 : i], Mode: rest[i+1:]})
		case !inTmpfiles && strings.HasPrefix(line, "ok "):
			steps = append(steps, setupStep{Action: "ok", Path: strings.TrimPrefix(line, "ok ")})
		case !inTmpfiles && strings.HasPrefix(line, "refuse "):
			steps = append(steps, setupStep{Action: "refuse", Message: strings.TrimPrefix(line, "refuse ")})
		default:
			return nil, nil, fmt.Errorf("setup-dirs line %q", line)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, nil, err
	}
	return steps, tmpfiles, nil
}
