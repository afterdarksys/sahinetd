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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"

	"github.com/afterdarksys/sinetd/internal/codes"
	"github.com/afterdarksys/sinetd/internal/config"
	"github.com/afterdarksys/sinetd/internal/serve"
)

// jsonUsage is the code of a refused command line.
const jsonUsage = "usage"

// ruleDoc says what each debug rule means; the agent guide quotes it.
var ruleDoc = map[string]string{
	ruleAllow:      "the first entry that holds the peer, named by `net` and its `index` in `allow`",
	ruleNoMatch:    "no entry holds the peer",
	ruleEmptyAllow: "the list is empty, which denies every peer",
	ruleBadPeer:    "the peer is not an IP address",
}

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

// valueFlags are the flags that take the next argument as their value.
var valueFlags = map[string]bool{"config": true, "pid": true, "service": true, "peer": true}

// wantJSON reports whether --json is given as a flag before a "--"
// terminator: -json, --json, or --json=<value> for any value
// strconv.ParseBool reads as true. An argument that is the value of
// another flag (--config --json names a file "--json") is not a request.
// It decides only how a usage error is reported.
func wantJSON(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return false
		}
		if len(a) < 2 || a[0] != '-' {
			continue
		}
		name, val, hasVal := strings.Cut(strings.TrimPrefix(a[1:], "-"), "=")
		switch {
		case name == "json":
			if !hasVal {
				return true
			}
			if b, err := strconv.ParseBool(val); err == nil && b {
				return true
			}
		case valueFlags[name] && !hasVal:
			i++
		}
	}
	return false
}

func usageJSON() usageResult {
	return usageResult{V: 1, Code: jsonUsage, Message: meaning(jsonUsage), Usage: usageText}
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

// setupJSON runs setup-dirs --print and reports its plan from the
// structured steps (serve.PlanDirs), not from its text. It never applies:
// --json needs --print.
func setupJSON(cfg string, f *config.File, err error) int {
	res := setupResult{V: 1, Config: cfg, Steps: []setupStep{}, Tmpfiles: []string{}}
	if err != nil {
		res.Code = serve.Code(err)
		res.Message = meaning(res.Code)
		_, res.Field = detail(err)
		writeJSON(res)
		return fail(err)
	}
	plan, err := serve.PlanDirs(f, false, io.Discard)
	for _, st := range plan.Steps {
		step := setupStep{Action: st.Action, Path: st.Path, Message: st.Message}
		if st.Action == "create" {
			step.Owner = strconv.Itoa(st.UID) + ":" + strconv.Itoa(st.GID)
			step.Mode = fmt.Sprintf("%04o", st.Mode)
		}
		res.Steps = append(res.Steps, step)
	}
	res.Tmpfiles = append(res.Tmpfiles, plan.Tmpfiles...)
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
