package main

// sinetd codes and sinetd version: read-only discovery for agents and
// scripts. Neither reads a config or any other file.

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"text/tabwriter"

	"github.com/afterdarksys/sinetd/internal/codes"
	"github.com/afterdarksys/sinetd/internal/config"
	"github.com/afterdarksys/sinetd/internal/lease"
)

// version and commit may be set at build time with
// -ldflags "-X main.version=... -X main.commit=...".
var (
	version string
	commit  string
)

// features are the capabilities a caller may test for, sorted. Each is a
// command (with - as _), a flag, or a config field (a test checks).
var features = []string{
	"codes",
	"json",
	"lab_exec_as_daemon",
	"require_seq",
	"reset_state",
	"run_as",
	"setuid_to",
	"setup_dirs",
	"skill",
	"version",
}

func cmdCodes(args []string) int {
	fs := newSet("codes")
	asJSON := fs.Bool("json", false, "print one JSON object")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		usage()
		return 2
	}
	if *asJSON {
		writeJSON(codesResult{V: 1, OK: true, Codes: codes.Catalog})
		return 0
	}
	w := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "CODE\tMEANING\tFIX")
	for _, e := range codes.Catalog {
		fmt.Fprintf(w, "%s\t%s\t%s\n", e.Code, e.Meaning, e.Fix)
	}
	_ = w.Flush()
	return 0
}

func versionInfo() versionResult {
	v, c := version, commit
	if bi, ok := debug.ReadBuildInfo(); ok {
		if v == "" && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			v = bi.Main.Version
		}
		if c == "" {
			rev, dirty := "", false
			for _, s := range bi.Settings {
				switch s.Key {
				case "vcs.revision":
					rev = s.Value
				case "vcs.modified":
					dirty = s.Value == "true"
				}
			}
			if rev != "" && dirty {
				rev += "-dirty"
			}
			c = rev
		}
	}
	if v == "" {
		v = "devel"
	}
	if c == "" {
		c = "unknown"
	}
	return versionResult{
		V: 1, OK: true, Name: "sinetd", Version: v, Commit: c, Go: runtime.Version(),
		ConfigSchemas: []string{config.Schema},
		LeasePayloads: []string{lease.PayloadV1, lease.PayloadV2},
		StateFormats:  []string{lease.StateFormat},
		Features:      append([]string(nil), features...),
	}
}

func cmdVersion(args []string) int {
	fs := newSet("version")
	asJSON := fs.Bool("json", false, "print one JSON object")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		usage()
		return 2
	}
	info := versionInfo()
	if *asJSON {
		writeJSON(info)
		return 0
	}
	fmt.Fprintf(stdout, "sinetd %s (commit %s, %s)\n", info.Version, info.Commit, info.Go)
	return 0
}
