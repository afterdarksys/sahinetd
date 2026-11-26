package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var flagDef = regexp.MustCompile(`fs\.(?:String|Bool|Int|Duration)\("([a-z][a-z0-9-]*)"`)

// sourceFlags returns every flag the binary defines: each FlagSet flag in
// this package's source, and --skill, which owns the command line.
func sourceFlags(t *testing.T) map[string]bool {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{"skill": true}
	for _, p := range files {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range flagDef.FindAllStringSubmatch(string(b), -1) {
			out[m[1]] = true
		}
	}
	for _, must := range []string{"config", "pid", "service", "peer", "print", "json"} {
		if !out[must] {
			t.Fatalf("flag scan found no --%s: %v", must, out)
		}
	}
	return out
}
