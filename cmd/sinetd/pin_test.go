package main

import (
	"os"
	"strings"
	"testing"
)

// The non-JSON output of check and debug is pinned byte for byte, so the
// --json work cannot alter it: stdout, stderr and the exit code.
func TestTextOutputPinned(t *testing.T) {
	good := writeConfig(t, localGit())
	badAllow := writeConfig(t, strings.Replace(localGit(), `allow = ["127.0.0.0/8"]`, `allow = ["nope"]`, 1))
	unknown := writeConfig(t, localGit()+"nope = 1\n")
	missing := good + ".absent"
	cases := []struct {
		args         []string
		code         int
		stdout, errs string
	}{
		{[]string{"check", "--config", good}, 0, "", ""},
		{[]string{"check", "--config", badAllow}, 1, "", "bad_allow\n"},
		{[]string{"check", "--config", unknown}, 1, "", "bad_config\n"},
		{[]string{"check", "--config", missing}, 1, "", "config_missing\n"},
		{[]string{"debug", "--config", good, "--service", "git", "--peer", "127.0.0.1"}, 0, "accept\n", ""},
		{[]string{"debug", "--config", good, "--service", "git", "--peer", "10.1.1.1"}, 0, "deny\n", ""},
		{[]string{"debug", "--config", good, "--service", "git", "--peer", "nope"}, 0, "deny\n", ""},
		{[]string{"debug", "--config", good, "--service", "nope", "--peer", "127.0.0.1"}, 1, "", "bad_name\n"},
		{[]string{"debug", "--config", badAllow, "--service", "git", "--peer", "127.0.0.1"}, 1, "", "bad_allow\n"},
	}
	for _, c := range cases {
		code, out, errText := runCapture(t, c.args...)
		if code != c.code || out != c.stdout || errText != c.errs {
			t.Errorf("%v: code %d stdout %q stderr %q, want %d %q %q", c.args, code, out, errText, c.code, c.stdout, c.errs)
		}
	}
	// A usage error's first line is the one sinetd has always printed.
	for _, args := range [][]string{nil, {"check", "--nope"}, {"debug", "--config", good}} {
		code, out, errText := runCapture(t, args...)
		first, _, _ := strings.Cut(errText, "\n")
		if code != 2 || out != "" || first != "usage: sinetd check|run|reload|debug|setup-dirs|reset-state [--config path]" {
			t.Errorf("%v: code %d stdout %q stderr %q", args, code, out, errText)
		}
	}
	if _, err := os.Stat(missing); err == nil {
		t.Fatal("missing config exists")
	}
}
