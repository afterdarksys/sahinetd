package lease_test

import (
	"strings"
	"testing"

	"github.com/afterdarksys/sinetd/internal/lease"
)

// Recheck of batch B, S2: every number in the table has the one spelling
// Canonical emits (digits only, no sign, no space, no leading zero except
// "0" itself), so Canonical(Parse(text)) == text and two spellings of the
// same rows cannot hash differently. uid=0 still parses (the daemon
// refuses it later as root_refused); uid=00 does not.
func TestParseCanonicalNumbers(t *testing.T) {
	base := "sinetd-listen-v1\nn=1\nname=x\nproto=tcp\nbind=loopback\nport=7000\nbackend=exec\nuid=1000\ngid=1000\nwait=0\ninstances=4\ncps=10/60\nidle=5\nstderr=socket\ntls=0\nproxy_protocol=off\ncert_sha256=-\nkey_sha256=-\nclient_ca_sha256=-\nargv=1\n/bin/true\nupstream=-\nallow=1\n10.0.0.0/8\n"
	for _, ok := range []string{base, strings.Replace(base, "uid=1000\ngid=1000", "uid=0\ngid=0", 1)} {
		rows, err := lease.Parse(ok)
		if err != nil {
			t.Fatalf("%q: %v", ok, err)
		}
		again, err := lease.Canonical(rows)
		if err != nil || again != ok {
			t.Fatalf("Canonical(Parse) %q %v, want %q", again, err, ok)
		}
	}
	for _, c := range []struct{ from, to, want string }{
		{"\nuid=1000\n", "\nuid=01000\n", "bad_id"},
		{"\nuid=1000\ngid=1000\n", "\nuid=00\ngid=1000\n", "bad_id"},
		{"\nuid=1000\n", "\nuid=+1000\n", "bad_id"},
		{"\nuid=1000\n", "\nuid= 1000\n", "bad_id"},
		{"\ngid=1000\n", "\ngid=01000\n", "bad_id"},
		{"\ngid=1000\n", "\ngid=00\n", "bad_id"},
		{"\nport=7000\n", "\nport=07000\n", "bad_port"},
		{"\nport=7000\n", "\nport=+7000\n", "bad_port"},
		{"\nport=7000\n", "\nport=7000 \n", "bad_port"},
		{"\ninstances=4\n", "\ninstances=04\n", "bad_instances"},
		{"\ninstances=4\n", "\ninstances=+4\n", "bad_instances"},
		{"\ncps=10/60\n", "\ncps=010/60\n", "bad_cps"},
		{"\ncps=10/60\n", "\ncps=10/060\n", "bad_cps"},
		{"\ncps=10/60\n", "\ncps=+10/60\n", "bad_cps"},
		{"\nidle=5\n", "\nidle=05\n", "bad_idle"},
		{"\nidle=5\n", "\nidle=+5\n", "bad_idle"},
		{"\nargv=1\n", "\nargv=01\n", "bad_argv"},
		{"\nargv=1\n", "\nargv=+1\n", "bad_argv"},
		{"\nallow=1\n", "\nallow=01\n", "bad_table"},
		{"\nallow=1\n", "\nallow=+1\n", "bad_table"},
		{"\nn=1\n", "\nn=01\n", "bad_table"},
		{"\nn=1\n", "\nn=+1\n", "bad_table"},
		{"\nwait=0\n", "\nwait=00\n", "bad_table"},
		{"\ntls=0\n", "\ntls=+0\n", "bad_table"},
	} {
		text := strings.Replace(base, c.from, c.to, 1)
		if text == base {
			t.Fatalf("%q not in the base table", c.from)
		}
		if _, err := lease.Parse(text); code(err) != c.want {
			t.Errorf("%q: %v, want %s", strings.TrimSpace(c.to), err, c.want)
		}
	}
	// "0" alone is the canonical zero where zero is allowed.
	for _, c := range []struct{ from, to string }{
		{"\nallow=1\n10.0.0.0/8\n", "\nallow=0\n"},
	} {
		if _, err := lease.Parse(strings.Replace(base, c.from, c.to, 1)); err != nil {
			t.Errorf("%q: %v", strings.TrimSpace(c.to), err)
		}
	}
	if _, err := lease.Parse("sinetd-listen-v1\nn=0\n"); err != nil {
		t.Errorf("n=0: %v", err)
	}
	if _, err := lease.Parse("sinetd-listen-v1\nn=00\n"); code(err) != "bad_table" {
		t.Errorf("n=00: %v", err)
	}
}
