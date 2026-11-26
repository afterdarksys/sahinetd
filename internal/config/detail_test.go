package config

import (
	"errors"
	"strings"
	"testing"
)

// Detail changes no error text: the code a caller prints is the same, and
// the service or field is there for --json.
func TestDetail(t *testing.T) {
	base := "version = \"sinetd/1\"\n\n[daemon]\nsource = \"local\"\nlab_exec_as_daemon = true\n\n"
	cases := []struct {
		body, text, service, field string
	}{
		{base + "[[service]]\nname = \"git\"\nlisten = \"tcp/127.0.0.1:9418\"\nbackend = \"proxy\"\nupstream = \"127.0.0.1:1\"\nallow = [\"nope\"]\n", "bad_allow", "git", ""},
		{base + "[[service]]\nname = \"BAD\"\nlisten = \"tcp/127.0.0.1:9418\"\nbackend = \"proxy\"\nupstream = \"127.0.0.1:1\"\n", "bad_name", "", ""},
		{"version = \"sinetd/1\"\n\n[daemon]\nsource = \"local\"\nnonce_file = \"rel\"\n", "bad_path: nonce_file", "", "nonce_file"},
		{"version = \"sinetd/1\"\n\n[daemon]\nsource = \"local\"\nnope = 1\n", "bad_config: unknown field daemon.nope", "", "daemon.nope"},
		{"version = \"sinetd/1\"\n\n[daemon]\nsource = \"local\"\n\"a b\" = 1\n", "bad_config: unknown field daemon.\"a b\"", "", ""},
		// 45 bytes of allowed words: over the 40-byte limit, so it is left out.
		{"version = \"sinetd/1\"\n\n[daemon]\nsource = \"local\"\nabcdefghijkl.abcdefghijkl.abcdefghijkl = 1\n", "bad_config: unknown field daemon.abcdefghijkl.abcdefghijkl.abcdefghijkl", "", ""},
		{base + "[[service]]\nname = \"t\"\nlisten = \"tcp/127.0.0.1:9443\"\nbackend = \"proxy\"\nupstream = \"127.0.0.1:1\"\ntls = true\ncert = \"rel.pem\"\nkey = \"/k\"\n", "bad_path: cert", "t", "cert"},
	}
	for _, c := range cases {
		_, err := Parse([]byte(c.body), "/x.toml")
		if err == nil || err.Error() != c.text {
			t.Fatalf("%q: %v, want %q", c.body, err, c.text)
		}
		var service, field string
		for e := err; e != nil; e = errors.Unwrap(e) {
			if d, ok := e.(*Detail); ok {
				if service == "" {
					service = d.Service
				}
				if field == "" {
					field = d.Field
				}
			}
		}
		if service != c.service || field != c.field {
			t.Errorf("%s: service %q field %q, want %q %q", c.text, service, field, c.service, c.field)
		}
	}
}

func TestFields(t *testing.T) {
	got := strings.Join(Fields(), " ")
	for _, f := range []string{"version", "daemon", "service", "defaults", "run_as", "require_seq", "lab_exec_as_daemon", "allow", "listen", "proxy_protocol", "setuid_to", "nonce_file"} {
		if !strings.Contains(" "+got+" ", " "+f+" ") {
			t.Errorf("Fields lacks %s: %s", f, got)
		}
	}
}
