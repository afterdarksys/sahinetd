package config_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/afterdarksys/sinetd/internal/config"
)

// LoadDirs (setup-dirs, as root) reads no key, certificate, control key or
// command: a file whose TLS key is unreadable and certificate missing,
// whose command does not exist, and a fleet file without its control key,
// all load, while Load refuses them. It is as strict as Load on the fields
// it uses.
func TestLoadDirs(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "unreadable.key")
	writeMode(t, key, []byte("x"), 0o000)
	cfg := func(name, body string) string {
		p := filepath.Join(dir, name)
		writeMode(t, p, []byte("version = \"sinetd/1\"\n\n[daemon]\n"+body), 0o644)
		return p
	}
	local := cfg("local.toml", "source = \"local\"\nrun_as = \"65532:65532\"\npid_file = \"/run/sinetd/sinetd.pid\"\n\n"+
		"[[service]]\nname = \"tls\"\nlisten = \"tcp/127.0.0.1:9443\"\nbackend = \"exec\"\ncommand = [\"/nonexistent/x\"]\nuser = \"70001\"\ngroup = \"70001\"\n"+
		"tls = true\ncert = \""+filepath.Join(dir, "missing.crt")+"\"\nkey = \""+key+"\"\nallow = [\"127.0.0.0/8\"]\n\n"+
		"[[service]]\nname = \"db\"\nlisten = \"tcp/127.0.0.1:5432\"\nbackend = \"proxy\"\nupstream = \"/run/sinetd/upstreams/db/db.sock\"\nallow = [\"127.0.0.0/8\"]\n")
	fleet := cfg("fleet.toml", "source = \"fleet\"\nhost_id = \"h\"\ncontrol_pub_file = \""+filepath.Join(dir, "missing.pub")+"\"\nrun_as = \"65532:65532\"\n")
	for _, p := range []string{local, fleet} {
		if _, err := config.Load(p); err == nil {
			t.Fatalf("Load accepted %s", p)
		}
		f, err := config.LoadDirs(p)
		if err != nil {
			t.Fatalf("LoadDirs %s: %v", p, err)
		}
		if !f.RunAs || f.RunUID != 65532 || f.UnixUpstream != strings.HasSuffix(p, "local.toml") {
			t.Errorf("%s: %+v", p, f)
		}
	}
	for body, want := range map[string]string{
		"source = \"local\"\nrun_as = \"65532:65532\"\nbogus = 1\n":                                                 "bad_config",
		"source = \"local\"\nrun_as = \"65532\"\n":                                                                  "bad_run_as",
		"source = \"nowhere\"\n":                                                                                    "bad_source",
		"source = \"local\"\npid_file = \"run/sinetd.pid\"\n":                                                       "bad_path",
		"source = \"local\"\nupstream_root = \"up\"\n":                                                              "bad_path",
		"source = \"local\"\n\n[[service]]\nname = \"p\"\nbackend = \"proxy\"\nupstream = \"/elsewhere/db.sock\"\n": "bad_upstream",
	} {
		p := cfg("bad.toml", body)
		if _, err := config.LoadDirs(p); code(err) != want || want == "" {
			t.Errorf("%q: %v, want %s", body, err, want)
		}
	}
}
