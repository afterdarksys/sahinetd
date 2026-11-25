package config_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/afterdarksys/sinetd/internal/config"
)

func code(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	if i := strings.IndexByte(s, ':'); i >= 0 {
		s = s[:i]
	}
	return s
}

func writeMode(t *testing.T, path string, body []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, body, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// localTOML is a lab file (lab_exec_as_daemon) around services; as root,
// every exec service without a user gets user 65534 (the lab never runs a
// child as root).
func localTOML(services string) string {
	if os.Geteuid() == 0 && !strings.Contains(services, "user = ") {
		services = strings.ReplaceAll(services, "backend = \"exec\"\n", "backend = \"exec\"\nuser = \"65534\"\ngroup = \"65534\"\n")
	}
	return "version = \"sinetd/1\"\n\n[daemon]\nsource = \"local\"\nlab_exec_as_daemon = true\n\n" + services
}

const gitSvc = `[[service]]
name = "git"
listen = "tcp/127.0.0.1:9418"
backend = "exec"
command = ["/bin/cat"]
allow = ["127.0.0.0/8"]
`

func TestParseLocal(t *testing.T) {
	f, err := config.Parse([]byte(localTOML(gitSvc)), "/etc/sinetd/sinetd.toml")
	if err != nil {
		t.Fatal(err)
	}
	if f.Source != "local" || len(f.Services) != 1 || f.Services[0].Name != "git" {
		t.Fatalf("%+v", f.Services)
	}
}

func TestOverlapPortZero(t *testing.T) {
	body := localTOML(`[[service]]
name = "a"
listen = "tcp/127.0.0.1:0"
backend = "exec"
command = ["/bin/cat"]
allow = ["127.0.0.0/8"]

[[service]]
name = "b"
listen = "tcp/127.0.0.1:0"
backend = "exec"
command = ["/bin/cat"]
allow = ["127.0.0.0/8"]
`)
	_, err := config.Parse([]byte(body), "x")
	if code(err) != "overlap" {
		t.Fatal(err)
	}
}

func TestUnknownField(t *testing.T) {
	_, err := config.Parse([]byte(localTOML(gitSvc)+"\nnope = true\n"), "x")
	if code(err) != "bad_config" {
		t.Fatal(err)
	}
}

func TestRejects(t *testing.T) {
	cases := []struct {
		name string
		svc  string
		want string
	}{
		{"unspec", "name = \"git\"\nlisten = \"tcp/0.0.0.0:9\"\nbackend = \"exec\"\ncommand = [\"/bin/cat\"]\nallow = [\"127.0.0.0/8\"]\n", "bad_listen"},
		{"udp-nowait", "name = \"git\"\nlisten = \"udp/127.0.0.1:9\"\nbackend = \"exec\"\ncommand = [\"/bin/cat\"]\nwait = false\nallow = [\"127.0.0.0/8\"]\n", "udp_nowait"},
		{"instances", "name = \"git\"\nlisten = \"tcp/127.0.0.1:9\"\nbackend = \"exec\"\ncommand = [\"/bin/cat\"]\ninstances = 0\nallow = [\"127.0.0.0/8\"]\n", "bad_instances"},
		{"idle", "name = \"git\"\nlisten = \"tcp/127.0.0.1:9\"\nbackend = \"exec\"\ncommand = [\"/bin/cat\"]\nidle = \"1500ms\"\nallow = [\"127.0.0.0/8\"]\n", "bad_idle"},
		{"missing", "name = \"git\"\nlisten = \"tcp/127.0.0.1:9\"\nbackend = \"exec\"\ncommand = [\"/tmp/sinetd-no-such-binary\"]\nallow = [\"127.0.0.0/8\"]\n", "exec_not_found"},
		{"relative", "name = \"git\"\nlisten = \"tcp/127.0.0.1:9\"\nbackend = \"exec\"\ncommand = [\"cat\"]\nallow = [\"127.0.0.0/8\"]\n", "exec_relative"},
		{"metrics", "", "metrics_addr"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := "version = \"sinetd/1\"\n\n[daemon]\nsource = \"local\"\n"
			if tc.name == "metrics" {
				body += "metrics = \"tcp/0.0.0.0:9\"\n"
			}
			if tc.svc != "" {
				body += "\n[[service]]\n" + tc.svc
			}
			_, err := config.Parse([]byte(body), "x")
			if code(err) != tc.want {
				t.Fatal(err)
			}
		})
	}
}

func TestIdleFiveMinutes(t *testing.T) {
	body := localTOML(`[[service]]
name = "git"
listen = "tcp/127.0.0.1:9"
backend = "exec"
command = ["/bin/cat"]
idle = "5m"
allow = ["127.0.0.0/8"]
`)
	f, err := config.Parse([]byte(body), "x")
	if err != nil {
		t.Fatal(err)
	}
	if f.Services[0].Idle != 5*60*1e9 {
		t.Fatal(f.Services[0].Idle)
	}
}

func TestSymlinkAndPerm(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.toml")
	writeMode(t, real, []byte(localTOML(gitSvc)), 0o644)
	link := filepath.Join(dir, "link.toml")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(link); code(err) != "config_symlink" {
		t.Fatal(err)
	}
	loose := filepath.Join(dir, "loose.toml")
	writeMode(t, loose, []byte(localTOML(gitSvc)), 0o644)
	if err := os.Chmod(loose, 0o664); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(loose); code(err) != "config_perm" {
		t.Fatal(err)
	}
}

func TestConfigMissing(t *testing.T) {
	_, err := config.Load(filepath.Join(t.TempDir(), "missing.toml"))
	if code(err) != "config_missing" {
		t.Fatal(err)
	}
}

func TestUserDaemon(t *testing.T) {
	if _, err := user.Lookup("daemon"); err != nil {
		t.Fatal(err)
	}
	body := localTOML(`[[service]]
name = "git"
listen = "tcp/127.0.0.1:9"
backend = "exec"
command = ["/bin/cat"]
user = "daemon"
allow = ["127.0.0.0/8"]
`)
	_, err := config.Parse([]byte(body), "x")
	if runtime.GOOS != "linux" {
		if code(err) != "drop_unsupported" {
			t.Fatal(err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestPublicAllow(t *testing.T) {
	prev := config.PrimaryIPv4
	config.PrimaryIPv4 = func() (net.IP, error) {
		return net.ParseIP("203.0.113.10"), nil
	}
	t.Cleanup(func() { config.PrimaryIPv4 = prev })
	body := localTOML(`[[service]]
name = "git"
bind = "public"
port = 9
proto = "tcp"
backend = "exec"
command = ["/bin/cat"]
`)
	_, err := config.Parse([]byte(body), "x")
	if code(err) != "public_allow" {
		t.Fatal(err)
	}
}

func TestFleetOverlapAndRelative(t *testing.T) {
	dir := t.TempDir()
	pub, err := ed25519Key()
	if err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(dir, "control.pub")
	writeMode(t, pubPath, pub, 0o600)
	head := "version = \"sinetd/1\"\n\n[daemon]\nsource = \"fleet\"\nhost_id = \"host-1\"\ncontrol_pub_file = \"" + pubPath + "\"\n\n"
	overlap := head + `[[service]]
name = "a"
listen = "tcp/127.0.0.1:9"
backend = "exec"
command = ["/bin/cat"]
allow = ["127.0.0.0/8"]

[[service]]
name = "b"
listen = "tcp/127.0.0.1:9"
backend = "exec"
command = ["/bin/cat"]
allow = ["127.0.0.0/8"]
`
	if _, err := config.Parse([]byte(overlap), "fleet.toml"); code(err) != "overlap" {
		t.Fatal(err)
	}
	rel := head + `[[service]]
name = "a"
listen = "tcp/127.0.0.1:9"
backend = "exec"
command = ["cat"]
allow = ["127.0.0.0/8"]
`
	if _, err := config.Parse([]byte(rel), "fleet.toml"); code(err) != "exec_relative" {
		t.Fatal(err)
	}
}

func TestValidateUpstream(t *testing.T) {
	root := t.TempDir()
	if err := config.ValidateUpstream("127.0.0.1:9", root); err != nil {
		t.Fatal(err)
	}
	if err := config.ValidateUpstream("[::1]:9", root); err != nil {
		t.Fatal(err)
	}
	if code(config.ValidateUpstream("127.0.0.2:9", root)) != "bad_upstream" {
		t.Fatal("127.0.0.2")
	}
	if code(config.ValidateUpstream("localhost:9", root)) != "bad_upstream" {
		t.Fatal("hostname")
	}
	if err := config.ValidateUpstream(filepath.Join(root, "up.sock"), root); err != nil {
		t.Fatal(err)
	}
	if code(config.ValidateUpstream(root, root)) != "bad_upstream" {
		t.Fatal("root")
	}
}

func ed25519Key() ([]byte, error) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return []byte(base64.StdEncoding.EncodeToString(pub)), nil
}
