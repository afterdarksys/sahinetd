package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/afterdarksys/sinetd/internal/lease"
)

// Batch P: DropRule decides every case on its own.
func TestDropRule(t *testing.T) {
	exec := func(uid, gid int) Service { return Service{Backend: "exec", UID: uid, GID: gid} }
	daemon := DropPolicy{UID: 65532, GID: 65532}
	lab := DropPolicy{UID: 65532, GID: 65532, Lab: true}
	labRoot := DropPolicy{UID: 0, GID: 0, Lab: true}
	labRootGroup := DropPolicy{UID: 1000, GID: 0, Lab: true}
	listed := DropPolicy{UID: 65532, GID: 65532, UIDs: []int{70001}, GIDs: []int{70001}}
	for name, tc := range map[string]struct {
		svc  Service
		p    DropPolicy
		want string
	}{
		"no user":                       {exec(-1, -1), daemon, "drop_required"},
		"daemon uid":                    {exec(65532, 70001), daemon, "drop_required"},
		"daemon gid":                    {exec(70001, 65532), daemon, "drop_required"},
		"uid 0":                         {exec(0, 70001), daemon, "root_refused"},
		"gid 0":                         {exec(70001, 0), daemon, "root_refused"},
		"other ids":                     {exec(70001, 70001), daemon, ""},
		"proxy without user":            {Service{Backend: "proxy", UID: -1, GID: -1}, daemon, ""},
		"proxy as root":                 {Service{Backend: "proxy", UID: 0, GID: 0}, daemon, "root_refused"},
		"lab, no user":                  {exec(-1, -1), lab, ""},
		"lab, daemon uid":               {exec(65532, 65532), lab, ""},
		"lab, no user, root daemon":     {exec(-1, -1), labRoot, "root_refused"},
		"lab, no user, root gid daemon": {exec(-1, -1), labRootGroup, "root_refused"},
		"lab, uid 0":                    {exec(0, 70001), lab, "root_refused"},
		"listed":                        {exec(70001, 70001), listed, ""},
		"uid not listed":                {exec(70002, 70001), listed, "id_unlisted"},
		"gid not listed":                {exec(70001, 70002), listed, "id_unlisted"},
		"only uids listed":              {exec(70001, 70009), DropPolicy{UID: 1, GID: 1, UIDs: []int{70001}}, ""},
	} {
		if got := tok(DropRule(tc.svc, tc.p)); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// The rule runs at load, for the run_as identity; lab_exec_as_daemon is
// local only; the id lists parse strictly; a decimal user needs no user
// database; uid and gid 0 are refused in a local file.
func TestDropRuleAtLoad(t *testing.T) {
	dir := t.TempDir()
	load := func(daemon, svc string) string {
		p := filepath.Join(dir, "sinetd.toml")
		put(t, p, []byte("version = \"sinetd/1\"\n\n[daemon]\nsource = \"local\"\nrun_as = \"65532:65532\"\n"+daemon+"\n[[service]]\nname = \"s\"\nlisten = \"tcp/127.0.0.1:7\"\nbackend = \"exec\"\ncommand = [\"/bin/cat\"]\nallow = [\"127.0.0.0/8\"]\n"+svc), 0o644)
		_, err := Load(p)
		return tok(err)
	}
	// A requested uid is drop_unsupported before the rule off Linux.
	onLinux := func(want string) string {
		if runtime.GOOS != "linux" {
			return "drop_unsupported"
		}
		return want
	}
	for name, tc := range map[string]struct{ daemon, svc, want string }{
		"no user":                {"", "", "drop_required"},
		"daemon uid":             {"", "user = \"65532\"\ngroup = \"70001\"\n", onLinux("drop_required")},
		"daemon gid":             {"", "user = \"70001\"\ngroup = \"65532\"\n", onLinux("drop_required")},
		"uid 0":                  {"", "user = \"0\"\ngroup = \"70001\"\n", "root_refused"},
		"gid 0":                  {"", "user = \"70001\"\ngroup = \"0\"\n", "root_refused"},
		"root by name":           {"", "user = \"root\"\n", "root_refused"},
		"other ids":              {"", "user = \"70001\"\ngroup = \"70001\"\n", onLinux("")},
		"decimal user, no group": {"", "user = \"70001\"\n", "bad_user"},
		"id past the range":      {"", "user = \"4294967295\"\ngroup = \"70001\"\n", "bad_user"},
		"lab, no user":           {"lab_exec_as_daemon = true\n", "", ""},
		"listed":                 {"setuid_to = [70001]\nsetgid_to = [70001]\n", "user = \"70001\"\ngroup = \"70001\"\n", onLinux("")},
		"not listed":             {"setuid_to = [70002]\n", "user = \"70001\"\ngroup = \"70001\"\n", onLinux("id_unlisted")},
		"empty list":             {"setuid_to = []\n", "user = \"70001\"\ngroup = \"70001\"\n", "bad_ids"},
		"zero in list":           {"setgid_to = [0]\nlab_exec_as_daemon = true\n", "", "bad_ids"},
		"duplicate in list":      {"setuid_to = [70001, 70001]\nlab_exec_as_daemon = true\n", "", "bad_ids"},
		"sentinel in list":       {"setuid_to = [4294967295]\nlab_exec_as_daemon = true\n", "", "bad_ids"},
		"too many ids":           {fmt.Sprintf("setuid_to = [%s]\nlab_exec_as_daemon = true\n", idList(65)), "", "bad_ids"},
		"64 ids":                 {fmt.Sprintf("setuid_to = [%s]\nlab_exec_as_daemon = true\n", idList(64)), "", ""},
	} {
		if got := load(tc.daemon, tc.svc); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	// The lab never runs a child as root: run_as root with the lab.
	p := filepath.Join(dir, "root.toml")
	put(t, p, []byte("version = \"sinetd/1\"\n\n[daemon]\nsource = \"local\"\nrun_as = \"0:0\"\nlab_exec_as_daemon = true\n\n[[service]]\nname = \"s\"\nlisten = \"tcp/127.0.0.1:7\"\nbackend = \"exec\"\ncommand = [\"/bin/cat\"]\nallow = [\"127.0.0.0/8\"]\n"), 0o644)
	if _, err := Load(p); tok(err) != "root_refused" {
		t.Errorf("lab as root: %v", err)
	}
	// A proxy service needs no user.
	put(t, p, []byte("version = \"sinetd/1\"\n\n[daemon]\nsource = \"local\"\nrun_as = \"65532:65532\"\n\n[[service]]\nname = \"s\"\nlisten = \"tcp/127.0.0.1:7\"\nbackend = \"proxy\"\nupstream = \"127.0.0.1:8\"\nallow = [\"127.0.0.0/8\"]\n"), 0o644)
	if _, err := Load(p); err != nil {
		t.Errorf("proxy: %v", err)
	}
}

// Batch P recheck 5: a unix listener admits only the daemon's uid, which no
// child has, so outside the lab it is refused unless the daemon is root.
func TestUnixUnreachable(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sinetd.toml")
	for _, tc := range []struct{ daemon, want string }{
		{"run_as = \"65532:65532\"\n", "unix_unreachable"},
		{"run_as = \"65532:65532\"\nlab_exec_as_daemon = true\n", ""},
		{"run_as = \"0:0\"\n", ""},
	} {
		put(t, p, []byte("version = \"sinetd/1\"\n\n[daemon]\nsource = \"local\"\n"+tc.daemon+"\n[[service]]\nname = \"u\"\nlisten = \"unix:"+filepath.Join(dir, "u.sock")+"\"\nbackend = \"proxy\"\nupstream = \"127.0.0.1:8\"\n"), 0o644)
		if _, err := Load(p); tok(err) != tc.want {
			t.Errorf("%q: %v, want %q", tc.daemon, err, tc.want)
		}
	}
}

func idList(n int) string {
	s := ""
	for i := 0; i < n; i++ {
		if i > 0 {
			s += ", "
		}
		s += fmt.Sprint(70001 + i)
	}
	return s
}

// lab_exec_as_daemon is refused in fleet mode; the same file without it loads.
func TestLabRefusedInFleet(t *testing.T) {
	dir := t.TempDir()
	key, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := filepath.Join(dir, "control.pub")
	put(t, pub, []byte(base64.StdEncoding.EncodeToString(key)), 0o644)
	p := filepath.Join(dir, "sinetd.toml")
	body := fmt.Sprintf("version = \"sinetd/1\"\n\n[daemon]\nsource = \"fleet\"\nhost_id = \"h\"\ncontrol_pub_file = %q\n", pub)
	put(t, p, []byte(body), 0o644)
	if _, err := Load(p); err != nil {
		t.Fatal(err)
	}
	put(t, p, []byte(body+"lab_exec_as_daemon = true\n"), 0o644)
	if _, err := Load(p); tok(err) != "lab_fleet" {
		t.Fatalf("%v", err)
	}
}

// A signed exec row is judged by the same rule, never as the lab.
func TestDropRuleAtMaterialize(t *testing.T) {
	dir := t.TempDir()
	row := func(uid, gid int) lease.Row {
		return lease.Row{Name: "s", Proto: "tcp", Bind: "loopback", Port: 7, Backend: "exec", UID: uid, GID: gid, Instances: 1,
			Stderr: "socket", ProxyProtocol: "off", Command: []string{"/bin/cat"}, Allow: []string{"127.0.0.0/8"}}
	}
	onLinux := func(want string) string {
		if runtime.GOOS != "linux" {
			return "drop_unsupported"
		}
		return want
	}
	listed := DropPolicy{UID: 65532, GID: 65532, UIDs: []int{70001}, GIDs: []int{70001}}
	for name, tc := range map[string]struct {
		row  lease.Row
		p    DropPolicy
		want string
	}{
		"uid -":                {row(-1, -1), testPolicy, "drop_required"},
		"uid - with lab asked": {row(-1, -1), DropPolicy{UID: 65532, GID: 65532, Lab: true}, "drop_required"},
		"daemon uid":           {row(65532, 70001), testPolicy, onLinux("drop_required")},
		"daemon gid":           {row(70001, 65532), testPolicy, onLinux("drop_required")},
		"other ids":            {row(70001, 70001), testPolicy, onLinux("")},
		"not in setuid_to":     {row(70002, 70001), listed, onLinux("id_unlisted")},
		"in setuid_to":         {row(70001, 70001), listed, onLinux("")},
		"proxy without a uid":  {lease.Row{Name: "s", Proto: "tcp", Bind: "loopback", Port: 7, Backend: "proxy", UID: -1, GID: -1, Instances: 1, Stderr: "socket", ProxyProtocol: "off", Upstream: "127.0.0.1:8", Allow: []string{"127.0.0.0/8"}}, testPolicy, ""},
	} {
		if _, err := Materialize([]lease.Row{tc.row}, dir, dir, tc.p); tok(err) != tc.want {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}

// Batch B: require_seq is read from [daemon] and defaults to false.
func TestRequireSeqOption(t *testing.T) {
	dir := t.TempDir()
	key, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := filepath.Join(dir, "control.pub")
	put(t, pub, []byte(base64.StdEncoding.EncodeToString(key)), 0o644)
	p := filepath.Join(dir, "sinetd.toml")
	body := fmt.Sprintf("version = \"sinetd/1\"\n\n[daemon]\nsource = \"fleet\"\nhost_id = \"h\"\ncontrol_pub_file = %q\n", pub)
	put(t, p, []byte(body), 0o644)
	if f, err := Load(p); err != nil || f.RequireSeq {
		t.Fatalf("default: %v %v", f, err)
	}
	put(t, p, []byte(body+"require_seq = true\n"), 0o644)
	if f, err := Load(p); err != nil || !f.RequireSeq {
		t.Fatalf("set: %v %v", f, err)
	}
	put(t, p, []byte(body+"require_seq = \"yes\"\n"), 0o644)
	if _, err := Load(p); err == nil {
		t.Fatal("a string require_seq loaded")
	}
}
