package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func runCapture(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	out := &bytes.Buffer{}
	errb := &bytes.Buffer{}
	oldOut, oldErr := stdout, stderr
	stdout, stderr = out, errb
	defer func() { stdout, stderr = oldOut, oldErr }()
	return run(args), out.String(), errb.String()
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sinetd.toml")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// localGit is a lab file with one exec service. As root, where the lab
// never runs a child as root, the service runs as 65534.
func localGit() string {
	user := ""
	if os.Geteuid() == 0 {
		user = "user = \"65534\"\ngroup = \"65534\"\n"
	}
	return "version = \"sinetd/1\"\n\n[daemon]\nsource = \"local\"\nlab_exec_as_daemon = true\n\n[[service]]\nname = \"git\"\nlisten = \"tcp/127.0.0.1:9418\"\nbackend = \"exec\"\ncommand = [\"/bin/cat\"]\nallow = [\"127.0.0.0/8\"]\n" + user
}

func TestCheckDefaultMissing(t *testing.T) {
	if _, err := os.Stat(defaultConfig); err == nil {
		t.Fatal("default config is present")
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	code, _, errText := runCapture(t, "check")
	if code != 1 || !strings.Contains(errText, "config_missing") {
		t.Fatalf("code %d stderr %q", code, errText)
	}
}

func TestCheckValidSilent(t *testing.T) {
	path := writeConfig(t, localGit())
	code, out, errText := runCapture(t, "check", "--config", path)
	if code != 0 || out != "" || errText != "" {
		t.Fatalf("code %d out %q stderr %q", code, out, errText)
	}
}

func TestUsage(t *testing.T) {
	path := writeConfig(t, localGit())
	cases := [][]string{
		nil,
		{"nope"},
		{"check", "--config", path, "extra"},
		{"check", "--config"},
		{"check", "--nope"},
		{"debug", "--config", path, "--peer", "127.0.0.1"},
	}
	for _, args := range cases {
		code, _, errText := runCapture(t, args...)
		if code != 2 || !strings.Contains(errText, "usage") {
			t.Fatalf("%v code %d stderr %q", args, code, errText)
		}
	}
}

func TestDebug(t *testing.T) {
	path := writeConfig(t, localGit())
	code, out, errText := runCapture(t, "debug", "--config", path, "--service", "git", "--peer", "127.0.0.1")
	if code != 0 || strings.TrimSpace(out) != "accept" || errText != "" {
		t.Fatalf("accept code %d out %q stderr %q", code, out, errText)
	}
	code, out, errText = runCapture(t, "debug", "--config", path, "--service", "git", "--peer", "10.1.1.1")
	if code != 0 || strings.TrimSpace(out) != "deny" || errText != "" {
		t.Fatalf("deny code %d out %q stderr %q", code, out, errText)
	}
	code, out, errText = runCapture(t, "debug", "--config", path, "--service", "git", "--peer", "nope")
	if code != 0 || strings.TrimSpace(out) != "deny" {
		t.Fatalf("unparsed code %d out %q stderr %q", code, out, errText)
	}
	code, _, errText = runCapture(t, "debug", "--config", path, "--service", "missing", "--peer", "127.0.0.1")
	if code != 1 || !strings.Contains(errText, "bad_name") {
		t.Fatalf("missing service code %d stderr %q", code, errText)
	}
}

func TestReloadEmptyPID(t *testing.T) {
	path := writeConfig(t, localGit())
	code, _, errText := runCapture(t, "reload", "--config", path)
	if code != 1 || !strings.Contains(errText, "bad_config") {
		t.Fatalf("code %d stderr %q", code, errText)
	}
}

func TestReloadRefusesPIDOne(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pid")
	if err := os.WriteFile(path, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errText := runCapture(t, "reload", "--pid", path)
	if code != 1 || !strings.Contains(errText, "bad_config") {
		t.Fatalf("code %d stderr %q", code, errText)
	}
}

func TestReloadHangsUpSleep(t *testing.T) {
	cmd := exec.Command("/bin/sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() {
		err := cmd.Process.Kill()
		if err != nil && !errors.Is(err, os.ErrProcessDone) && !errors.Is(err, syscall.ESRCH) {
			t.Error(err)
		}
	})
	path := filepath.Join(t.TempDir(), "pid")
	if err := writePID(path, cmd.Process.Pid); err != nil {
		t.Fatal(err)
	}
	code, _, errText := runCapture(t, "reload", "--pid", path)
	if runtime.GOOS == "linux" {
		// The pid is not running sinetd: reload refuses to signal it
		// (review 1 L7).
		if code != 1 || !strings.Contains(errText, "pid_mismatch") {
			t.Fatalf("code %d stderr %q", code, errText)
		}
		return
	}
	if code != 0 {
		t.Fatalf("code %d stderr %q", code, errText)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("sleep still running")
	}
}

// setup-dirs: usage errors are 2; a file without run_as is 1 with the
// reason; --print names each directory and the tmpfiles line and makes
// nothing.
func TestSetupDirsCommand(t *testing.T) {
	if code, _, _ := runCapture(t, "setup-dirs", "extra"); code != 2 {
		t.Fatalf("extra argument: %d", code)
	}
	if code, _, _ := runCapture(t, "setup-dirs", "--bogus"); code != 2 {
		t.Fatalf("unknown flag: %d", code)
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st := filepath.Join(dir, "state")
	body := "version = \"sinetd/1\"\n\n[daemon]\nsource = \"local\"\npid_file = \"" + filepath.Join(st, "sinetd.pid") + "\"\n"
	code, _, errText := runCapture(t, "setup-dirs", "--config", writeConfig(t, body))
	if code != 1 || !strings.Contains(errText, "run_as_required: [daemon] run_as") {
		t.Fatalf("no run_as: %d %q", code, errText)
	}
	ids := strconv.Itoa(os.Geteuid()) + ":" + strconv.Itoa(os.Getegid())
	if os.Geteuid() == 0 {
		ids = "65532:65532"
	}
	cfg := writeConfig(t, body+"run_as = \""+ids+"\"\n")
	code, out, errText := runCapture(t, "setup-dirs", "--print", "--config", cfg)
	if code != 0 || !strings.Contains(out, "create "+st+" "+ids+" 0700\n") || !strings.Contains(out, "d "+st+" 0700 "+strings.Replace(ids, ":", " ", 1)+" -\n") {
		t.Fatalf("--print: %d %q %q", code, out, errText)
	}
	if _, err := os.Lstat(st); !os.IsNotExist(err) {
		t.Fatalf("--print made %s: %v", st, err)
	}
	// A TLS service whose key and certificate are missing does not stop
	// it: setup-dirs reads no key (config.LoadDirs).
	tls := writeConfig(t, body+"run_as = \""+ids+"\"\n\n[[service]]\nname = \"tls\"\nlisten = \"tcp/127.0.0.1:9443\"\nbackend = \"exec\"\n"+
		"command = [\"/bin/cat\"]\nuser = \"70001\"\ngroup = \"70001\"\ntls = true\ncert = \"/nonexistent/c.pem\"\nkey = \"/nonexistent/k.pem\"\nallow = [\"127.0.0.0/8\"]\n")
	if code, _, errText := runCapture(t, "check", "--config", tls); code != 1 {
		t.Fatalf("check accepted missing key material: %q", errText)
	}
	if code, out, errText := runCapture(t, "setup-dirs", "--print", "--config", tls); code != 0 || !strings.Contains(out, "create "+st) {
		t.Fatalf("setup-dirs with missing key material: %d %q %q", code, out, errText)
	}
	if os.Geteuid() != 0 {
		code, out, errText = runCapture(t, "setup-dirs", "--config", cfg)
		if code != 1 || !strings.Contains(errText, "root_required") || !strings.Contains(out, "create "+st) {
			t.Fatalf("as a user: %d %q %q", code, out, errText)
		}
		if _, err := os.Lstat(st); !os.IsNotExist(err) {
			t.Fatalf("made %s as a user: %v", st, err)
		}
	}
}

// reset-state: usage errors are 2; a local file is 1 with the reason; as a
// user, a fleet file is root_required and nothing is removed.
func TestResetStateCommand(t *testing.T) {
	if code, _, _ := runCapture(t, "reset-state", "extra"); code != 2 {
		t.Fatalf("extra argument: %d", code)
	}
	if code, _, _ := runCapture(t, "reset-state", "--bogus"); code != 2 {
		t.Fatalf("unknown flag: %d", code)
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	local := "version = \"sinetd/1\"\n\n[daemon]\nsource = \"local\"\n"
	if code, _, errText := runCapture(t, "reset-state", "--config", writeConfig(t, local)); code != 1 || !strings.Contains(errText, "source_local") {
		t.Fatalf("local: %d %q", code, errText)
	}
	if os.Geteuid() == 0 {
		return
	}
	state := filepath.Join(dir, "nonces")
	if err := os.WriteFile(state, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	ids := strconv.Itoa(os.Geteuid()) + ":" + strconv.Itoa(os.Getegid())
	fleet := "version = \"sinetd/1\"\n\n[daemon]\nsource = \"fleet\"\nhost_id = \"h\"\nnonce_file = \"" + state + "\"\ngrant_socket = \"" + filepath.Join(dir, "g.sock") + "\"\nrun_as = \"" + ids + "\"\n"
	if code, _, errText := runCapture(t, "reset-state", "--config", writeConfig(t, fleet)); code != 1 || !strings.Contains(errText, "root_required") {
		t.Fatalf("as a user: %d %q", code, errText)
	}
	if _, err := os.Lstat(state); err != nil {
		t.Fatalf("removed as a user: %v", err)
	}
}
