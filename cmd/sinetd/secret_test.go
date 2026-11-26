package main

import (
	"strings"
	"testing"
)

// No --json output, and no stderr under --json, carries a secret-looking
// value or key from the config: unknown keys spelt like tokens, bad
// values, a --password in a command, key paths and a bad allow entry.
func TestJSONLeaksNoSecret(t *testing.T) {
	secrets := []string{"ghpXyz0123456789abcdefABCDEF0123456789Ab", "deadbeef0123456789abcdef0123", "abcdefghijklmnopqrstuvwxyzabcdef",
		"hunter2", "s3cretRunAs", "secretkeydir", "SECRETALLOW", "tokensecretvalue"}
	base := "version = \"sinetd/1\"\n\n[daemon]\nsource = \"local\"\nlab_exec_as_daemon = true\n"
	svc := "\n[[service]]\nname = \"git\"\nlisten = \"tcp/127.0.0.1:9418\"\nbackend = \"exec\"\ncommand = [\"/bin/cat\"]\nallow = [\"127.0.0.0/8\"]\n"
	bodies := []string{
		base + "ghpXyz0123456789abcdefABCDEF0123456789Ab = 1\n",
		base + "deadbeef0123456789abcdef0123 = 1\n",
		base + "abcdefghijklmnopqrstuvwxyzabcdef = 1\n",
		base + "\"tokensecretvalue\" = 1\n",
		base + "run_as = \"s3cretRunAs\"\n",
		base + strings.Replace(svc, `["/bin/cat"]`, `["/nonexistent/bin", "--password=hunter2"]`, 1),
		base + strings.Replace(svc, `allow = ["127.0.0.0/8"]`, `allow = ["SECRETALLOW"]`, 1),
		base + strings.Replace(svc, `backend = "exec"`, "backend = \"exec\"\ntls = true\ncert = \"/secretkeydir/c.pem\"\nkey = \"/secretkeydir/k.pem\"", 1),
		base + "pid_file = \"/run/x\\u001b[2Jhunter2\"\n",
	}
	for _, body := range bodies {
		cfg := writeConfig(t, body)
		for _, args := range [][]string{
			{"check", "--json", "--config", cfg},
			{"debug", "--json", "--config", cfg, "--service", "git", "--peer", "127.0.0.1"},
			{"setup-dirs", "--print", "--json", "--config", cfg},
			{"reload", "--json", "--config", cfg},
		} {
			code, out, errText := runCapture(t, args...)
			if code == 0 && args[0] == "check" {
				t.Errorf("%q accepted", body)
			}
			for _, s := range secrets {
				if strings.Contains(out+errText, s) {
					t.Errorf("%v on %q: %q appears: stdout %q stderr %q", args[0], body, s, out, errText)
				}
			}
			if strings.ContainsAny(out+errText, "\x1b") {
				t.Errorf("%v: control byte in output %q %q", args[0], out, errText)
			}
		}
	}
	// A plain key is still named.
	code, out, _ := runCapture(t, "check", "--json", "--config", writeConfig(t, base+"nope_key = 1\n"))
	if code != 1 || !strings.Contains(out, `"field":"daemon.nope_key"`) {
		t.Fatalf("%d %q", code, out)
	}
	// --json as the value of --config is a file name, not a JSON request.
	code, out, errText := runCapture(t, "check", "--config", "--json")
	if code != 1 || out != "" || errText != "config_missing\n" {
		t.Fatalf("--config --json: %d %q %q", code, out, errText)
	}
}

// A path field with a control byte is bad_path, and setup-dirs --print
// never prints one.
func TestPathControlBytes(t *testing.T) {
	base := "version = \"sinetd/1\"\n\n[daemon]\nsource = \"local\"\nrun_as = \"65532:65532\"\n"
	for _, field := range []string{"pid_file", "nonce_file", "cert_dir", "upstream_root", "grant_socket"} {
		for _, bad := range []string{"\\n", "\\u001b", "\\u007f", "\\t"} {
			cfg := writeConfig(t, base+field+" = \"/run/a"+bad+"b\"\n")
			code, out, errText := runCapture(t, "setup-dirs", "--print", "--config", cfg)
			if code != 1 || errText != "bad_path\n" || out != "" {
				t.Errorf("%s %s: %d %q %q", field, bad, code, out, errText)
			}
			if code, _, errText := runCapture(t, "check", "--config", cfg); code != 1 || errText != "bad_path\n" {
				t.Errorf("check %s %s: %d %q", field, bad, code, errText)
			}
		}
	}
	svc := "\n[[service]]\nname = \"git\"\nlisten = \"tcp/127.0.0.1:9418\"\nbackend = \"exec\"\ncommand = [\"/bin/c\\u001bt\"]\nallow = [\"127.0.0.0/8\"]\n"
	if code, out, _ := runCapture(t, "check", "--json", "--config", writeConfig(t, base+"lab_exec_as_daemon = true\n"+svc)); code != 1 || !strings.Contains(out, `"code":"bad_path"`) || !strings.Contains(out, `"field":"command"`) {
		t.Errorf("command path: %d %q", code, out)
	}
	for _, c := range []string{"listen = \"unix:/run/a\\u001bb\"", "metrics = \"unix:/run/a\\u001bb\""} {
		body := base
		if strings.HasPrefix(c, "metrics") {
			body += c + "\n"
		} else {
			body += "\n[[service]]\nname = \"u\"\n" + c + "\nbackend = \"proxy\"\nupstream = \"127.0.0.1:1\"\n"
		}
		if code, _, errText := runCapture(t, "check", "--config", writeConfig(t, body)); code != 1 || (errText != "bad_listen\n" && errText != "metrics_addr\n") {
			t.Errorf("%s: %d %q", c, code, errText)
		}
	}
}
