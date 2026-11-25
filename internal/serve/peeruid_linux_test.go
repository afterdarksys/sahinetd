//go:build linux

package serve

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/afterdarksys/sinetd/internal/config"
)

// Review 1 untested checks: the grant socket closes a connection from any
// uid but root and the daemon's at once, before it reads a frame. Without
// the check the server would wait out the 5 s frame deadline. Needs root,
// to connect as another uid.
func TestGrantSocketRefusesOtherUID(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root to connect as another uid")
	}
	dir := filepath.Clean(t.TempDir())
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(dir, "control.pub")
	writeMode(t, pubPath, []byte(base64.StdEncoding.EncodeToString(pub)), 0o600)
	sock := shortSock(t, "grant")
	cfgPath := filepath.Join(dir, "sinetd.toml")
	toml := fmt.Sprintf("version = \"sinetd/1\"\n\n[daemon]\nsource = \"fleet\"\nhost_id = \"host-1\"\ncontrol_pub_file = %q\ngrant_socket = %q\nupstream_root = %q\ncert_dir = %q\nnonce_file = %q\n", pubPath, sock, dir, dir, warmNonces(t, dir))
	writeMode(t, cfgPath, []byte(toml), 0o644)
	f, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	start(t, f, nil)
	// Open the state directory and the socket to everyone, so only the
	// peer uid check in oneGrant can refuse.
	if err := os.Chmod(filepath.Dir(sock), 0o711); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sock, 0o666); err != nil {
		t.Fatal(err)
	}
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// The build directory is private; the other uid runs a copy.
	pubDir, err := os.MkdirTemp("/tmp", "sinetd-peer-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(pubDir) })
	if err := os.Chmod(pubDir, 0o755); err != nil {
		t.Fatal(err)
	}
	copyBin := filepath.Join(pubDir, "serve.test")
	if err := copyFile(bin, copyBin); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(copyBin, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(copyBin, "peerdial", sock)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if want := "CLOSED true <nil>"; !strings.Contains(string(out), want) {
		t.Fatalf("uid 65534 was not closed at once: %s", out)
	}
}

// peerDial connects to sock and reports whether the server closed the
// connection within 2 s without being sent anything.
func peerDial(sock string) {
	c, err := net.Dial("unix", sock)
	if err != nil {
		fmt.Print("DIAL ", err)
		return
	}
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	_, err = io.ReadAll(c)
	fmt.Printf("CLOSED %v %v", time.Since(start) < 2*time.Second, err)
}
