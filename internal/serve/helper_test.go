package serve

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

var helperBin string

func TestMain(m *testing.M) {
	ChildMain(os.Args[1:])
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "echo", "accept", "udp", "hold", "block":
			runHelper(os.Args[1])
			os.Exit(0)
		case "peerdial":
			peerDial(os.Args[2])
			os.Exit(0)
		case "probe":
			runProbe(os.Args[2:])
			os.Exit(0)
		case "privdaemon":
			runPrivDaemon(os.Args[2])
			os.Exit(0)
		}
	}
	path, err := installHelper()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	helperBin = path
	code := m.Run()
	if err := os.Remove(helperBin); err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(os.Stderr, err)
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

func runHelper(mode string) {
	switch mode {
	case "echo":
		helperEcho()
	case "accept":
		helperAccept()
	case "udp":
		helperUDP()
	case "hold":
		helperHold()
	case "block":
		helperBlock()
	}
}

func helperEcho() {
	if len(os.Environ()) != 4 {
		os.Exit(3)
	}
	if _, err := io.Copy(os.Stdout, os.Stdin); err != nil {
		os.Exit(1)
	}
}

func helperAccept() {
	f := os.NewFile(0, "ln")
	ln, err := net.FileListener(f)
	if err != nil {
		os.Exit(1)
	}
	if err := f.Close(); err != nil {
		os.Exit(1)
	}
	c, err := ln.Accept()
	if err != nil {
		os.Exit(1)
	}
	if _, err := io.Copy(c, c); err != nil && !errors.Is(err, io.EOF) {
		os.Exit(1)
	}
	if err := c.Close(); err != nil {
		os.Exit(1)
	}
	if err := ln.Close(); err != nil {
		os.Exit(1)
	}
}

func helperUDP() {
	f := os.NewFile(0, "udp")
	pc, err := net.FilePacketConn(f)
	if err != nil {
		os.Exit(1)
	}
	if err := f.Close(); err != nil {
		os.Exit(1)
	}
	buf := make([]byte, 64*1024)
	n, addr, err := pc.ReadFrom(buf)
	if err != nil {
		os.Exit(1)
	}
	if _, err := pc.WriteTo(buf[:n], addr); err != nil {
		os.Exit(1)
	}
	if err := pc.Close(); err != nil {
		os.Exit(1)
	}
}

func helperHold() {
	f := os.NewFile(0, "ln")
	ln, err := net.FileListener(f)
	if err != nil {
		os.Exit(1)
	}
	if err := f.Close(); err != nil {
		os.Exit(1)
	}
	c, err := ln.Accept()
	if err != nil {
		os.Exit(1)
	}
	helperBytes(c)
	if err := c.Close(); err != nil {
		os.Exit(1)
	}
	if err := ln.Close(); err != nil {
		os.Exit(1)
	}
}

func helperBlock() {
	helperBytes(stdioConn{})
}

type stdioConn struct{}

func (stdioConn) Read(p []byte) (int, error)  { return os.Stdin.Read(p) }
func (stdioConn) Write(p []byte) (int, error) { return os.Stdout.Write(p) }

func helperBytes(c io.ReadWriter) {
	buf := make([]byte, 1)
	if _, err := io.ReadFull(c, buf); err != nil {
		os.Exit(1)
	}
	if _, err := c.Write(buf); err != nil {
		os.Exit(1)
	}
	if _, err := io.ReadFull(c, buf); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		os.Exit(1)
	}
}

func installHelper() (string, error) {
	src, err := os.Executable()
	if err != nil {
		return "", err
	}
	dst := fmt.Sprintf("/tmp/sinetd-%d", os.Getpid())
	if err := os.Remove(dst); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	err = os.Link(src, dst)
	if err != nil {
		if !errors.Is(err, syscall.EXDEV) {
			return "", err
		}
		if err := copyFile(src, dst); err != nil {
			return "", err
		}
	}
	if err := os.Chmod(dst, 0o755); err != nil {
		return "", err
	}
	return dst, nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		cerr := in.Close()
		if cerr != nil {
			return cerr
		}
		return err
	}
	_, copyErr := io.Copy(out, in)
	inErr := in.Close()
	outErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	if inErr != nil {
		return inErr
	}
	return outErr
}

// labLine turns on lab_exec_as_daemon in a test file's [daemon] table.
const labLine = "lab_exec_as_daemon = true\n"

// testChildIDs is the uid and gid a test's exec children run as: the test
// process itself (the lab), or 65534 when the tests run as root, since the
// lab never runs a child as root (root_refused).
func testChildIDs() (int, int) {
	if os.Geteuid() == 0 {
		return 65534, 65534
	}
	return -1, -1
}

// childUser is the service lines for testChildIDs.
func childUser() string {
	if uid, gid := testChildIDs(); uid >= 0 {
		return fmt.Sprintf("user = \"%d\"\ngroup = \"%d\"\n", uid, gid)
	}
	return ""
}

// echoUpstream is a TCP echo server on loopback for proxy services. Each
// connection gets back what it sent, then the server half-closes it.
func echoUpstream(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if _, err := io.Copy(c, c); err != nil {
					return
				}
				if cw, ok := c.(interface{ CloseWrite() error }); ok {
					cw.CloseWrite()
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// warmNonces writes an empty nonce state file in dir, so a fleet server
// starting on it is not cold, and returns its path.
func warmNonces(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "nonces")
	if err := os.WriteFile(p, []byte("sinetd-nonces/1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
