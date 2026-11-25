package serve

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/afterdarksys/sinetd/internal/config"
	"github.com/afterdarksys/sinetd/internal/lease"
)

func code(err error) string {
	if err == nil {
		return ""
	}
	return Code(err)
}

func loopback() []net.IPNet {
	_, n, err := net.ParseCIDR("127.0.0.0/8")
	if err != nil {
		panic(err)
	}
	return []net.IPNet{*n}
}

func echoSvc(addr, mode string) config.Service {
	uid, gid := testChildIDs()
	return config.Service{
		Name:          "echo",
		Proto:         "tcp",
		Bind:          "loopback",
		Addr:          addr,
		Backend:       "exec",
		Command:       []string{helperBin, mode},
		Allow:         []string{"127.0.0.0/8"},
		Nets:          loopback(),
		Instances:     40,
		Stderr:        "socket",
		ProxyProtocol: "off",
		UID:           uid,
		GID:           gid,
	}
}

// localFile is a lab file: its exec children run as the test process, or
// as testChildIDs when the tests run as root.
func localFile(svcs ...config.Service) *config.File {
	return &config.File{
		Source:          "local",
		UpstreamRoot:    "/tmp",
		CertDir:         "/tmp",
		LabExecAsDaemon: true,
		Services:        svcs,
	}
}

func start(t *testing.T, f *config.File, now func() time.Time) *Server {
	t.Helper()
	s := &Server{File: f, Log: slog.New(slog.DiscardHandler), Now: now}
	t.Cleanup(s.Close)
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	return s
}

func halfClose(t *testing.T, c net.Conn) {
	t.Helper()
	cw, ok := c.(interface{ CloseWrite() error })
	if !ok {
		t.Fatalf("%T has no CloseWrite", c)
	}
	if err := cw.CloseWrite(); err != nil {
		t.Fatal(err)
	}
}

func exchange(t *testing.T, c net.Conn, payload string) string {
	t.Helper()
	if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(c, payload); err != nil {
		t.Fatal(err)
	}
	halfClose(t, c)
	b, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func dialExchange(t *testing.T, network, addr, payload string) string {
	t.Helper()
	c, err := net.DialTimeout(network, addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return exchange(t, c, payload)
}

func readClosed(t *testing.T, addr string) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 0 {
		t.Fatalf("payload %q", b)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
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

// shortSock is a socket path in a fresh private directory under /tmp, short
// enough for sun_path, which a state directory check accepts.
func shortSock(t *testing.T, kind string) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "sinetd-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("remove %s: %v", dir, err)
		}
	})
	p := filepath.Join(dir, kind+".sock")
	if len(p) > 100 {
		t.Fatal(p)
	}
	return p
}

func testCert(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	return certPEM, keyPEM
}

func TestTCPEcho(t *testing.T) {
	s := start(t, localFile(echoSvc("127.0.0.1:0", "echo")), nil)
	addr := s.LocalAddr("echo")
	if addr == nil {
		t.Fatal("no listener")
	}
	if got := dialExchange(t, "tcp", addr.String(), "hi"); got != "hi" {
		t.Fatalf("echo %q", got)
	}
	text := s.MetricsText()
	if !strings.Contains(text, `sinetd_degraded{source="local",reason="lab_exec_as_daemon"} 1`) {
		t.Fatal(text)
	}
	// Without the lab the reason is source_local.
	plain := localFile()
	plain.LabExecAsDaemon = false
	if p := start(t, plain, nil).MetricsText(); !strings.Contains(p, `sinetd_degraded{source="local",reason="source_local"} 1`) {
		t.Fatal(p)
	}
	s.Sweep()
	text = s.MetricsText()
	if !strings.Contains(text, `sinetd_degraded{source="local",reason="lab_exec_as_daemon"} 1`) {
		t.Fatal(text)
	}
}

func TestUDPEcho(t *testing.T) {
	svc := echoSvc("127.0.0.1:0", "udp")
	svc.Proto = "udp"
	svc.Wait = true
	s := start(t, localFile(svc), nil)
	addr := s.LocalAddr("echo")
	udp, ok := addr.(*net.UDPAddr)
	if !ok || udp == nil {
		t.Fatalf("addr %v", addr)
	}
	pc, err := net.DialUDP("udp", nil, udp)
	if err != nil {
		t.Fatal(err)
	}
	if err := pc.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := pc.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8)
	n, err := pc.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "hi" {
		t.Fatalf("echo %q", buf[:n])
	}
	if err := pc.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestUnixEcho(t *testing.T) {
	path := shortSock(t, "unix")
	svc := echoSvc(path, "echo")
	svc.Proto = "unix"
	svc.Bind = "unix"
	svc.Allow = nil
	svc.Nets = nil
	s := start(t, localFile(svc), nil)
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", fi.Mode().Perm())
	}
	if got := dialExchange(t, "unix", path, "hi"); got != "hi" {
		t.Fatalf("echo %q", got)
	}
	if s.LocalAddr("echo") == nil {
		t.Fatal("listener gone")
	}
}

func TestEmptyAllow(t *testing.T) {
	svc := echoSvc("127.0.0.1:0", "echo")
	svc.Allow = nil
	svc.Nets = nil
	s := start(t, localFile(svc), nil)
	addr := s.LocalAddr("echo")
	if addr == nil {
		t.Fatal("no listener")
	}
	readClosed(t, addr.String())
}

func TestWaitExec(t *testing.T) {
	svc := echoSvc("127.0.0.1:0", "accept")
	svc.Wait = true
	s := start(t, localFile(svc), nil)
	addr := s.LocalAddr("echo")
	if addr == nil {
		t.Fatal("no listener")
	}
	if got := dialExchange(t, "tcp", addr.String(), "hi"); got != "hi" {
		t.Fatalf("echo %q", got)
	}
}

func TestTLS(t *testing.T) {
	certPEM, keyPEM := testCert(t)
	svc := echoSvc("127.0.0.1:0", "echo")
	svc.TLS = true
	svc.CertPEM = certPEM
	svc.KeyPEM = keyPEM
	s := start(t, localFile(svc), nil)
	addr := s.LocalAddr("echo")
	if addr == nil {
		t.Fatal("no listener")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("pool")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 3 * time.Second},
		Config: &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    pool,
			ServerName: "localhost",
		},
	}
	c, err := d.DialContext(ctx, "tcp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	if got := exchange(t, c, "hi"); got != "hi" {
		t.Fatalf("echo %q", got)
	}
	badCtx, badCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer badCancel()
	old := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 3 * time.Second},
		Config: &tls.Config{
			MaxVersion: tls.VersionTLS12,
			RootCAs:    pool,
			ServerName: "localhost",
		},
	}
	bc, err := old.DialContext(badCtx, "tcp", addr.String())
	if err == nil {
		if cerr := bc.Close(); cerr != nil {
			t.Fatal(cerr)
		}
		t.Fatal("tls 1.2 accepted")
	}
}

// Recheck R3: TCP wait with TLS is not wait_allow, because the parent
// accepts and gates every connection itself: a peer outside the allow
// list gets nothing, and one inside is served.
func TestTLSWaitAppliesAllow(t *testing.T) {
	certPEM, keyPEM := testCert(t)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("pool")
	}
	dial := func(addr string) (string, error) {
		d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 3 * time.Second},
			Config: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: "localhost"}}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		c, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return "", err
		}
		defer c.Close()
		if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			return "", err
		}
		if _, err := io.WriteString(c, "hi"); err != nil {
			return "", err
		}
		if err := c.(*tls.Conn).CloseWrite(); err != nil {
			return "", err
		}
		b, err := io.ReadAll(c)
		return string(b), err
	}
	for _, c := range []struct {
		allow string
		want  string
	}{{"10.0.0.0/8", ""}, {"127.0.0.0/8", "hi"}} {
		svc := echoSvc("127.0.0.1:0", "echo")
		svc.Wait, svc.TLS, svc.CertPEM, svc.KeyPEM = true, true, certPEM, keyPEM
		_, n, _ := net.ParseCIDR(c.allow)
		svc.Allow, svc.Nets = []string{c.allow}, []net.IPNet{*n}
		s := start(t, localFile(svc), nil)
		got, _ := dial(s.LocalAddr("echo").String())
		if got != c.want {
			t.Errorf("allow %s: got %q, want %q", c.allow, got, c.want)
		}
		s.Close()
	}
}

func TestProxy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Error(err)
		}
	})
	errc := make(chan error, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			errc <- aerr
			return
		}
		if derr := c.SetDeadline(time.Now().Add(5 * time.Second)); derr != nil {
			cerr := c.Close()
			if cerr != nil {
				errc <- cerr
				return
			}
			errc <- derr
			return
		}
		_, cerr := io.Copy(c, c)
		closeErr := c.Close()
		if cerr != nil {
			errc <- cerr
			return
		}
		errc <- closeErr
	}()
	svc := echoSvc("127.0.0.1:0", "echo")
	svc.Backend = "proxy"
	svc.Command = nil
	svc.Upstream = ln.Addr().String()
	s := start(t, localFile(svc), nil)
	addr := s.LocalAddr("echo")
	if addr == nil {
		t.Fatal("no listener")
	}
	if got := dialExchange(t, "tcp", addr.String(), "hi"); got != "hi" {
		t.Fatalf("echo %q", got)
	}
	select {
	case err := <-errc:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("upstream")
	}
}

func TestCPS(t *testing.T) {
	frozen := time.Unix(1_700_000_000, 0)
	svc := echoSvc("127.0.0.1:0", "echo")
	svc.CPSN = 2
	svc.CPSPause = time.Hour
	s := start(t, localFile(svc), func() time.Time { return frozen })
	addr := s.LocalAddr("echo").String()
	if got := dialExchange(t, "tcp", addr, "a"); got != "a" {
		t.Fatalf("first %q", got)
	}
	if got := dialExchange(t, "tcp", addr, "b"); got != "b" {
		t.Fatalf("second %q", got)
	}
	readClosed(t, addr)
}

func TestReloadKeepsSocket(t *testing.T) {
	dir := filepath.Clean(t.TempDir())
	path := filepath.Join(dir, "sinetd.toml")
	body := fmt.Sprintf("version = \"sinetd/1\"\n\n[daemon]\nsource = \"local\"\n%s\n[[service]]\nname = \"echo\"\nlisten = \"tcp/127.0.0.1:0\"\nbackend = \"exec\"\ncommand = [%q, \"echo\"]\nallow = [\"127.0.0.0/8\"]\ninstances = 40\n%s", labLine, helperBin, childUser())
	writeMode(t, path, []byte(body), 0o644)
	f, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	s := start(t, f, nil)
	addr := s.LocalAddr("echo")
	if addr == nil || s.Epoch("echo") != 1 {
		t.Fatalf("addr %v epoch %d", addr, s.Epoch("echo"))
	}
	if got := dialExchange(t, "tcp", addr.String(), "hi"); got != "hi" {
		t.Fatalf("echo %q", got)
	}
	next := fmt.Sprintf("version = \"sinetd/1\"\n\n[daemon]\nsource = \"local\"\n%s\n[[service]]\nname = \"echo\"\nlisten = \"tcp/127.0.0.1:0\"\nbackend = \"exec\"\ncommand = [%q, \"block\"]\nallow = [\"127.0.0.0/8\"]\ninstances = 1\n%s", labLine, helperBin, childUser())
	writeMode(t, path, []byte(next), 0o644)
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	if s.Epoch("echo") != 1 || s.LocalAddr("echo").String() != addr.String() {
		t.Fatalf("rebound epoch %d addr %v", s.Epoch("echo"), s.LocalAddr("echo"))
	}
	hold, err := net.DialTimeout("tcp", addr.String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := hold.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Error(err)
		}
	})
	if err := hold.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := hold.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	one := make([]byte, 1)
	if _, err := io.ReadFull(hold, one); err != nil {
		t.Fatal(err)
	}
	if one[0] != 1 {
		t.Fatalf("hold %d", one[0])
	}
	readClosed(t, addr.String())
	before := s.File
	writeMode(t, path, []byte(next+"\nnope = true\n"), 0o644)
	if code(s.Reload()) != "bad_config" {
		t.Fatal(s.Reload())
	}
	if s.File != before || s.Epoch("echo") != 1 || s.LocalAddr("echo").String() != addr.String() {
		t.Fatal("bad reload applied")
	}
	readClosed(t, addr.String())
	if _, err := hold.Write([]byte{2}); err != nil {
		t.Fatal(err)
	}
}

func TestLocalGrantRefused(t *testing.T) {
	s := start(t, localFile(echoSvc("127.0.0.1:0", "echo")), nil)
	if code(s.ApplyGrant(os.Getuid(), []byte{0, 0, 0, 0})) != "source_local" {
		t.Fatal("grant")
	}
}

func TestStartGuards(t *testing.T) {
	s := &Server{Log: slog.New(slog.DiscardHandler)}
	if code(s.Start(context.Background())) != "bad_config" {
		t.Fatal("nil file")
	}
	s.File = localFile(echoSvc("127.0.0.1:0", "echo"))
	t.Cleanup(s.Close)
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if code(s.Start(context.Background())) != "started" {
		t.Fatal("second")
	}
	s.Close()
	if code(s.Start(context.Background())) != "started" {
		t.Fatal("after close")
	}
	fresh := &Server{Log: slog.New(slog.DiscardHandler), File: localFile(echoSvc("127.0.0.1:0", "echo"))}
	fresh.Close()
	if code(fresh.Start(context.Background())) != "closed" {
		t.Fatal("fresh close")
	}
	// Recheck R2: a process that is not the file's run_as does not start.
	other := localFile(echoSvc("127.0.0.1:0", "echo"))
	other.RunAs, other.RunUID, other.RunGID = true, os.Geteuid()+1, os.Getegid()
	wrong := &Server{Log: slog.New(slog.DiscardHandler), File: other}
	t.Cleanup(wrong.Close)
	if code(wrong.Start(context.Background())) != "run_as_mismatch" {
		t.Fatal("run_as of another uid")
	}
}

func TestFleetGrant(t *testing.T) {
	dir := filepath.Clean(t.TempDir())
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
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
	var clock atomic.Int64
	clock.Store(time.Now().Unix())
	s := start(t, f, func() time.Time { return time.Unix(clock.Load(), 0) })
	if !strings.Contains(s.MetricsText(), `sinetd_degraded{source="fleet",reason="no_lease"} 1`) {
		t.Fatal(s.MetricsText())
	}
	port := freePort(t)
	table := fleetTable(t, port)
	exp := clock.Load() + 100
	frame := grantFrame(t, priv, table, exp, strings.Repeat("a", 31)+"1")
	if code(s.ApplyGrant(os.Getuid()+1, frame)) != "peer_uid" {
		t.Fatal("uid")
	}
	if err := writeFrame(sock, frame); err != nil {
		t.Fatal(err)
	}
	addr := waitAddr(t, s, "echo")
	if addr.(*net.TCPAddr).Port != port || s.Epoch("echo") != 1 || s.Expires() != exp {
		t.Fatalf("addr %v epoch %d exp %d", addr, s.Epoch("echo"), s.Expires())
	}
	if !strings.Contains(s.MetricsText(), `sinetd_degraded{source="fleet",reason=""} 0`) {
		t.Fatal(s.MetricsText())
	}
	if got := dialExchange(t, "tcp", addr.String(), "hi"); got != "hi" {
		t.Fatalf("echo %q", got)
	}
	if code(s.Start(context.Background())) != "started" {
		t.Fatal("second start")
	}
	exp2 := clock.Load() + 200
	renew := grantFrame(t, priv, table, exp2, strings.Repeat("a", 31)+"2")
	if err := s.ApplyGrant(os.Getuid(), renew); err != nil {
		t.Fatal(err)
	}
	if s.Epoch("echo") != 1 || s.LocalAddr("echo").String() != addr.String() || s.Expires() != exp2 {
		t.Fatalf("renew epoch %d addr %v exp %d", s.Epoch("echo"), s.LocalAddr("echo"), s.Expires())
	}
	clock.Store(s.Expires())
	s.Sweep()
	if s.LocalAddr("echo") == nil || s.Expires() != exp2 {
		t.Fatal("equal expiry lapsed")
	}
	clock.Store(exp2 + 1)
	s.Sweep()
	if s.LocalAddr("echo") != nil || s.Expires() != 0 || s.Epoch("echo") != 0 {
		t.Fatal("lapse")
	}
	if !strings.Contains(s.MetricsText(), `sinetd_degraded{source="fleet",reason="lapsed"} 1`) {
		t.Fatal(s.MetricsText())
	}
	rebindExp := clock.Load() + 100
	rebind := grantFrame(t, priv, table, rebindExp, strings.Repeat("a", 31)+"3")
	if err := s.ApplyGrant(os.Getuid(), rebind); err != nil {
		t.Fatal(err)
	}
	again := waitAddr(t, s, "echo")
	if again.(*net.TCPAddr).Port != port || s.Epoch("echo") != 1 {
		t.Fatalf("rebind %v epoch %d", again, s.Epoch("echo"))
	}
	keep := again.String()
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	writeMode(t, pubPath, []byte(base64.StdEncoding.EncodeToString(other)), 0o600)
	if code(s.Reload()) != "control_pubkey_changed" || s.File != f || s.LocalAddr("echo").String() != keep {
		t.Fatal("key change")
	}
	writeMode(t, pubPath, []byte("not-a-key\n"), 0o600)
	if err := s.Reload(); code(err) != "bad_control_pubkey" || errors.Is(err, os.ErrNotExist) || s.File != f || s.LocalAddr("echo").String() != keep {
		t.Fatal(err)
	}
	if err := os.Remove(pubPath); err != nil {
		t.Fatal(err)
	}
	err = s.Reload()
	if code(err) != "bad_control_pubkey" || !errors.Is(err, os.ErrNotExist) || s.File != f || s.LocalAddr("echo").String() != keep {
		t.Fatal(err)
	}
	switched := fmt.Sprintf("version = \"sinetd/1\"\n\n[daemon]\nsource = \"local\"\nupstream_root = %q\ncert_dir = %q\ngrant_socket = %q\n", dir, dir, sock)
	writeMode(t, cfgPath, []byte(switched), 0o644)
	if code(s.Reload()) != "bad_source" || s.File != f || s.LocalAddr("echo").String() != keep {
		t.Fatal("source")
	}
	s.Close()
	if code(s.ApplyGrant(os.Getuid(), rebind)) != "closed" {
		t.Fatal("closed")
	}
}

// fleetTable is a signed table with one service "echo" on port: a proxy to
// an echo upstream, since an exec row needs a uid other than the daemon's
// and only Linux root can drop to one.
func fleetTable(t *testing.T, port int) string {
	t.Helper()
	row := lease.Row{
		Name:          "echo",
		Proto:         "tcp",
		Bind:          "loopback",
		Port:          port,
		Backend:       "proxy",
		UID:           -1,
		GID:           -1,
		Instances:     4,
		Stderr:        "socket",
		ProxyProtocol: "off",
		Upstream:      echoUpstream(t),
		Allow:         []string{"127.0.0.0/8"},
	}
	text, err := lease.Canonical([]lease.Row{row})
	if err != nil {
		t.Fatal(err)
	}
	return text
}

func grantFrame(t *testing.T, priv ed25519.PrivateKey, table string, exp int64, nonce string) []byte {
	t.Helper()
	l, err := lease.Sign(priv, "host-1", table, exp, nonce)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := lease.EncodeFrame(l, table)
	if err != nil {
		t.Fatal(err)
	}
	return frame
}

func writeFrame(path string, frame []byte) error {
	c, err := net.DialTimeout("unix", path, 3*time.Second)
	if err != nil {
		return err
	}
	if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		cerr := c.Close()
		if cerr != nil {
			return cerr
		}
		return err
	}
	n, err := io.Copy(c, strings.NewReader(string(frame)))
	cerr := c.Close()
	if err != nil {
		return err
	}
	if n != int64(len(frame)) {
		return errors.New("short write")
	}
	return cerr
}

func waitAddr(t *testing.T, s *Server, name string) net.Addr {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if a := s.LocalAddr(name); a != nil {
			return a
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("no listener")
	return nil
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}
