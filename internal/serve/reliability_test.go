package serve

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/afterdarksys/sinetd/internal/config"
	"github.com/afterdarksys/sinetd/internal/lease"
	"github.com/afterdarksys/sinetd/internal/policy"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fleetFixture(t *testing.T) (*Server, ed25519.PrivateKey, string, string) {
	t.Helper()
	dir := t.TempDir()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "a.pub")
	writeMode(t, key, []byte(base64.StdEncoding.EncodeToString(pub)), 0600)
	path := filepath.Join(dir, "config.toml")
	sock := shortSock(t, "reliability")
	body := fmt.Sprintf("version=\"sinetd/1\"\n[daemon]\nsource=\"fleet\"\nhost_id=\"host-1\"\ncontrol_pub_file=%q\ngrant_socket=%q\nnonce_file=%q\n", key, sock, warmNonces(t, dir))
	writeMode(t, path, []byte(body), 0600)
	f, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return start(t, f, nil), priv, sock, body
}

func TestReloadChecksCandidateKeyPath(t *testing.T) {
	s, _, _, body := fleetFixture(t)
	key := filepath.Join(filepath.Dir(s.File.Path), "b.pub")
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	writeMode(t, key, []byte(base64.StdEncoding.EncodeToString(pub)), 0600)
	writeMode(t, s.File.Path, []byte(strings.Replace(body, s.File.ControlPub, key, 1)), 0600)
	old := s.File
	if err := s.Reload(); code(err) != "control_pubkey_changed" {
		t.Fatalf("got %v", err)
	}
	if s.File != old {
		t.Fatal("changed config committed")
	}
}

func TestUDPReadCancelled(t *testing.T) {
	up, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	s := start(t, localFile(), nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	lim := policy.NewLim(1, 0, 0)
	lim.Admit(time.Now())
	done := make(chan struct{})
	go func() {
		s.proxyDatagram(ctx, view{svc: config.Service{Name: "test", Upstream: up.LocalAddr().String()}, lim: lim}, pc, pc.LocalAddr(), []byte("x"))
		close(done)
	}()
	up.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 10)
	_, _, err = up.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("UDP read survived cancellation")
	}
	if lim.Admit(time.Now()) != policy.Accept {
		t.Fatal("instance not released")
	}
}

func grantReceipt(t *testing.T, sock string, frame []byte) GrantResult {
	t.Helper()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if err := writeFull(c, frame); err != nil {
		t.Fatal(err)
	}
	response, err := lease.ReadFrame(c)
	if err != nil {
		t.Fatal(err)
	}
	var receipt GrantResult
	if err := json.Unmarshal(response[4:], &receipt); err != nil {
		t.Fatal(err)
	}
	return receipt
}

func TestGrantReceipts(t *testing.T) {
	s, priv, sock, _ := fleetFixture(t)
	table := fleetTable(t, freePort(t))
	exp := time.Now().Unix() + 100
	frame := grantFrame(t, priv, table, exp, strings.Repeat("1", 32))
	a := grantReceipt(t, sock, frame)
	if !a.OK || a.Generation != 1 || a.Listeners != 1 || len(a.InstanceID) != 32 || a.ExpiresUnix != exp {
		t.Fatalf("%+v", a)
	}
	if a.TableSHA256 != fmt.Sprintf("%x", lease.TableHash(table)) {
		t.Fatal("wrong table hash")
	}
	b := grantReceipt(t, sock, grantFrame(t, priv, table, exp+1, strings.Repeat("2", 32)))
	if !b.OK || b.Generation != a.Generation || b.InstanceID != a.InstanceID {
		t.Fatalf("renew %+v", b)
	}
	replay := grantReceipt(t, sock, frame)
	if replay.OK || replay.Error != "replay" || replay.Generation != a.Generation {
		t.Fatalf("replay %+v", replay)
	}
	empty, err := lease.Canonical(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := grantReceipt(t, sock, grantFrame(t, priv, empty, exp, strings.Repeat("3", 32)))
	if !c.OK || c.Generation != 2 || c.Listeners != 0 || s.LocalAddr("echo") != nil {
		t.Fatalf("remove %+v", c)
	}
	expired := grantReceipt(t, sock, grantFrame(t, priv, table, time.Now().Unix()-1, strings.Repeat("4", 32)))
	if expired.OK || expired.Error != "expired" || expired.Generation != 2 {
		t.Fatalf("expired %+v", expired)
	}
}

func TestFailedReplacementKeepsGeneration(t *testing.T) {
	s := start(t, localFile(echoSvc("127.0.0.1:0", "echo")), nil)
	before := s.LocalAddr("echo")
	g := s.grantResult(nil).Generation
	svc := s.File.Services[0]
	svc.Wait = true
	if err := s.applyServices([]config.Service{svc}); code(err) != "restart_required" {
		t.Fatal(err)
	}
	if s.LocalAddr("echo").String() != before.String() || s.grantResult(nil).Generation != g {
		t.Fatal("failed replacement changed generation")
	}
}

func TestUDPDefaultTimeout(t *testing.T) {
	if testing.Short() {
		t.Skip("default timeout takes five seconds")
	}
	up, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	s := start(t, localFile(), nil)
	lim := policy.NewLim(1, 0, 0)
	lim.Admit(time.Now())
	done := make(chan struct{})
	go func() {
		s.proxyDatagram(context.Background(), view{svc: config.Service{Name: "test", Upstream: up.LocalAddr().String()}, lim: lim}, pc, pc.LocalAddr(), []byte("x"))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(7 * time.Second):
		t.Fatal("default deadline missing")
	}
	if lim.Admit(time.Now()) != policy.Accept {
		t.Fatal("instance leak")
	}
}

// Recheck 2, item 2: a reload whose file names another run_as is
// run_as_mismatch, and the running generation and file stay.
func TestReloadRefusesOtherRunAs(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sinetd.toml")
	svc := fmt.Sprintf("[[service]]\nname = \"echo\"\nlisten = \"tcp/127.0.0.1:0\"\nbackend = \"exec\"\ncommand = [%q, \"echo\"]\nallow = [\"127.0.0.0/8\"]\n%s", helperBin, childUser())
	body := func(uid int) []byte {
		return []byte(fmt.Sprintf("version = \"sinetd/1\"\n\n[daemon]\nsource = \"local\"\n%srun_as = \"%d:%d\"\n\n%s", labLine, uid, os.Getegid(), svc))
	}
	writeMode(t, path, body(os.Geteuid()), 0o644)
	f, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	s := start(t, f, nil)
	addr := s.LocalAddr("echo").String()
	g := s.grantResult(nil).Generation
	writeMode(t, path, body(os.Geteuid()+1), 0o644)
	if err := s.Reload(); code(err) != "run_as_mismatch" {
		t.Fatalf("reload naming another run_as: %v", err)
	}
	if s.File != f || s.LocalAddr("echo").String() != addr || s.grantResult(nil).Generation != g {
		t.Fatal("the refused reload changed the running generation")
	}
}
