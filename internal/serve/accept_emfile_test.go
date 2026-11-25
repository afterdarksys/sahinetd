//go:build linux

package serve

import (
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

// Review 1 M3: after an accept fails with EMFILE, the service accepts again
// once the fd pressure clears. Linux only: it lowers RLIMIT_NOFILE for the
// test process.
func TestServiceAcceptSurvivesEMFILE(t *testing.T) {
	s := start(t, localFile(echoSvc("127.0.0.1:0", "echo")), nil)
	addr := waitAddr(t, s, "echo").String()
	if got := dialExchange(t, "tcp", addr, "a"); got != "a" {
		t.Fatal("baseline")
	}
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &old); err != nil {
		t.Fatal(err)
	}
	lim := old
	lim.Cur = 128
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
		t.Skip(err)
	}
	var hoard []*os.File
	for {
		f, err := os.Open("/dev/null")
		if err != nil {
			break
		}
		hoard = append(hoard, f)
	}
	hoard[len(hoard)-1].Close()
	hoard = hoard[:len(hoard)-1]
	c, _ := net.Dial("tcp", addr) // takes the last fd: the server's accept sees EMFILE
	time.Sleep(600 * time.Millisecond)
	for _, f := range hoard {
		f.Close()
	}
	if c != nil {
		c.Close()
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &old); err != nil {
		t.Fatal(err)
	}
	c2, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	c2.SetDeadline(time.Now().Add(3 * time.Second))
	io.WriteString(c2, "z")
	c2.(*net.TCPConn).CloseWrite()
	if b, err := io.ReadAll(c2); string(b) != "z" {
		t.Fatalf("after the fd pressure cleared: %q %v", b, err)
	}
}
