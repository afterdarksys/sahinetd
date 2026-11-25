//go:build linux

package serve

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/afterdarksys/sinetd/internal/lease"
)

// Batch P recheck 1: the daemon (65532, no CAP_KILL) must still be able to
// kill its children, which run as another uid.

// serviceProcs lists the live pids whose real uid is uid. A zombie is not
// counted: a child the daemon killed and that a dead daemon never reaped
// is reparented, and outside a container init nobody reaps it.
func serviceProcs(uid int) []int {
	ents, _ := os.ReadDir("/proc")
	var out []int
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "status"))
		if err != nil {
			continue
		}
		zombie, match := false, false
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "State:"); ok {
				zombie = strings.HasPrefix(strings.TrimSpace(v), "Z")
			}
			if v, ok := strings.CutPrefix(l, "Uid:"); ok {
				if f := strings.Fields(v); len(f) > 0 && f[0] == strconv.Itoa(uid) {
					match = true
				}
			}
		}
		if match && !zombie {
			out = append(out, pid)
		}
	}
	return out
}

func waitNoService(t *testing.T, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		left := serviceProcs(childID)
		if len(left) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("service-uid processes left: %v", left)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// daemonIntact: after a kill every daemon thread is still 65532 with the
// three caps, and the process is still dumpable: the daemon's uid can read
// /proc/<pid>/exe, which `sinetd reload` needs.
func daemonIntact(t *testing.T, setpriv string, pid int) {
	t.Helper()
	tasks, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
	if err != nil {
		t.Fatal(err)
	}
	for _, task := range tasks {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%s/status", pid, task.Name()))
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(b), "\n") {
			k, v, _ := strings.Cut(l, ":")
			v = strings.Join(strings.Fields(v), " ")
			if (k == "Uid" && v != "65532 65532 65532 65532") || (strings.HasPrefix(k, "Cap") && k != "CapInh" && v != threeCaps && k != "CapBnd") || (k == "CapBnd" && v != threeCaps) {
				t.Errorf("thread %s: %s = %s", task.Name(), k, v)
			}
		}
	}
	// A reader as 65532 with the same caps: the kernel's ptrace access
	// check also wants the reader's permitted set to cover the daemon's,
	// so a capless 65532 is refused whatever the dumpable flag.
	caps := "+net_bind_service,+setuid,+setgid"
	out, err := exec.Command(setpriv, "--reuid=65532", "--regid=65532", "--clear-groups", "--inh-caps="+caps, "--ambient-caps="+caps,
		"readlink", fmt.Sprintf("/proc/%d/exe", pid)).CombinedOutput()
	if err != nil {
		t.Errorf("the daemon uid cannot read /proc/%d/exe (not dumpable): %v %s", pid, err, out)
	}
}

func (fx *privFixture) execRow(name string, port int, mode string) lease.Row {
	return lease.Row{Name: name, Proto: "tcp", Bind: "loopback", Port: port, Backend: "exec", UID: childID, GID: childID,
		Instances: 4, Stderr: "socket", ProxyProtocol: "off", Command: []string{helperBin, mode}, Allow: []string{"127.0.0.0/8"}}
}

// An idle child dies within idle + 1 s, and the daemon is intact after.
func TestPrivilegeIdleChildDies(t *testing.T) {
	setpriv := needPriv(t)
	fx := newPrivFixture(t, 0o700)
	fx.start(t, setpriv, "net_bind_service,setuid,setgid")
	row := fx.execRow("idle", fx.port, "block")
	row.Idle = time.Second
	if res := fx.grant(t, row); !res.OK {
		t.Fatalf("%+v\n%s", res, fx.log())
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(fx.port)), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start := time.Now()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadAll(c); err != nil {
		t.Fatalf("the idle child was not ended: %v\n%s", err, fx.log())
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("ended after %v", d)
	}
	waitNoService(t, time.Second)
	if strings.Contains(fx.log(), "kill_failed") {
		t.Fatalf("kill_failed:\n%s", fx.log())
	}
	daemonIntact(t, setpriv, fx.pid)
}

// A TCP wait service that a new table drops ends its child, which would
// otherwise keep accepting on the old socket.
func TestPrivilegeRemovedWaitServiceEnds(t *testing.T) {
	setpriv := needPriv(t)
	fx := newPrivFixture(t, 0o700)
	fx.start(t, setpriv, "net_bind_service,setuid,setgid")
	row := fx.execRow("wait", fx.port, "hold")
	row.Wait = true
	if res := fx.grant(t, row); !res.OK {
		t.Fatalf("%+v\n%s", res, fx.log())
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(fx.port)), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		t.Fatalf("the wait child did not answer: %v\n%s", err, fx.log())
	}
	if len(serviceProcs(childID)) == 0 {
		t.Fatal("no child running")
	}
	other := lease.Row{Name: "other", Proto: "tcp", Bind: "loopback", Port: freePort(t), Backend: "proxy", UID: -1, GID: -1,
		Instances: 1, Stderr: "socket", ProxyProtocol: "off", Upstream: "127.0.0.1:9", Allow: []string{"127.0.0.0/8"}}
	if res := fx.grant(t, other); !res.OK {
		t.Fatalf("%+v", res)
	}
	if _, err := io.ReadAll(c); err != nil {
		t.Fatalf("the removed service's child kept the connection: %v", err)
	}
	waitNoService(t, 2*time.Second)
	daemonIntact(t, setpriv, fx.pid)
}

// UDP wait with idle: once the child is ended the parent gates the next
// peer again, so a datagram from outside the allow list gets no answer.
func TestPrivilegeUDPWaitRegates(t *testing.T) {
	setpriv := needPriv(t)
	fx := newPrivFixture(t, 0o700)
	fx.start(t, setpriv, "net_bind_service,setuid,setgid")
	row := lease.Row{Name: "udp", Proto: "udp", Bind: "loopback", Port: fx.port, Backend: "exec", UID: childID, GID: childID,
		Wait: true, Idle: time.Second, Instances: 1, Stderr: "socket", ProxyProtocol: "off",
		Command: []string{helperBin, "udpall"}, Allow: []string{"127.0.0.1/32"}}
	if res := fx.grant(t, row); !res.OK {
		t.Fatalf("%+v\n%s", res, fx.log())
	}
	to := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: fx.port}
	ask := func(from string) bool {
		pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(from)})
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		if _, err := pc.WriteTo([]byte("x"), to); err != nil {
			t.Fatal(err)
		}
		pc.SetReadDeadline(time.Now().Add(time.Second))
		var b [8]byte
		_, _, err = pc.ReadFrom(b[:])
		return err == nil
	}
	if !ask("127.0.0.1") {
		t.Fatalf("an allowed peer got no answer\n%s", fx.log())
	}
	time.Sleep(2500 * time.Millisecond)
	if ask("127.0.0.2") {
		t.Fatal("a peer outside the allow list was answered after idle")
	}
	waitNoService(t, time.Second)
}

// After SIGTERM to the daemon no service-uid process is left.
func TestPrivilegeSIGTERMLeavesNoChild(t *testing.T) {
	setpriv := needPriv(t)
	fx := newPrivFixture(t, 0o700)
	fx.start(t, setpriv, "net_bind_service,setuid,setgid")
	if res := fx.grant(t, fx.execRow("block", fx.port, "block")); !res.OK {
		t.Fatalf("%+v", res)
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(fx.port)), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	deadline := time.Now().Add(3 * time.Second)
	for len(serviceProcs(childID)) == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("no child\n%s", fx.log())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := fx.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- fx.cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("daemon did not exit")
	}
	waitNoService(t, 2*time.Second)
}

// Batch P recheck 2, finding 2: the dumpable flag is never set while a
// kill thread is switched to a service's euid; a switched task's /proc
// files would otherwise belong to that uid. Every connection to "fail"
// spawns a helper that cannot exec its program and is then killed through
// the switch, so switches and spawns overlap; meanwhile the test reads
// every daemon thread's euid and the owner of its fd directory.
func TestPrivilegeNeverDumpableWhileSwitched(t *testing.T) {
	setpriv := needPriv(t)
	fx := newPrivFixture(t, 0o700)
	fx.start(t, setpriv, "net_bind_service,setuid,setgid")
	t.Cleanup(func() { killUIDs(childID) })
	noexec := filepath.Join(fx.base, "noexec")
	writeMode(t, noexec, []byte("#!/bin/sh\n"), 0o700)
	row := fx.execRow("fail", fx.port, "echo")
	row.Command, row.Instances = []string{noexec}, 16
	if res := fx.grant(t, row); !res.OK {
		t.Fatalf("%+v\n%s", res, fx.log())
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(fx.port))
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
					c.SetDeadline(time.Now().Add(2 * time.Second))
					io.ReadAll(c)
					c.Close()
				}
			}
		}()
	}
	// Four samplers, each over every thread, for 4 s: a switch lasts a few
	// microseconds.
	taskDir := fmt.Sprintf("/proc/%d/task", fx.pid)
	var mu sync.Mutex
	switched, bad := 0, 0
	var samplers sync.WaitGroup
	for i := 0; i < 4; i++ {
		samplers.Add(1)
		go func() {
			defer samplers.Done()
			for end := time.Now().Add(4 * time.Second); time.Now().Before(end); {
				tasks, err := os.ReadDir(taskDir)
				if err != nil {
					t.Error(err)
					return
				}
				for _, task := range tasks {
					dir := filepath.Join(taskDir, task.Name())
					uid := strings.Fields(procField(filepath.Join(dir, "status"), "Uid"))
					if len(uid) != 4 || uid[1] == strconv.Itoa(daemonID) {
						continue
					}
					var st syscall.Stat_t
					err := syscall.Stat(filepath.Join(dir, "fd"), &st)
					mu.Lock()
					switched++
					if err == nil && st.Uid != 0 && st.Uid != daemonID {
						bad++
						t.Errorf("thread %s with Uid %v: fd owned by %d", task.Name(), uid, st.Uid)
					}
					mu.Unlock()
				}
			}
		}()
	}
	samplers.Wait()
	close(stop)
	wg.Wait()
	kills := strings.Count(fx.log(), "code=exec_not_found")
	t.Logf("kills %d, switched threads seen %d, with service-owned /proc files %d", kills, switched, bad)
	if kills < 100 || switched == 0 {
		t.Fatalf("the test did not exercise the window: %d kills, %d switched samples\n%s", kills, switched, fx.log())
	}
	if strings.Contains(fx.log(), "kill_failed") {
		t.Fatalf("kill_failed")
	}
	daemonIntact(t, setpriv, fx.pid)
}

// If the euid switch cannot be undone, the daemon exits (status 1) rather
// than run on with a thread at the service's euid. The stand-in filter here
// leaves the daemon's own uid out of the uid calls ("norestore").
func TestPrivilegeEUIDNotRestoredExits(t *testing.T) {
	setpriv := needPriv(t)
	if !filtered() {
		t.Skip("the stand-in id filter is amd64 and arm64 only")
	}
	fx := newPrivFixture(t, 0o700)
	fx.mode = "norestore"
	fx.start(t, setpriv, "net_bind_service,setuid,setgid")
	t.Cleanup(func() { killUIDs(childID) })
	row := fx.execRow("idle", fx.port, "block")
	row.Idle = time.Second
	if res := fx.grant(t, row); !res.OK {
		t.Fatalf("%+v\n%s", res, fx.log())
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(fx.port)), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	done := make(chan error, 1)
	go func() { done <- fx.cmd.Wait() }()
	select {
	case err := <-done:
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 1 {
			t.Fatalf("daemon exit: %v\n%s", err, fx.log())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("the daemon ran on after a failed euid restore\n%s", fx.log())
	}
	if !strings.Contains(fx.log(), "code=kill_failed reason=euid_not_restored") {
		t.Fatalf("log:\n%s", fx.log())
	}
	// The kill itself went out before the failed restore.
	waitNoService(t, time.Second)
}
