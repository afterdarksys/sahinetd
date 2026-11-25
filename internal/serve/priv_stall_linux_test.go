//go:build linux

package serve

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Batch P recheck 2, finding 1: a compromised child must not be able to
// stop the daemon's spawning. When os/exec changed the ids in the forked
// child, a service-uid process looping kill(-1, SIGSTOP) stopped that
// child between its setuid and its exec, with the daemon's spawning thread
// suspended in vfork holding syscall.ForkLock, and no later spawn for any
// service ran again.

// runStopAll is the compromised child: for secs seconds it sends SIGSTOP
// to every process it may signal.
func runStopAll(secs string) {
	d, err := strconv.Atoi(secs)
	if err != nil {
		os.Exit(2)
	}
	end := time.Now().Add(time.Duration(d) * time.Second)
	for time.Now().Before(end) {
		syscall.Kill(-1, syscall.SIGSTOP)
	}
}

// stallHook makes the helper of the service named "stallhelper" run the
// helper's own id change (setIDs) and then stop itself: the state a
// service-uid process can stop a helper in, the service's ids and the
// daemon's caps, before the capability drop and the exec. If it is ever
// continued it carries on as the helper.
func stallHook(args []string) {
	if len(args) < 3 || args[0] != childArg || os.Getenv("SIN_SERVICE") != "stallhelper" {
		return
	}
	uid, uerr := strconv.Atoi(args[1])
	gid, gerr := strconv.Atoi(args[2])
	if uerr != nil || gerr != nil || setIDs(uid, gid) != "" {
		return
	}
	syscall.Kill(os.Getpid(), syscall.SIGSTOP)
}

// killUIDs SIGKILLs every process whose real uid is one of uids, so a test
// that stopped processes leaves none behind.
func killUIDs(uids ...int) {
	for _, uid := range uids {
		for _, pid := range serviceProcs(uid) {
			syscall.Kill(pid, syscall.SIGKILL)
		}
	}
}

// procField is one field of /proc/<pid>/status (or a task's), spaces
// collapsed; "" if unreadable.
func procField(path, key string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(l, ":"); ok && k == key {
			return strings.Join(strings.Fields(v), " ")
		}
	}
	return ""
}

// stoppedHelpers lists the helpers (cmdline carrying childArg) of uid that
// are stopped.
func stoppedHelpers(uid int) []int {
	var out []int
	for _, pid := range serviceProcs(uid) {
		status := fmt.Sprintf("/proc/%d/status", pid)
		if !strings.HasPrefix(procField(status, "State"), "T") {
			continue
		}
		cmd, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		if err == nil && strings.Contains(string(cmd), childArg) {
			out = append(out, pid)
		}
	}
	return out
}

// ask sends one byte to an echo service and reports whether it came back
// within d, retrying until then.
func (fx *privFixture) ask(port int, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Until(deadline))
		if err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		// One attempt may take all the time left: under -race each of the
		// helper and the service starts in about a second.
		c.SetDeadline(deadline)
		_, werr := c.Write([]byte("x"))
		if werr == nil {
			werr = c.(*net.TCPConn).CloseWrite()
		}
		b, rerr := io.ReadAll(c)
		c.Close()
		if werr == nil && rerr == nil && string(b) == "x" {
			return true
		}
	}
	return false
}

// A service-uid process that loops kill(-1, SIGSTOP) while connecting to
// its own service does not stop a second service, of another uid, from
// answering, during the attack or after it; whatever it stopped is ended.
// (The reviewer's vfork probe, as a test.)
func TestPrivilegeStopAllStallsNothing(t *testing.T) {
	setpriv := needPriv(t)
	fx := newPrivFixture(t, 0o700)
	fx.start(t, setpriv, "net_bind_service,setuid,setgid")
	t.Cleanup(func() { killUIDs(childID, childID2) })
	a := fx.execRow("a", fx.port, "echo")
	a.Instances, a.Idle = 40, time.Second
	bPort := freePort(t)
	b := fx.execRow("b", bPort, "echo")
	b.UID, b.GID = childID2, childID2
	if res := fx.grant(t, a, b); !res.OK || res.Listeners != 2 {
		t.Fatalf("%+v\n%s", res, fx.log())
	}
	if !fx.ask(bPort, 5*time.Second) {
		t.Fatalf("b does not answer before the attack\n%s", fx.log())
	}
	attacker := exec.Command(helperBin, "stopall", "8")
	attacker.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: childID, Gid: childID, Groups: []uint32{}}}
	if err := attacker.Start(); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	caught := map[int]bool{}
	go func() {
		defer close(done)
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(fx.port))
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			go func() {
				if c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond); err == nil {
					c.Close()
				}
			}()
			if i%20 == 0 {
				for _, pid := range stoppedHelpers(childID) {
					caught[pid] = true
				}
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	time.Sleep(2 * time.Second)
	mid := fx.ask(bPort, 5*time.Second)
	attacker.Wait()
	close(stop)
	<-done
	if !mid {
		t.Errorf("b did not answer during the attack")
	}
	if !fx.ask(bPort, 5*time.Second) {
		t.Fatalf("b does not answer after the attack\n%s", fx.log())
	}
	t.Logf("helpers seen stopped after their id change: %d", len(caught))
	// What the attacker stopped is ended: a helper by the status deadline,
	// a service by its idle time.
	waitNoService(t, childStatusWait+3*time.Second)
	if strings.Contains(fx.log(), "kill_failed") {
		t.Fatalf("kill_failed:\n%s", fx.log())
	}
	daemonIntact(t, setpriv, fx.pid)
}

// A helper stopped after its id change holds that one connection only:
// every thread already has the service's ids and no groups, another
// service still spawns, and the daemon kills the stopped helper once the
// status deadline passes (child_timeout).
func TestPrivilegeStalledHelperReclaimed(t *testing.T) {
	setpriv := needPriv(t)
	fx := newPrivFixture(t, 0o700)
	fx.start(t, setpriv, "net_bind_service,setuid,setgid")
	t.Cleanup(func() { killUIDs(childID, childID2) })
	stall := fx.execRow("stallhelper", fx.port, "echo")
	bPort := freePort(t)
	b := fx.execRow("b", bPort, "echo")
	b.UID, b.GID = childID2, childID2
	if res := fx.grant(t, stall, b); !res.OK || res.Listeners != 2 {
		t.Fatalf("%+v\n%s", res, fx.log())
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(fx.port)), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start := time.Now()
	var pid int
	for pid == 0 {
		if time.Since(start) > 3*time.Second {
			t.Fatalf("no stopped helper\n%s", fx.log())
		}
		if p := stoppedHelpers(childID); len(p) > 0 {
			pid = p[0]
		}
		time.Sleep(10 * time.Millisecond)
	}
	tasks, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) < 2 {
		t.Fatalf("the helper has %d threads: the all-threads check proves nothing", len(tasks))
	}
	for _, task := range tasks {
		st := filepath.Join(fmt.Sprintf("/proc/%d/task", pid), task.Name(), "status")
		for k, want := range map[string]string{"Uid": "70001 70001 70001 70001", "Gid": "70001 70001 70001 70001", "Groups": ""} {
			if got := procField(st, k); got != want {
				t.Errorf("helper thread %s: %s = %q, want %q", task.Name(), k, got, want)
			}
		}
	}
	// The id change made the helper non-dumpable: its /proc files are
	// root's (fd stands for them; /proc/<pid> itself always shows the
	// euid), so a process of the service's uid cannot trace it or open
	// its memory or fds.
	var st syscall.Stat_t
	if err := syscall.Stat(fmt.Sprintf("/proc/%d/fd", pid), &st); err != nil || st.Uid != 0 {
		t.Errorf("the stopped helper's /proc/%d/fd is uid %d (%v), want 0", pid, st.Uid, err)
	}
	if !fx.ask(bPort, 4*time.Second) {
		t.Fatalf("another service does not spawn while a helper is stopped\n%s", fx.log())
	}
	c.SetDeadline(time.Now().Add(childStatusWait + 3*time.Second))
	if _, err := io.ReadAll(c); err != nil {
		t.Fatalf("the stalled connection was not ended: %v\n%s", err, fx.log())
	}
	if d := time.Since(start); d < childStatusWait-time.Second || d > childStatusWait+2*time.Second {
		t.Errorf("ended after %v", d)
	}
	deadline := time.Now().Add(time.Second)
	for {
		if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); os.IsNotExist(err) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the stopped helper %d is still there: %s", pid, procField(fmt.Sprintf("/proc/%d/status", pid), "State"))
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(fx.log(), "code=child_timeout") || strings.Contains(fx.log(), "kill_failed") {
		t.Fatalf("log:\n%s", fx.log())
	}
	daemonIntact(t, setpriv, fx.pid)
}

// An id the config lists but the supervisor's filter does not is refused
// in the helper with EPERM, reported as drop_denied, and nothing runs.
func TestPrivilegeUnlistedIDDropDenied(t *testing.T) {
	setpriv := needPriv(t)
	if !filtered() {
		t.Skip("the stand-in id filter is amd64 and arm64 only")
	}
	fx := newPrivFixture(t, 0o700)
	fx.start(t, setpriv, "net_bind_service,setuid,setgid")
	if res := fx.grant(t, fx.row(unlistedID, unlistedID)); !res.OK {
		t.Fatalf("%+v\n%s", res, fx.log())
	}
	if b := fx.connect(t); len(b) != 0 {
		t.Fatalf("a child ran: %q", b)
	}
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(fx.log(), "code=drop_denied") {
		if time.Now().After(deadline) {
			t.Fatalf("no drop_denied:\n%s", fx.log())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if n := len(serviceProcs(unlistedID)); n != 0 {
		t.Fatalf("%d processes run as the unlisted id", n)
	}
}

// A root daemon (no supervisor) that is killed outright still takes its
// child with it: the helper's uid change clears the parent-death signal
// os/exec set, and the helper sets it again.
func TestRootDaemonDeathEndsChild(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	t.Cleanup(func() { killUIDs(childID) })
	base, err := os.MkdirTemp("/tmp", "sinetd-root-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	chown(t, base, 0, 0, 0o755)
	run := filepath.Join(base, "run")
	if err := os.Mkdir(run, 0o700); err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(run, "sinetd.pid")
	port := freePort(t)
	cfg := filepath.Join(base, "sinetd.toml")
	writeMode(t, cfg, []byte(fmt.Sprintf("version = \"sinetd/1\"\n\n[daemon]\nsource = \"local\"\npid_file = %q\n\n"+
		"[[service]]\nname = \"block\"\nlisten = \"tcp/127.0.0.1:%d\"\nbackend = \"exec\"\ncommand = [%q, \"block\"]\n"+
		"user = \"%d\"\ngroup = \"%d\"\nallow = [\"127.0.0.0/8\"]\n", pidFile, port, helperBin, childID, childID)), 0o644)
	logf, err := os.Create(filepath.Join(base, "daemon.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer logf.Close()
	daemon := exec.Command(helperBin, "privdaemon", cfg)
	daemon.Stdout, daemon.Stderr = logf, logf
	if err := daemon.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	t.Cleanup(func() {
		if !waited {
			daemon.Process.Kill()
			daemon.Wait()
		}
	})
	logText := func() string { b, _ := os.ReadFile(logf.Name()); return string(b) }
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(pidFile); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("daemon did not start\n%s", logText())
		}
		time.Sleep(20 * time.Millisecond)
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	deadline = time.Now().Add(3 * time.Second)
	for {
		var service bool
		for _, pid := range serviceProcs(childID) {
			b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
			service = service || (strings.Contains(string(b), "block") && !strings.Contains(string(b), childArg))
		}
		if service {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no service child\n%s", logText())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := daemon.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	daemon.Wait()
	waited = true
	waitNoService(t, 2*time.Second)
}
