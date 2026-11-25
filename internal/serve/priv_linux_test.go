//go:build linux

package serve

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/afterdarksys/sinetd/internal/config"
	"github.com/afterdarksys/sinetd/internal/lease"
	"golang.org/x/sys/unix"
)

// Batch P (review 1 H1). These tests run the daemon as sahinit would: uid
// 65532 with net_bind_service, setuid and setgid in its ambient, permitted,
// effective and inheritable sets, the bounding set cut to those three and
// no_new_privs (setpriv stands in for sahinit; it does not install the
// supervisor's id filter). They need root and setpriv.

const (
	daemonID = 65532
	childID  = 70001
	// childID2 is a second service's uid, listed like childID.
	childID2 = 70002
	// unlistedID is in the config's setuid_to and setgid_to but not in
	// the stand-in id filter: the filter refuses it (drop_denied).
	unlistedID = 70003
	// threeCaps is net_bind_service (10), setuid (7) and setgid (6).
	threeCaps = "00000000000004c0"
	zeroCaps  = "0000000000000000"
)

// probeArgs names what the probe child tries to reach, in order.
type probeArgs struct{ run, grant, nonce, pid, metrics, keyOwner, keyGroup string }

func (p probeArgs) list() []string {
	return []string{p.run, p.grant, p.nonce, p.pid, p.metrics, p.keyOwner, p.keyGroup}
}

// runProbe is an exec child that reports, as one JSON object on stdout, its
// identity and capabilities from /proc/self/status, its open fds, and the
// result of each thing it must not be able to do: "ok" or the errno name.
func runProbe(args []string) {
	if len(args) != 7 {
		os.Exit(2)
	}
	p := probeArgs{args[0], args[1], args[2], args[3], args[4], args[5], args[6]}
	out := map[string]string{}
	// The inherited fds: an fd that survived the exec has no
	// close-on-exec flag, while every fd the Go runtime opens for itself
	// (it keeps /sys/fs/cgroup/cpu.max open) has it.
	var fds, detail []string
	for fd := 0; fd < 1024; fd++ {
		if flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err == nil && flags&unix.FD_CLOEXEC == 0 {
			l, _ := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
			fds = append(fds, strconv.Itoa(fd))
			detail = append(detail, strconv.Itoa(fd)+"="+l)
		}
	}
	out["fds"] = strings.Join(fds, ",")
	out["fds_detail"] = strings.Join(detail, ",")
	st, err := os.ReadFile("/proc/self/status")
	if err != nil {
		os.Exit(3)
	}
	for _, l := range strings.Split(string(st), "\n") {
		k, v, ok := strings.Cut(l, ":")
		switch k {
		case "Uid", "Gid", "Groups", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs":
			if ok {
				out[k] = strings.Join(strings.Fields(v), " ")
			}
		}
	}
	res := func(err error) string {
		if err == nil {
			return "ok"
		}
		var errno syscall.Errno
		if errors.As(err, &errno) {
			return unix.ErrnoName(errno)
		}
		return err.Error()
	}
	open := func(path string, flag int) error {
		f, err := os.OpenFile(path, flag, 0o600)
		if err == nil {
			f.Close()
		}
		return err
	}
	dial := func(path string) error {
		c, err := net.DialTimeout("unix", path, time.Second)
		if err == nil {
			c.Close()
		}
		return err
	}
	out["rename_grant"] = res(os.Rename(p.grant, p.grant+".x"))
	out["remove_grant"] = res(os.Remove(p.grant))
	out["dial_grant"] = res(dial(p.grant))
	out["create_in_run"] = res(open(filepath.Join(p.run, "planted"), os.O_CREATE|os.O_WRONLY|os.O_EXCL))
	out["write_pid"] = res(open(p.pid, os.O_WRONLY))
	out["write_nonce"] = res(open(p.nonce, os.O_WRONLY))
	out["read_nonce"] = res(open(p.nonce, os.O_RDONLY))
	out["dial_metrics"] = res(dial(p.metrics))
	out["read_key_owner"] = res(open(p.keyOwner, os.O_RDONLY))
	out["read_key_group"] = res(open(p.keyGroup, os.O_RDONLY))
	ppid := os.Getppid()
	out["ppid"] = strconv.Itoa(ppid)
	out["signal_daemon"] = res(unix.Kill(ppid, 0))
	out["term_daemon"] = res(unix.Kill(ppid, syscall.SIGTERM))
	out["setuid_daemon"] = res(unix.Setresuid(daemonID, daemonID, daemonID))
	out["setuid_root"] = res(unix.Setresuid(0, 0, 0))
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		os.Exit(5)
	}
}

// runPrivDaemon is the daemon under test: it leaves one descriptor open
// without close-on-exec, as a careless parent might, then runs cfg. With
// mode "norestore" the stand-in id filter leaves the daemon's own uid out
// of the uid calls, so the kill thread cannot switch its euid back.
func runPrivDaemon(cfg string, mode ...string) {
	if _, err := syscall.Dup(2); err != nil {
		os.Exit(4)
	}
	uids := []uint32{daemonID, childID, childID2}
	if len(mode) == 1 && mode[0] == "norestore" {
		uids = []uint32{childID, childID2}
	}
	if err := installIDFilter(uids, []uint32{daemonID, childID, childID2}); err != nil {
		fmt.Fprintln(os.Stderr, "id filter", err)
		os.Exit(6)
	}
	f, err := config.Load(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "load", Code(err))
		os.Exit(3)
	}
	if err := (&Server{File: f}).Run(nil); err != nil {
		fmt.Fprintln(os.Stderr, "run", Code(err))
		os.Exit(5)
	}
}

// installIDFilter stands in for sahinit's id filter (sash-init-caps
// internal/sandbox/idfilter_linux.go), on every thread: setuid, setreuid,
// setresuid and setfsuid may only name one of uids or -1, the gid calls one
// of gids or -1, and setgroups may only clear the list; anything else is
// EPERM, and another architecture is killed. It leaves out the namespace
// rules, which sinetd never exercises. amd64 and arm64 only, as sahinit's;
// elsewhere it installs nothing.
func installIDFilter(uids, gids []uint32) error {
	var audit uint32
	switch runtime.GOARCH {
	case "amd64":
		audit = unix.AUDIT_ARCH_X86_64
	case "arm64":
		audit = unix.AUDIT_ARCH_AARCH64
	default:
		return nil
	}
	const (
		ld   = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		jeq  = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		ret  = unix.BPF_RET | unix.BPF_K
		perm = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
	)
	prog := []unix.SockFilter{
		{Code: ld, K: 4},
		{Code: jeq, K: audit, Jt: 1},
		{Code: ret, K: unix.SECCOMP_RET_KILL_PROCESS},
		{Code: ld, K: 0},
	}
	block := func(nr uint32, nargs int, ids []uint32) {
		var body []unix.SockFilter
		for i := 0; i < nargs; i++ {
			body = append(body, unix.SockFilter{Code: ld, K: uint32(16 + 8*i)})
			for j, id := range ids {
				body = append(body, unix.SockFilter{Code: jeq, K: id, Jt: uint8(len(ids) - j)})
			}
			body = append(body, unix.SockFilter{Code: ret, K: perm})
		}
		body = append(body, unix.SockFilter{Code: ret, K: unix.SECCOMP_RET_ALLOW})
		prog = append(prog, unix.SockFilter{Code: jeq, K: nr, Jf: uint8(len(body))})
		prog = append(prog, body...)
	}
	u := append(append([]uint32{}, uids...), 0xffffffff)
	g := append(append([]uint32{}, gids...), 0xffffffff)
	block(unix.SYS_SETUID, 1, u)
	block(unix.SYS_SETREUID, 2, u)
	block(unix.SYS_SETRESUID, 3, u)
	block(unix.SYS_SETFSUID, 1, u)
	block(unix.SYS_SETGID, 1, g)
	block(unix.SYS_SETREGID, 2, g)
	block(unix.SYS_SETRESGID, 3, g)
	block(unix.SYS_SETFSGID, 1, g)
	block(unix.SYS_SETGROUPS, 1, []uint32{0})
	prog = append(prog, unix.SockFilter{Code: ret, K: unix.SECCOMP_RET_ALLOW})
	fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	_, _, e := unix.RawSyscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&fprog)))
	runtime.KeepAlive(prog)
	if e != 0 {
		return e
	}
	return nil
}

type privFixture struct {
	base, bin, cfg, sock, logPath string
	probe                         probeArgs
	priv                          ed25519.PrivateKey
	port                          int
	pid                           int
	cmd                           *exec.Cmd
	nonce                         int
	// mode is passed to runPrivDaemon.
	mode string
}

func needPriv(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root to start a daemon as 65532 with capabilities")
	}
	sp, err := exec.LookPath("setpriv")
	if err != nil {
		t.Skip("needs setpriv")
	}
	// Docker lets anyone bind below 1024; put the kernel default back so
	// the daemon's low port needs net_bind_service.
	const knob = "/proc/sys/net/ipv4/ip_unprivileged_port_start"
	old, err := os.ReadFile(knob)
	if err != nil {
		t.Fatalf("%s: %v", knob, err)
	}
	if strings.TrimSpace(string(old)) != "1024" {
		if err := os.WriteFile(knob, []byte("1024\n"), 0o644); err != nil {
			t.Fatalf("%s: %v", knob, err)
		}
		t.Cleanup(func() { os.WriteFile(knob, old, 0o644) })
	}
	return sp
}

func chown(t *testing.T, path string, uid, gid int, mode os.FileMode) {
	t.Helper()
	if err := os.Chown(path, uid, gid); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// lowPort is a free TCP port below 1024 on loopback.
func lowPort(t *testing.T) int {
	t.Helper()
	for p := 900; p < 1024; p++ {
		ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p)))
		if err == nil {
			ln.Close()
			return p
		}
	}
	t.Fatal("no free low port")
	return 0
}

// newPrivFixture lays out a daemon as the README specifies: config, keys
// and control key under a root-owned etc, state in a run directory owned by
// 65532 with mode 0700, and the daemon binary in a public directory.
func newPrivFixture(t *testing.T, runMode os.FileMode) *privFixture {
	t.Helper()
	base, err := os.MkdirTemp("/tmp", "sinetd-priv-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	chown(t, base, 0, 0, 0o755)
	etc, run := filepath.Join(base, "etc"), filepath.Join(base, "run")
	for _, d := range []string{etc, run} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	chown(t, run, daemonID, daemonID, runMode)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(base, "sinetd.test")
	if err := copyFile(self, bin); err != nil {
		t.Fatal(err)
	}
	chown(t, bin, 0, 0, 0o755)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(etc, "control.pub")
	writeMode(t, pubPath, []byte(base64.StdEncoding.EncodeToString(pub)), 0o644)
	_, keyPEM := testCert(t)
	keyOwner, keyGroup := filepath.Join(etc, "owner.key"), filepath.Join(etc, "group.key")
	writeMode(t, keyOwner, keyPEM, 0o600)
	chown(t, keyOwner, daemonID, daemonID, 0o600)
	writeMode(t, keyGroup, keyPEM, 0o640)
	chown(t, keyGroup, 0, daemonID, 0o640)
	nonces := filepath.Join(run, "nonces")
	writeState(t, nonces, lease.State{Key: keyFP(pub), Host: "host-1"})
	chown(t, nonces, daemonID, daemonID, 0o600)
	fx := &privFixture{base: base, bin: bin, sock: filepath.Join(run, "grant.sock"), priv: priv, port: lowPort(t),
		logPath: filepath.Join(base, "daemon.log")}
	fx.probe = probeArgs{run: run, grant: fx.sock, nonce: nonces, pid: filepath.Join(run, "sinetd.pid"),
		metrics: filepath.Join(run, "metrics.sock"), keyOwner: keyOwner, keyGroup: keyGroup}
	fx.cfg = filepath.Join(etc, "sinetd.toml")
	body := fmt.Sprintf("version = \"sinetd/1\"\n\n[daemon]\nsource = \"fleet\"\nhost_id = \"host-1\"\ncontrol_pub_file = %q\n"+
		"grant_socket = %q\nnonce_file = %q\npid_file = %q\nmetrics = %q\ncert_dir = %q\nupstream_root = %q\n"+
		"run_as = \"%d:%d\"\nsetuid_to = [%d, %d, %d]\nsetgid_to = [%d, %d, %d]\n",
		pubPath, fx.sock, nonces, fx.probe.pid, "unix:"+fx.probe.metrics, etc, run, daemonID, daemonID,
		childID, childID2, unlistedID, childID, childID2, unlistedID)
	writeMode(t, fx.cfg, []byte(body), 0o644)
	return fx
}

// start runs the daemon through setpriv with caps (comma-separated cap
// names) and waits for its pid file.
func (fx *privFixture) start(t *testing.T, setpriv, caps string) {
	t.Helper()
	plus := "+" + strings.ReplaceAll(caps, ",", ",+")
	logf, err := os.Create(fx.logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer logf.Close()
	cmd := exec.Command(setpriv, "--reuid="+strconv.Itoa(daemonID), "--regid="+strconv.Itoa(daemonID), "--clear-groups",
		"--inh-caps="+plus, "--ambient-caps="+plus, "--bounding-set=-all,"+plus, "--no-new-privs",
		fx.bin, "privdaemon", fx.cfg, fx.mode)
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	fx.cmd = cmd
	t.Cleanup(func() {
		cmd.Process.Signal(syscall.SIGTERM)
		done := make(chan struct{})
		go func() { cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			cmd.Process.Kill()
			<-done
		}
	})
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(fx.probe.pid); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
				fx.pid = pid
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("daemon did not start: %s", fx.log())
}

func (fx *privFixture) log() string {
	b, _ := os.ReadFile(fx.logPath)
	return string(b)
}

// row is the exec service the tests grant: the probe on a low port.
func (fx *privFixture) row(uid, gid int) lease.Row {
	return lease.Row{Name: "probe", Proto: "tcp", Bind: "loopback", Port: fx.port, Backend: "exec",
		UID: uid, GID: gid, Instances: 4, Stderr: "socket", ProxyProtocol: "off",
		Command: append([]string{helperBin, "probe"}, fx.probe.list()...), Allow: []string{"127.0.0.0/8"}}
}

// grant signs rows and delivers them on the grant socket as root, and
// returns the daemon's receipt.
func (fx *privFixture) grant(t *testing.T, rows ...lease.Row) GrantResult {
	t.Helper()
	table, err := lease.Canonical(rows)
	if err != nil {
		t.Fatal(err)
	}
	fx.nonce++
	frame := grantFrame(t, fx.priv, table, time.Now().Unix()+250, fmt.Sprintf("%032x", fx.nonce))
	c, err := net.DialTimeout("unix", fx.sock, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write(frame); err != nil {
		t.Fatal(err)
	}
	var n [4]byte
	if _, err := io.ReadFull(c, n[:]); err != nil {
		t.Fatalf("receipt: %v\n%s", err, fx.log())
	}
	body := make([]byte, binary.BigEndian.Uint32(n[:]))
	if _, err := io.ReadFull(c, body); err != nil {
		t.Fatal(err)
	}
	var res GrantResult
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatal(err)
	}
	return res
}

// connect reads what the probe child writes on one connection.
func (fx *privFixture) connect(t *testing.T) []byte {
	t.Helper()
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(fx.port)), 3*time.Second)
	if err != nil {
		t.Fatalf("%v\n%s", err, fx.log())
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	b, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// filtered reports whether the fixture installs the stand-in id filter.
func filtered() bool { return runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64" }

func procStatus(t *testing.T, pid int) map[string]string {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(l, ":"); ok {
			out[k] = strings.Join(strings.Fields(v), " ")
		}
	}
	return out
}

// The privilege model end to end: a child of a daemon holding the three
// caps runs as its service ids with no groups and no capability, cannot
// touch the daemon's state, keys or process, and inherits only fds 0 to 2;
// every row that would run as the daemon or root is refused at apply; the
// daemon still binds a low port and serves the next connection.
func TestPrivilegeModel(t *testing.T) {
	setpriv := needPriv(t)
	// 0700 is the default layout; 0711 lets upstream servers reach
	// sockets beneath it, and then the files' own modes must hold.
	for _, mode := range []os.FileMode{0o700, 0o711} {
		t.Run(fmt.Sprintf("run_%o", mode), func(t *testing.T) { privilegeModel(t, setpriv, mode) })
	}
}

func privilegeModel(t *testing.T, setpriv string, runMode os.FileMode) {
	fx := newPrivFixture(t, runMode)
	fx.start(t, setpriv, "net_bind_service,setuid,setgid")
	ds := procStatus(t, fx.pid)
	for _, k := range []string{"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"} {
		if ds[k] != threeCaps {
			t.Fatalf("the emulated supervisor did not give the daemon the three caps: %s=%s", k, ds[k])
		}
	}
	if ds["Uid"] != "65532 65532 65532 65532" || ds["NoNewPrivs"] != "1" {
		t.Fatalf("daemon %v", ds)
	}
	if filtered() && ds["Seccomp"] != "2" {
		t.Fatalf("the stand-in id filter is not on: Seccomp %s", ds["Seccomp"])
	}
	// Rows that would run as the daemon or as root, or outside setuid_to
	// and setgid_to, are refused at apply and open nothing.
	for _, tc := range []struct {
		uid, gid int
		want     string
	}{
		{-1, -1, "drop_required"},
		{daemonID, childID, "drop_required"},
		{childID, daemonID, "drop_required"},
		{0, childID, "root_refused"},
		{childID, 0, "root_refused"},
		{unlistedID + 1, childID, "id_unlisted"},
		{childID, unlistedID + 1, "id_unlisted"},
	} {
		if res := fx.grant(t, fx.row(tc.uid, tc.gid)); res.OK || res.Error != tc.want || res.Listeners != 0 {
			t.Errorf("row %d:%d: %+v, want %s", tc.uid, tc.gid, res, tc.want)
		}
	}
	if res := fx.grant(t, fx.row(childID, childID)); !res.OK || res.Listeners != 1 {
		t.Fatalf("good row: %+v\n%s", res, fx.log())
	}
	for i := 0; i < 2; i++ {
		raw := fx.connect(t)
		var got map[string]string
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatalf("connection %d: %q\n%s", i, raw, fx.log())
		}
		want := map[string]string{
			"Uid": "70001 70001 70001 70001", "Gid": "70001 70001 70001 70001", "Groups": "",
			"CapInh": zeroCaps, "CapPrm": zeroCaps, "CapEff": zeroCaps, "CapAmb": zeroCaps,
			// The bounding set stays the daemon's: dropping it needs
			// CAP_SETPCAP, which the daemon does not hold.
			"CapBnd": threeCaps, "NoNewPrivs": "1",
			"fds":          "0,1,2",
			"rename_grant": "EACCES", "remove_grant": "EACCES", "dial_grant": "EACCES",
			"create_in_run": "EACCES", "write_pid": "EACCES", "write_nonce": "EACCES",
			"read_nonce": "EACCES", "dial_metrics": "EACCES",
			"read_key_owner": "EACCES", "read_key_group": "EACCES",
			"ppid": strconv.Itoa(fx.pid), "signal_daemon": "EPERM", "term_daemon": "EPERM",
			"setuid_daemon": "EPERM", "setuid_root": "EPERM",
		}
		for k, v := range want {
			if got[k] != v {
				t.Errorf("connection %d: %s = %q, want %q", i, k, got[k], v)
			}
		}
	}
	if err := syscall.Kill(fx.pid, 0); err != nil {
		t.Fatalf("daemon gone: %v", err)
	}
	if ds := procStatus(t, fx.pid); ds["CapEff"] != threeCaps {
		t.Fatalf("daemon lost its caps: %s", ds["CapEff"])
	}
	// Spawning dropped children did not leave the daemon non-dumpable.
	daemonIntact(t, setpriv, fx.pid)
}

// The low port is real: without net_bind_service the grant cannot bind it.
func TestPrivilegeLowPortNeedsCap(t *testing.T) {
	setpriv := needPriv(t)
	fx := newPrivFixture(t, 0o700)
	fx.start(t, setpriv, "setuid,setgid")
	if res := fx.grant(t, fx.row(childID, childID)); res.OK || res.Listeners != 0 {
		t.Fatalf("bound a low port without net_bind_service: %+v", res)
	}
}

// Without setuid and setgid the drop fails at the first connection with a
// stable code, and the service never runs.
func TestPrivilegeDropDenied(t *testing.T) {
	setpriv := needPriv(t)
	fx := newPrivFixture(t, 0o700)
	fx.start(t, setpriv, "net_bind_service")
	if res := fx.grant(t, fx.row(childID, childID)); !res.OK {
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
}

// A root daemon (no supervisor, no no_new_privs) still gives its children
// no capability, no groups, no_new_privs and only fds 0 to 2.
func TestChildOfRootDaemon(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to drop a child to 65534")
	}
	svc := echoSvc("127.0.0.1:0", "echo")
	dir := t.TempDir()
	svc.Command = []string{helperBin, "probe", dir, "/nonexistent", "/nonexistent", "/nonexistent", "/nonexistent", "/nonexistent", "/nonexistent"}
	s := start(t, localFile(svc), nil)
	var got map[string]string
	raw := dialExchange(t, "tcp", waitAddr(t, s, "echo").String(), "")
	if err := json.Unmarshal([]byte(raw), &got); err != nil {
		t.Fatalf("%q", raw)
	}
	for k, v := range map[string]string{"Uid": "65534 65534 65534 65534", "Gid": "65534 65534 65534 65534", "Groups": "",
		"CapInh": zeroCaps, "CapPrm": zeroCaps, "CapEff": zeroCaps, "CapAmb": zeroCaps, "NoNewPrivs": "1", "fds": "0,1,2",
		"setuid_root": "EPERM"} {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
}

// childRun runs this test binary as the exec helper with args and returns
// what it wrote on its status pipe and its exit error.
func childRun(t *testing.T, cred *syscall.Credential, args ...string) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(selfExe)
	cmd.Args = append([]string{"sinetd", childArg}, args...)
	cmd.ExtraFiles = []*os.File{w}
	cmd.Env = []string{}
	var out bytes.Buffer
	cmd.Stdout = &out
	if cred != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	w.Close()
	b, rerr := io.ReadAll(r)
	r.Close()
	if rerr != nil {
		t.Fatal(rerr)
	}
	return string(b), cmd.Wait()
}

// The helper refuses before it execs: uid or gid 0, a malformed argv, an
// unknown groups mode, and in "keep" mode (the lab) ids that are not the
// ones it was told; a missing program is exec_not_found; a good call execs
// and leaves the status pipe empty. In "none" mode it takes the ids
// itself: as root it clears leftover groups and succeeds, and without
// CAP_SETGID it is drop_denied.
func TestChildHelperRefuses(t *testing.T) {
	type tc struct {
		args []string
		want string
	}
	common := func(u, g, mode string) []tc {
		return []tc{
			{[]string{"0", g, mode, "--", "/bin/true"}, "root_refused"},
			{[]string{u, "0", mode, "--", "/bin/true"}, "root_refused"},
			{[]string{u, g, mode, "/bin/true"}, "bad_argv"},
			{[]string{u, g, "some", "--", "/bin/true"}, "drop_failed"},
			{[]string{u, g, mode, "--", "/nonexistent/x"}, "exec_not_found"},
			{[]string{u, g, mode, "--", "/bin/true"}, ""},
		}
	}
	var cases []tc
	if os.Geteuid() == 0 {
		cases = append(common("65534", "65534", "none"),
			// keep: root is not 65534.
			tc{[]string{"65534", "65534", "keep", "--", "/bin/true"}, "drop_failed"})
	} else {
		uid, gid := os.Geteuid(), os.Getegid()
		u, g := strconv.Itoa(uid), strconv.Itoa(gid)
		cases = append(common(u, g, "keep"),
			tc{[]string{strconv.Itoa(uid + 1), g, "keep", "--", "/bin/true"}, "drop_failed"},
			tc{[]string{u, strconv.Itoa(gid + 1), "keep", "--", "/bin/true"}, "drop_failed"},
			tc{[]string{u, g, "none", "--", "/bin/true"}, "drop_denied"})
	}
	for _, c := range cases {
		got, err := childRun(t, nil, c.args...)
		if got != c.want || (c.want == "") != (err == nil) {
			t.Errorf("%v: status %q err %v, want %q", c.args, got, err, c.want)
		}
	}
	if os.Geteuid() == 0 {
		// Groups the helper started with are cleared in "none" mode.
		keep := &syscall.Credential{Uid: 0, Gid: 0, Groups: []uint32{65533}}
		if got, err := childRun(t, keep, "65534", "65534", "none", "--", "/bin/true"); got != "" || err != nil {
			t.Errorf("supplementary group: %q %v", got, err)
		}
	}
}

// A service whose program is missing fails with the helper's code, and
// runs nothing.
func TestRunChildReportsHelperCode(t *testing.T) {
	svc := echoSvc("127.0.0.1:0", "echo")
	svc.Command = []string{"/nonexistent/program"}
	s := start(t, localFile(), nil)
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.runChild(s.ctx, svc, null, "-", "-"); code(err) != "exec_not_found" {
		t.Fatalf("%v", err)
	}
}

// Every fd the daemon holds once it serves is close-on-exec (review 1 H2,
// L6, batch P): the helper would mark a stray one, but the daemon must not
// rely on it.
func TestDaemonFDsCloseOnExec(t *testing.T) {
	certPEM, keyPEM := testCert(t)
	tlsSvc := echoSvc("127.0.0.2:0", "echo")
	tlsSvc.Name, tlsSvc.TLS, tlsSvc.CertPEM, tlsSvc.KeyPEM = "tls", true, certPEM, keyPEM
	udp := echoSvc("127.0.0.3:0", "udp")
	udp.Name, udp.Proto, udp.Wait, udp.Idle = "udp", "udp", true, time.Second
	f := localFile(echoSvc("127.0.0.1:0", "echo"), tlsSvc, udp)
	f.MetricsNet, f.MetricsAddr = "unix", shortSock(t, "metrics")
	s := start(t, f, nil)
	c, err := net.Dial("tcp", waitAddr(t, s, "echo").String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	names, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		fd, err := strconv.Atoi(n.Name())
		if err != nil || fd <= 2 {
			continue
		}
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if err != nil {
			continue // the directory fd itself, closed by now
		}
		if flags&unix.FD_CLOEXEC == 0 {
			target, _ := os.Readlink("/proc/self/fd/" + n.Name())
			t.Errorf("fd %d (%s) is not close-on-exec", fd, target)
		}
	}
}
