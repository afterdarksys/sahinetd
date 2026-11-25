//go:build linux

package serve

import (
	"errors"
	"math"
	"os"
	"runtime"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// Threats: under sahinit the daemon holds net_bind_service, setuid and
// setgid in its ambient set, and the kernel keeps ambient, permitted and
// effective capabilities across a change between two non-zero uids, so a
// child that only changes its uid still holds all three (verified,
// docs/plans/2026-11-25-sinetd-review-1-contract.md, batch P). Clearing
// only the daemon's ambient and inheritable sets is not enough: a service
// binary with file capabilities would keep the ones the daemon's permitted
// set holds, even under no_new_privs. So every child starts as this helper
// (the sinetd binary itself, argv[1] childArg), forked with no credential
// change: until the helper's exec the forked child is the daemon's uid,
// which no service process can signal. (When os/exec changed the ids in the
// forked child, a service-uid process could SIGSTOP it between its setuid
// and its exec, while the daemon's spawning thread waited in vfork holding
// syscall.ForkLock, and no later spawn for any service ever ran: recheck 2
// of batch P, finding 1.) The helper itself clears its groups and sets its
// gid then its uid, real, effective and saved, with Go's all-threads calls,
// so the id change applies to the whole process or the runtime ends it;
// EPERM, from a missing capability or the supervisor's id filter, is
// drop_denied. Then, on one locked thread, it checks every id and the empty
// group list, clears keepcaps, the ambient set and the inheritable,
// permitted and effective sets, sets no_new_privs, checks the result, marks
// every fd above 2 close-on-exec, and execs the service from that thread;
// the exec ends every other thread, so the service gets exactly that
// thread's checked state. Any failure writes a code to fd 3 and exits 127
// without running the service. Before its id change the helper reads only
// its argv, which the daemon wrote, and parses no environment of its own
// (the environment is the daemon's fixed SIN_* set). After it a
// service-uid process can stop or kill the helper, which stalls or ends
// only that connection: the daemon gives up after childStatus's deadline
// and kills it. It cannot trace or open it: the uid change made the helper
// non-dumpable until its exec. Not done: the bounding set stays the
// daemon's (sahinit cuts it to the three granted caps); dropping it needs
// CAP_SETPCAP, which the daemon does not hold. With every other set empty
// and no_new_privs set, no exec can gain a capability from it. The helper
// does not restrict files beyond the daemon's Landlock domain.

const (
	childArg = "__sinetd_child"
	// childStatusFD is where a failing helper writes its code. A
	// successful exec closes it, so the daemon reads end of file.
	childStatusFD = 3
	// selfExe is the running daemon's own executable.
	selfExe = "/proc/self/exe"
)

// ChildMain runs the exec helper when args (os.Args[1:]) start with
// childArg, and then never returns. Otherwise it returns at once. It must
// run before anything else in main.
func ChildMain(args []string) {
	if len(args) == 0 || args[0] != childArg {
		return
	}
	runtime.LockOSThread()
	code := childExec(args[1:])
	b := []byte(code)
	for len(b) > 0 {
		n, err := unix.Write(childStatusFD, b)
		if err != nil || n <= 0 {
			break
		}
		b = b[n:]
	}
	os.Exit(127)
}

// childExec is the helper. args are uid, gid, groups ("none" or "keep"),
// "--", then the service argv. With "none" the helper takes uid and gid
// itself and clears its groups; with "keep" (lab_exec_as_daemon) it keeps
// the daemon's ids and groups, which must be uid and gid. It returns a code
// only when it did not exec.
func childExec(args []string) string {
	if len(args) < 5 || args[3] != "--" || args[4] == "" {
		return "bad_argv"
	}
	// 32 bits, and not the all-ones "unchanged" value.
	u, uerr := strconv.ParseUint(args[0], 10, 32)
	g, gerr := strconv.ParseUint(args[1], 10, 32)
	if uerr != nil || gerr != nil || u == math.MaxUint32 || g == math.MaxUint32 {
		return "drop_failed"
	}
	uid, gid := int(u), int(g)
	if uid == 0 || gid == 0 {
		return "root_refused"
	}
	groups := args[2]
	switch groups {
	case "none":
		if code := setIDs(uid, gid); code != "" {
			return code
		}
	case "keep":
	default:
		return "drop_failed"
	}
	if !childIDs(uid, gid, groups == "none") {
		return "drop_failed"
	}
	if err := dropCaps(); err != nil {
		return "child_caps"
	}
	if !capsClear() || !childIDs(uid, gid, groups == "none") {
		return "child_caps"
	}
	if err := cloexecFrom(childStatusFD); err != nil {
		return "child_fds"
	}
	argv := args[4:]
	err := syscall.Exec(argv[0], argv, os.Environ())
	if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.ENOTDIR) {
		return "exec_not_found"
	}
	return "exec_failed"
}

// setIDs clears the supplementary groups, then sets the real, effective
// and saved gid, then uid, of the whole helper process. Go's syscall
// package makes each call on every thread (AllThreadsSyscall, or glibc's
// setxid broadcast when cgo is linked): if the first thread fails nothing
// changed, and a thread that disagrees with the first ends the process.
// The filesystem ids follow the effective ones. The uid change clears the
// parent-death signal os/exec set, so it is set again, and a parent that
// already died ends the helper. The kernel checks that signal against the
// dying daemon's credentials, so it is delivered only where the daemon may
// signal the child: a root daemon's (no supervisor). A 65532 daemon's
// children of another uid never get it; the supervisor's cgroup kill bounds
// them. EPERM is drop_denied.
func setIDs(uid, gid int) string {
	ppid := unix.Getppid()
	if err := syscall.Setgroups(nil); err != nil {
		return idCode(err)
	}
	if err := syscall.Setresgid(gid, gid, gid); err != nil {
		return idCode(err)
	}
	if err := syscall.Setresuid(uid, uid, uid); err != nil {
		return idCode(err)
	}
	if err := unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(syscall.SIGKILL), 0, 0, 0); err != nil || unix.Getppid() != ppid {
		return "drop_failed"
	}
	return ""
}

func idCode(err error) string {
	if errors.Is(err, syscall.EPERM) {
		return "drop_denied"
	}
	return "drop_failed"
}

// childIDs reports whether every uid and gid of this thread (real,
// effective, saved and filesystem) is uid and gid, and, when noGroups, the
// supplementary group list is empty.
func childIDs(uid, gid int, noGroups bool) bool {
	// setfs[ug]id(-1) changes nothing and returns the current id.
	r, e, s := unix.Getresuid()
	fs, err := unix.SetfsuidRetUid(-1)
	if err != nil || r != uid || e != uid || s != uid || fs != uid {
		return false
	}
	r, e, s = unix.Getresgid()
	fs, err = unix.SetfsgidRetGid(-1)
	if err != nil || r != gid || e != gid || s != gid || fs != gid {
		return false
	}
	if noGroups {
		g, err := unix.Getgroups()
		if err != nil || len(g) != 0 {
			return false
		}
	}
	return true
}

// dropCaps empties this thread's capability sets except the bounding set,
// clears keepcaps and sets no_new_privs. Order: keepcaps and the ambient
// set first (the ambient set is lowered with permitted anyway), then capset,
// then no_new_privs.
func dropCaps() error {
	if err := unix.Prctl(unix.PR_SET_KEEPCAPS, 0, 0, 0, 0); err != nil {
		return err
	}
	if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil {
		return err
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capset(&hdr, &data[0]); err != nil {
		return err
	}
	return unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
}

// capsClear reports whether this thread holds no permitted, effective,
// inheritable or ambient capability, keepcaps is off and no_new_privs is on.
func capsClear() bool {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil || hdr.Version != unix.LINUX_CAPABILITY_VERSION_3 {
		return false
	}
	for _, d := range data {
		if d.Effective != 0 || d.Permitted != 0 || d.Inheritable != 0 {
			return false
		}
	}
	// Every capability the kernel knows: PR_CAPBSET_READ is EINVAL past
	// the last one. 64 bounds the loop.
	for c := 0; ; c++ {
		if c >= 64 {
			return false
		}
		if _, err := unix.PrctlRetInt(unix.PR_CAPBSET_READ, uintptr(c), 0, 0, 0); err != nil {
			if !errors.Is(err, unix.EINVAL) || c == 0 {
				return false
			}
			break
		}
		set, err := unix.PrctlRetInt(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_IS_SET, uintptr(c), 0, 0)
		if err != nil || set != 0 {
			return false
		}
	}
	keep, err := unix.PrctlRetInt(unix.PR_GET_KEEPCAPS, 0, 0, 0, 0)
	if err != nil || keep != 0 {
		return false
	}
	nnp, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
	return err == nil && nnp == 1
}

// cloexecFrom marks every fd from first up close-on-exec, so the service
// inherits only fds 0 to 2 whatever the daemon left open. Without
// close_range (before Linux 5.11) it sets the flag fd by fd up to the open
// file limit.
func cloexecFrom(first int) error {
	err := unix.CloseRange(uint(first), math.MaxUint32, unix.CLOSE_RANGE_CLOEXEC)
	if err == nil {
		return nil
	}
	if !errors.Is(err, unix.ENOSYS) && !errors.Is(err, unix.EINVAL) {
		return err
	}
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &lim); err != nil {
		return err
	}
	top := lim.Cur
	if top > 1<<20 {
		top = 1 << 20
	}
	for fd := uint64(first); fd < top; fd++ {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC); err != nil && !errors.Is(err, unix.EBADF) {
			return err
		}
	}
	return nil
}
