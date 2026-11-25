//go:build linux

package serve

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// Threats: the daemon runs as 65532 with net_bind_service, setuid and setgid
// and no CAP_KILL, and its children run as their service's uid, so a plain
// kill of a child is EPERM (review 1 batch P recheck, finding 1). Without
// it an idle child never ends, a removed or lapsed service keeps serving
// from its old child, and a UDP wait child keeps answering peers the
// parent never gated. killAs signals from one locked OS thread whose
// effective uid alone is switched to the child's: real and saved uid stay
// the daemon's, so the child can neither signal nor ptrace that thread,
// and the capabilities are kept, since the kernel clears them only when
// the effective uid leaves 0. The supervisor's id filter allows the
// switch: -1 and the service's uid (which it allowed for the spawn), and
// the way back to the daemon's own uid. The euid change makes the process
// non-dumpable, so the dumpable flag is put back after, or /proc/<pid>
// would be root's and `sinetd reload` as the daemon uid would fail. If the
// way back fails the thread stays locked and the goroutine exits, which
// ends the thread rather than letting another goroutine run on it. Kills
// are serialised: they are rare, and one switched thread at a time keeps
// the dumpable flag simple. Not covered: a child that leaves its process
// group (setsid) is not signalled by the group kill; it is still in the
// supervisor's cgroup.

var killMu sync.Mutex

// startDumpable is the dumpable flag the daemon started with (1 unless
// started from a set-id program). Every uid change in this process's
// memory clears it: the kill thread's euid round trip, and also each
// spawn, since Go forks with CLONE_VM|CLONE_VFORK and the child's
// setgroups, setgid and setuid run on the shared mm until it execs. With
// it cleared, /proc/<daemon> is root's and `sinetd reload` as the daemon's
// uid gets pid_mismatch. redumpable puts it back. A same-uid process still
// cannot ptrace a child in that window: the child holds the daemon's
// capabilities until the helper drops them, and the kernel refuses a
// tracer whose permitted set does not cover the target's.
var startDumpable, startDumpableErr = unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)

// redumpable restores startDumpable if a uid change cleared it.
func redumpable() error {
	if startDumpableErr != nil {
		return startDumpableErr
	}
	cur, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil || cur == startDumpable {
		return err
	}
	return unix.Prctl(unix.PR_SET_DUMPABLE, uintptr(startDumpable), 0, 0, 0)
}

func killAs(pid, uid int) error {
	killMu.Lock()
	defer killMu.Unlock()
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		euid := syscall.Geteuid()
		// This thread only: syscall.Setresuid would change every thread.
		if _, _, e := syscall.RawSyscall(sysSetresuid, keepID, uintptr(uid), keepID); e != 0 {
			runtime.UnlockOSThread()
			errc <- fmt.Errorf("kill_failed: %w", e)
			return
		}
		kerr := signalGroup(pid)
		if _, _, e := syscall.RawSyscall(sysSetresuid, keepID, uintptr(euid), keepID); e != 0 || syscall.Geteuid() != euid {
			// Stay locked: the thread ends with this goroutine.
			errc <- errors.New("kill_failed: euid not restored")
			return
		}
		if err := redumpable(); err != nil {
			runtime.UnlockOSThread()
			errc <- fmt.Errorf("kill_failed: %w", err)
			return
		}
		runtime.UnlockOSThread()
		errc <- kerr
	}()
	return <-errc
}
