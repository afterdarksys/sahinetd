//go:build linux

package serve

import (
	"fmt"
	"os"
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
// non-dumpable, so the dumpable flag is put back after, or the daemon's
// /proc files would be root's and `sinetd reload` as the daemon uid would
// fail. The flag must never be set while a thread is switched: the
// switched task's /proc files would then belong to the service's uid,
// which could write its oom_score_adj or list its fds (batch P recheck 2,
// finding 2). So this file is the only place that sets it, after the euid
// is back, under killMu, which serialises every switch. If the way back
// fails, the daemon exits (code kill_failed, reason euid_not_restored) and
// the supervisor restarts it: it must never run on with a thread at a
// service's euid, and Go cannot retire that thread safely (a locked
// goroutine that exits ends its thread, except on the main thread, where
// the runtime wedges instead). Not covered: a child that leaves its
// process group (setsid) is not signalled by the group kill; it is still
// in the supervisor's cgroup.

// killMu serialises the euid switches and the dumpable flag.
var killMu sync.Mutex

// startDumpable is the dumpable flag the daemon started with (1 unless
// started from a set-id program). The kill thread's euid round trip
// clears it. A spawn does not: Go forks with CLONE_VM|CLONE_VFORK, but the
// forked child changes no id before it execs the helper, which changes its
// ids in its own memory (child_linux.go). With the flag cleared the
// daemon's /proc files are root's and `sinetd reload` as the daemon's uid
// gets pid_mismatch. redumpable puts it back.
var startDumpable, startDumpableErr = unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)

// redumpable restores startDumpable if a uid change cleared it. The caller
// holds killMu and no thread is switched.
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
			euidStuck()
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

// euidStuck ends the daemon from the switched thread, which never runs
// another goroutine: exit_group takes every thread with it.
func euidStuck() {
	// Best effort: if the line cannot be written, exit status 1 still
	// tells the supervisor.
	os.Stderr.WriteString("level=ERROR msg=fatal code=kill_failed reason=euid_not_restored\n")
	os.Exit(1)
}
