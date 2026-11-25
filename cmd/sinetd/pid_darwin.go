//go:build darwin

package main

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// hangUp sends SIGHUP to pid. A root caller first requires the process's
// real and effective uid to be owner, the pid file's owner (pid_owner).
// macOS has no pidfd and no way to read another process's executable here,
// so there is no same-program check and a pid reused between the check and
// the signal is not detected; the owner check bounds that to the owner's
// own processes.
func hangUp(pid int, owner uint32) error {
	if os.Geteuid() == 0 {
		kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
		if err != nil || int(kp.Proc.P_pid) != pid {
			return errors.New("pid_mismatch")
		}
		if kp.Eproc.Pcred.P_ruid != owner || kp.Eproc.Ucred.Uid != owner {
			return errors.New("pid_owner")
		}
	}
	return syscall.Kill(pid, syscall.SIGHUP)
}
