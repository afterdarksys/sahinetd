//go:build linux

package main

import (
	"errors"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// hangUp sends SIGHUP to pid through a pidfd opened before any check, so
// the checks and the signal are about one process: if pid exits and is
// reused after pidfd_open, the signal fails with ESRCH instead of reaching
// the new process. A root caller also requires the process to run as owner,
// the pid file's owner. The process must run this executable (pid_mismatch).
func hangUp(pid int, owner uint32) error {
	fd, err := unix.PidfdOpen(pid, 0)
	if errors.Is(err, unix.ENOSYS) {
		return errors.New("pidfd_unsupported")
	}
	if err != nil {
		return errors.New("pid_mismatch")
	}
	defer unix.Close(fd)
	if os.Geteuid() == 0 {
		if err := procOwner(pid, owner); err != nil {
			return err
		}
	}
	if err := samePrograms(pid); err != nil {
		return err
	}
	return unix.PidfdSendSignal(fd, unix.SIGHUP, nil, 0)
}

// procOwner requires every uid of pid (real, effective, saved, fs) to be
// owner (pid_owner).
func procOwner(pid int, owner uint32) error {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return errors.New("pid_mismatch")
	}
	for _, line := range strings.Split(string(b), "\n") {
		rest, ok := strings.CutPrefix(line, "Uid:")
		if !ok {
			continue
		}
		ids := strings.Fields(rest)
		if len(ids) != 4 {
			return errors.New("pid_owner")
		}
		for _, id := range ids {
			if n, err := strconv.ParseUint(id, 10, 32); err != nil || uint32(n) != owner {
				return errors.New("pid_owner")
			}
		}
		return nil
	}
	return errors.New("pid_owner")
}

// samePrograms checks that pid runs the same executable as this process.
func samePrograms(pid int) error {
	self, err := os.Stat("/proc/self/exe")
	if err != nil {
		return err
	}
	other, err := os.Stat("/proc/" + strconv.Itoa(pid) + "/exe")
	if err != nil || !os.SameFile(self, other) {
		return errors.New("pid_mismatch")
	}
	return nil
}
