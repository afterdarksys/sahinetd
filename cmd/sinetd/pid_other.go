//go:build !linux && !darwin

package main

import (
	"errors"
	"os"
	"syscall"
)

// hangUp sends SIGHUP to pid. Here the owner of another process cannot be
// read, so a root caller is refused a pid file it does not own (pid_owner).
func hangUp(pid int, owner uint32) error {
	if os.Geteuid() == 0 && owner != 0 {
		return errors.New("pid_owner")
	}
	return syscall.Kill(pid, syscall.SIGHUP)
}
