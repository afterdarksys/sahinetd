//go:build linux

package serve

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"syscall"

	"github.com/afterdarksys/sinetd/internal/config"
	"github.com/afterdarksys/sinetd/internal/lease"
)

func procAttr(svc config.Service) (*syscall.SysProcAttr, error) {
	if svc.UID < -1 || svc.GID < -1 || (svc.UID < 0) != (svc.GID < 0) {
		return nil, errors.New("drop_failed")
	}
	// No Credential: the forked child stays the daemon's uid until it has
	// exec'd the helper, which takes the service's ids itself
	// (child_linux.go), and sets Pdeathsig again, since its uid change
	// clears it. Pdeathsig reaches a child only where the daemon may
	// signal it: a lab child, or a root daemon's.
	attr := &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if svc.UID >= 0 && (!lease.ValidID(svc.UID) || !lease.ValidID(svc.GID)) {
		return nil, errors.New("drop_failed")
	}
	return attr, nil
}

// childCmd is the command for one exec child: this binary as the helper,
// which takes the service's ids and drops every capability, then execs
// svc.Command. The returned file is the read end of the
// helper's status pipe; the write end is cmd.ExtraFiles[0], which the
// caller closes after Start. A child without a user (lab_exec_as_daemon)
// keeps the daemon's ids and groups.
func childCmd(ctx context.Context, svc config.Service) (*exec.Cmd, *os.File, error) {
	attr, err := procAttr(svc)
	if err != nil {
		return nil, nil, err
	}
	uid, gid, groups := svc.UID, svc.GID, "none"
	if svc.UID < 0 {
		uid, gid, groups = os.Geteuid(), os.Getegid(), "keep"
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	cmd := exec.CommandContext(ctx, selfExe)
	cmd.Args = append([]string{"sinetd", childArg, strconv.Itoa(uid), strconv.Itoa(gid), groups, "--"}, svc.Command...)
	cmd.ExtraFiles = []*os.File{w}
	cmd.SysProcAttr = attr
	return cmd, r, nil
}
