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
	attr := &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if svc.UID >= 0 {
		if !lease.ValidID(svc.UID) || !lease.ValidID(svc.GID) {
			return nil, errors.New("drop_failed")
		}
		// os/exec's child runs setgroups(0), setgid, then setuid, before it
		// execs the helper. AmbientCaps stays empty, but that does not clear
		// the daemon's ambient set: the helper does (child_linux.go).
		attr.Credential = &syscall.Credential{
			Uid:    uint32(svc.UID),
			Gid:    uint32(svc.GID),
			Groups: []uint32{},
		}
	}
	return attr, nil
}

// childCmd is the command for one exec child: this binary as the helper,
// dropped to the service's ids, which execs svc.Command after it has
// dropped every capability. The returned file is the read end of the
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
