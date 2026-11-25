//go:build !linux

package serve

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"syscall"

	"github.com/afterdarksys/sinetd/internal/config"
)

func procAttr(svc config.Service) (*syscall.SysProcAttr, error) {
	if svc.UID >= 0 {
		return nil, errors.New("drop_unsupported")
	}
	return &syscall.SysProcAttr{Setpgid: true}, nil
}

// childCmd runs svc.Command directly: only lab_exec_as_daemon services,
// which run as the daemon, reach it here (drop_unsupported otherwise).
func childCmd(ctx context.Context, svc config.Service) (*exec.Cmd, *os.File, error) {
	attr, err := procAttr(svc)
	if err != nil {
		return nil, nil, err
	}
	cmd := exec.CommandContext(ctx, svc.Command[0], svc.Command[1:]...)
	cmd.SysProcAttr = attr
	return cmd, nil, nil
}

// ChildMain is the Linux exec helper; elsewhere it returns at once.
func ChildMain(args []string) {}
