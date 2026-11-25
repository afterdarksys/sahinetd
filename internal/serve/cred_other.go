//go:build !linux

package serve

import (
	"errors"
	"syscall"

	"github.com/afterdarksys/sinetd/internal/config"
)

func procAttr(svc config.Service) (*syscall.SysProcAttr, error) {
	if svc.UID >= 0 {
		return nil, errors.New("drop_unsupported")
	}
	return &syscall.SysProcAttr{Setpgid: true}, nil
}
