//go:build linux

package serve

import (
	"errors"
	"syscall"

	"github.com/afterdarksys/sinetd/internal/config"
)

func procAttr(svc config.Service) (*syscall.SysProcAttr, error) {
	attr := &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if svc.UID >= 0 {
		if svc.GID < 0 {
			return nil, errors.New("drop_failed")
		}
		attr.Credential = &syscall.Credential{
			Uid:    uint32(svc.UID),
			Gid:    uint32(svc.GID),
			Groups: []uint32{},
		}
		// NoSetGroups stays false so setgroups(0) runs.
		// no_new_privs is inherited from the sahinit unit. Go 1.27 has no
		// SysProcAttr.NoNewPrivs and no child hook after setuid. Do not Prctl the parent.
	}
	return attr, nil
}
