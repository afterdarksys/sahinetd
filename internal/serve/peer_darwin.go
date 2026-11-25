//go:build darwin

package serve

import (
	"errors"
	"syscall"

	"golang.org/x/sys/unix"
)

func peerCred(raw syscall.RawConn) (int, error) {
	uid := -1
	failed := false
	err := raw.Control(func(fd uintptr) {
		cred, gerr := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if gerr != nil || cred == nil {
			failed = true
			return
		}
		uid = int(cred.Uid)
	})
	if err != nil || failed || uid < 0 {
		return -1, errors.New("peer_unidentified")
	}
	return uid, nil
}
