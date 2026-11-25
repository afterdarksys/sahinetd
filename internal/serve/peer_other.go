//go:build !linux && !darwin

package serve

import (
	"errors"
	"syscall"
)

func peerCred(syscall.RawConn) (int, error) {
	return -1, errors.New("peer_unidentified")
}
