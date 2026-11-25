package serve

import (
	"errors"
	"net"
)

// peerUID returns the uid of a Unix-socket peer. -1 and peer_unidentified
// mean the kernel did not name the peer. Uid 0 is a real answer.
func peerUID(c net.Conn) (int, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return -1, errors.New("peer_unidentified")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return -1, errors.New("peer_unidentified")
	}
	return peerCred(raw)
}
