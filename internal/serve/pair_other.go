//go:build !linux

package serve

import "syscall"

// streamPair is a close-on-exec AF_UNIX stream pair. Without SOCK_CLOEXEC
// the fork lock is held from creation until both ends are close-on-exec,
// so a concurrent fork never inherits either end.
func streamPair() ([2]int, error) {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return fds, err
	}
	syscall.CloseOnExec(fds[0])
	syscall.CloseOnExec(fds[1])
	return fds, nil
}
