//go:build linux

package serve

import "golang.org/x/sys/unix"

// streamPair is a close-on-exec AF_UNIX stream pair, created atomically so
// a concurrent fork never inherits either end (another client's plaintext).
func streamPair() ([2]int, error) {
	return unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
}
