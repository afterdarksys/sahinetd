//go:build !linux

package serve

import (
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Review 1 H2, recheck note: without SOCK_CLOEXEC, streamPair holds the
// fork lock from socketpair until both ends are close-on-exec, so it waits
// while a fork holds the lock, and both ends come back close-on-exec.
func TestStreamPairUnderForkLock(t *testing.T) {
	syscall.ForkLock.Lock()
	type result struct {
		fds [2]int
		err error
	}
	got := make(chan result, 1)
	go func() {
		fds, err := streamPair()
		got <- result{fds, err}
	}()
	select {
	case r := <-got:
		syscall.ForkLock.Unlock()
		t.Fatalf("streamPair ran while a fork held the lock: %v", r.err)
	case <-time.After(200 * time.Millisecond):
	}
	syscall.ForkLock.Unlock()
	var r result
	select {
	case r = <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("streamPair did not finish after the lock was released")
	}
	if r.err != nil {
		t.Fatal(r.err)
	}
	for _, fd := range r.fds {
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if err != nil {
			t.Fatal(err)
		}
		if flags&unix.FD_CLOEXEC == 0 {
			t.Errorf("fd %d is not close-on-exec", fd)
		}
		if err := unix.Close(fd); err != nil {
			t.Error(err)
		}
	}
}
