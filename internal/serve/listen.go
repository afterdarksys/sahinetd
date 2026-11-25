package serve

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/afterdarksys/sinetd/internal/config"
	"golang.org/x/sys/unix"
)

// listenTCP binds addr. A ":0" port is one attempt. Any other address retries
// only EADDRNOTAVAIL, so a race with the interface coming up can succeed,
// and EADDRINUSE fails immediately.
func listenTCP(ctx context.Context, addr string) (net.Listener, error) {
	var lc net.ListenConfig
	if strings.HasSuffix(addr, ":0") {
		return lc.Listen(ctx, "tcp", addr)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		ln, err := lc.Listen(ctx, "tcp", addr)
		if err == nil {
			return ln, nil
		}
		if !errors.Is(err, syscall.EADDRNOTAVAIL) || time.Now().After(deadline) {
			return nil, err
		}
		if !sleepCtx(ctx, 50*time.Millisecond) {
			return nil, ctx.Err()
		}
	}
}

func listenUDP(ctx context.Context, addr string) (net.PacketConn, error) {
	var lc net.ListenConfig
	if strings.HasSuffix(addr, ":0") {
		return lc.ListenPacket(ctx, "udp", addr)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		pc, err := lc.ListenPacket(ctx, "udp", addr)
		if err == nil {
			return pc, nil
		}
		if !errors.Is(err, syscall.EADDRNOTAVAIL) || time.Now().After(deadline) {
			return nil, err
		}
		if !sleepCtx(ctx, 50*time.Millisecond) {
			return nil, ctx.Err()
		}
	}
}

// listenUnix binds path at mode 0600. code is the stable error token
// (grant_path, bad_listen, or metrics_addr). A stale socket is removed.
// Anything else at the path is refused and left in place.
func listenUnix(ctx context.Context, path, code string) (net.Listener, error) {
	if err := prepareSocket(path, code); err != nil {
		return nil, err
	}
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "unix", path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", code, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		cerr := ln.Close()
		rerr := os.Remove(path)
		if cerr != nil && !ignorableClose(cerr) {
			return nil, fmt.Errorf("%s: %w", code, cerr)
		}
		if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return nil, fmt.Errorf("%s: %w", code, rerr)
		}
		return nil, fmt.Errorf("%s: %w", code, err)
	}
	return ln, nil
}

func prepareSocket(path, code string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("%s: %w", code, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s: symlink", code)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return errors.New(code)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s: %w", code, err)
	}
	return nil
}

func openService(ctx context.Context, svc config.Service) (net.Listener, net.PacketConn, error) {
	switch svc.Proto {
	case "udp":
		pc, err := listenUDP(ctx, svc.Addr)
		return nil, pc, err
	case "unix":
		ln, err := listenUnix(ctx, svc.Addr, "bad_listen")
		return ln, nil, err
	default:
		ln, err := listenTCP(ctx, svc.Addr)
		return ln, nil, err
	}
}

func closeListen(ln net.Listener, pc net.PacketConn) error {
	var err error
	if ln != nil {
		path := ""
		if ua, ok := ln.Addr().(*net.UnixAddr); ok {
			path = ua.Name
		}
		if e := ln.Close(); e != nil && !ignorableClose(e) && err == nil {
			err = e
		}
		if path != "" {
			if e := os.Remove(path); e != nil && !errors.Is(e, os.ErrNotExist) && err == nil {
				err = e
			}
		}
	}
	if pc != nil {
		if e := pc.Close(); e != nil && !ignorableClose(e) && err == nil {
			err = e
		}
	}
	return err
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if ctx == nil {
		ctx = context.Background()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func setAcceptDeadline(ln net.Listener, t time.Time) error {
	var err error
	switch v := ln.(type) {
	case *net.TCPListener:
		err = v.SetDeadline(t)
	case *net.UnixListener:
		err = v.SetDeadline(t)
	}
	if ignorableClose(err) {
		return nil
	}
	return err
}

func peerIP(a net.Addr) net.IP {
	if a == nil {
		return nil
	}
	switch v := a.(type) {
	case *net.TCPAddr:
		return v.IP
	case *net.UDPAddr:
		return v.IP
	default:
		host, _, err := net.SplitHostPort(a.String())
		if err != nil {
			return nil
		}
		return net.ParseIP(host)
	}
}

func rawOf(c interface {
	SyscallConn() (syscall.RawConn, error)
}) (syscall.RawConn, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return nil, errors.New("bad_listen")
	}
	return raw, nil
}

func dupCloexec(fd int) (int, error) {
	n, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err == nil {
		return n, nil
	}
	n2, err2 := unix.Dup(fd)
	if err2 != nil {
		return -1, err
	}
	unix.CloseOnExec(n2)
	return n2, nil
}

// backoff spaces out retries after an accept error that is not a timeout or
// a closed listener (EMFILE, ENFILE, ENOBUFS): 5 ms doubling to 1 s, reset
// by a success. The loop never ends on such an error, so a burst of fd
// pressure does not leave a bound socket that no one accepts on.
type backoff struct{ d time.Duration }

func (b *backoff) wait(ctx context.Context) bool {
	switch {
	case b.d == 0:
		b.d = 5 * time.Millisecond
	case b.d < time.Second:
		b.d *= 2
	}
	if b.d > time.Second {
		b.d = time.Second
	}
	return sleepCtx(ctx, b.d)
}

func (b *backoff) reset() { b.d = 0 }

// capListener accepts at most cap connections at once. Accept waits for a
// free slot before it accepts, so a connection over the cap waits in the
// kernel's queue, in order, instead of being closed: a local client holding
// every slot delays a scraper by at most the server's timeouts, and cannot
// shut it out (review 1 recheck R4).
type capListener struct {
	net.Listener
	sem  chan struct{}
	done chan struct{}
	once sync.Once
}

func newCapListener(ln net.Listener, n int) *capListener {
	return &capListener{Listener: ln, sem: make(chan struct{}, n), done: make(chan struct{})}
}

func (l *capListener) Accept() (net.Conn, error) {
	select {
	case l.sem <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &capConn{Conn: c, release: func() { <-l.sem }}, nil
}

// Close ends an Accept that is waiting for a slot, then closes the listener.
func (l *capListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type capConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *capConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
