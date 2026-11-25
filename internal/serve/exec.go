package serve

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/afterdarksys/sinetd/internal/config"
	"github.com/afterdarksys/sinetd/internal/policy"
	"golang.org/x/sys/unix"
)

// childStatusWait bounds how long a spawn waits for the helper's answer.
const childStatusWait = 5 * time.Second

// Threats: the child environment is only SIN_SERVICE, SIN_PROTO, SIN_LOCAL,
// and SIN_PEER. No payload is logged. UDP exec peeks one datagram and gates
// that peer before the handoff. Once the child owns the socket, later
// datagrams are the child's; the gate covers only the peeked peer. TCP wait
// hands the listener to the child, so the parent cannot see later accepts.
// An empty allow list never spawns. A requested uid that cannot be dropped
// does not exec, and on Linux every child passes through the helper
// (child_linux.go), which drops every capability before the service runs;
// a helper that reports a failure on its status pipe ran nothing. No uid
// change runs in the forked child before its exec: a service-uid process
// can stall only a helper of its own service, never the daemon's spawning.

func (s *Server) serveWaitExec(ctx context.Context, sl *slot) {
	for {
		if ctx.Err() != nil {
			return
		}
		v := sl.view()
		local := slotLocal(sl)
		if len(v.svc.Nets) == 0 {
			if !sleepCtx(ctx, 200*time.Millisecond) {
				return
			}
			continue
		}
		d := v.lim.Admit(s.now())
		if d != policy.Accept {
			s.decision(v.svc.Name, "-", local, string(d), v.svc.Backend)
			if !sleepCtx(ctx, 200*time.Millisecond) {
				return
			}
			continue
		}
		f, err := listenerFile(sl)
		if err != nil {
			v.lim.Release()
			s.logCode(v.svc.Name, err)
			if !sleepCtx(ctx, 20*time.Millisecond) {
				return
			}
			continue
		}
		s.decision(v.svc.Name, "-", local, string(policy.Accept), v.svc.Backend)
		err = s.runChild(ctx, v.svc, f, "-", local)
		v.lim.Release()
		if err != nil {
			s.logCode(v.svc.Name, err)
		}
		if !sleepCtx(ctx, 20*time.Millisecond) {
			return
		}
	}
}

func (s *Server) serveUDPExec(ctx context.Context, sl *slot) {
	for {
		if ctx.Err() != nil {
			return
		}
		sl.mu.Lock()
		pc := sl.pc
		sl.mu.Unlock()
		if pc == nil {
			return
		}
		uc, ok := pc.(*net.UDPConn)
		if !ok {
			return
		}
		if err := setNonblock(uc, true); err != nil {
			s.logCode(sl.view().svc.Name, err)
			return
		}
		if err := uc.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil && !ignorableClose(err) {
			s.logCode(sl.view().svc.Name, err)
			return
		}
		raw, err := rawOf(uc)
		if err != nil {
			s.logCode(sl.view().svc.Name, err)
			return
		}
		var (
			parentFD int
			peekN    int
			from     unix.Sockaddr
			peekErr  error
			got      bool
		)
		buf := make([]byte, 1)
		err = raw.Read(func(fd uintptr) bool {
			n, sa, e := unix.Recvfrom(int(fd), buf, unix.MSG_PEEK)
			if isAgain(e) {
				return false
			}
			parentFD = int(fd)
			peekN = n
			from = sa
			peekErr = e
			got = true
			return true
		})
		if !got {
			if isTimeout(err) || ctx.Err() != nil && (err != nil || isTimeout(err)) {
				if ctx.Err() != nil && !isTimeout(err) && err != nil {
					return
				}
				continue
			}
			if err != nil {
				if ctx.Err() != nil || ignorableClose(err) {
					return
				}
				s.logCode(sl.view().svc.Name, err)
				return
			}
			continue
		}
		if peekErr != nil {
			if isTimeout(peekErr) {
				continue
			}
			s.logCode(sl.view().svc.Name, peekErr)
			return
		}
		_ = peekN // an empty datagram is still a packet
		v := sl.view()
		local := addrString(pc.LocalAddr())
		ip := sockaddrIP(from)
		peer := sockaddrString(from)
		if ip == nil {
			if derr := discardUDP(parentFD); derr != nil {
				sleepCtx(ctx, 20*time.Millisecond)
			}
			s.decision(v.svc.Name, peer, local, string(policy.Deny), v.svc.Backend)
			continue
		}
		d := policy.Gate(ip, v.svc.Nets, v.lim, s.now())
		if d != policy.Accept {
			if derr := discardUDP(parentFD); derr != nil {
				sleepCtx(ctx, 20*time.Millisecond)
			}
			s.decision(v.svc.Name, peer, local, string(d), v.svc.Backend)
			continue
		}
		dup, err := dupCloexec(parentFD)
		if err != nil {
			v.lim.Release()
			s.logCode(v.svc.Name, err)
			sleepCtx(ctx, 20*time.Millisecond)
			continue
		}
		f := os.NewFile(uintptr(dup), "udp")
		s.decision(v.svc.Name, peer, local, string(policy.Accept), v.svc.Backend)
		err = s.runChild(ctx, v.svc, f, peer, local)
		if nb := unix.SetNonblock(parentFD, true); nb != nil && !errors.Is(nb, unix.EBADF) {
			s.logCode(v.svc.Name, nb)
		}
		v.lim.Release()
		if err != nil {
			s.logCode(v.svc.Name, err)
		}
		if ctx.Err() != nil {
			return
		}
	}
}

func (s *Server) runChild(ctx context.Context, svc config.Service, stdin *os.File, peer, local string) error {
	if len(svc.Command) == 0 {
		if e := closeErr(stdin); e != nil {
			return e
		}
		return errors.New("bad_argv")
	}
	cmd, status, err := childCmd(ctx, svc)
	if err != nil {
		if e := closeErr(stdin); e != nil {
			return e
		}
		return err
	}
	cmd.Env = []string{
		"SIN_SERVICE=" + svc.Name,
		"SIN_PROTO=" + svc.Proto,
		"SIN_LOCAL=" + local,
		"SIN_PEER=" + peer,
	}
	cmd.Stdin = stdin
	cmd.Stdout = stdin
	var clog *childLog
	if svc.Stderr == "log" {
		// A pipe the daemon reads (childlog.go), never the daemon's own fd.
		clog = &childLog{s: s, name: svc.Name}
		defer clog.flush()
		cmd.Stderr = clog
	} else {
		cmd.Stderr = stdin
	}
	cmd.WaitDelay = 2 * time.Second
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return killGroup(cmd.Process.Pid, svc.UID)
	}
	if stdin != nil {
		unix.CloseOnExec(int(stdin.Fd()))
	}
	startErr := cmd.Start()
	for _, f := range cmd.ExtraFiles {
		if e := closeErr(f); e != nil && startErr == nil {
			s.logCode(svc.Name, e)
		}
	}
	if startErr != nil {
		if e := closeErr(status); e != nil {
			s.logCode(svc.Name, e)
		}
		if e := closeErr(stdin); e != nil {
			return e
		}
		// The ids change in the helper, which reports drop_denied itself,
		// so a failed Start is the helper's own exec or the fork.
		if svc.UID >= 0 || status != nil {
			return errors.New("drop_failed")
		}
		return errors.New("exec_not_found")
	}
	pid := cmd.Process.Pid
	if clog != nil {
		clog.pid.Store(int64(pid))
	}
	if stdin != nil {
		if e := stdin.Close(); e != nil && !ignorableClose(e) {
			if kErr := killGroup(pid, svc.UID); kErr != nil {
				s.logCode(svc.Name, kErr)
			}
			wErr := cmd.Wait()
			if wErr != nil && !isExitErr(wErr) {
				s.logCode(svc.Name, wErr)
			}
			return e
		}
	}
	s.addKid(pid, svc.UID)
	if status != nil {
		if code := childStatus(status); code != "" {
			if e := killGroup(pid, svc.UID); e != nil {
				s.logCode(svc.Name, e)
			}
			wErr := cmd.Wait()
			s.removeKid(pid)
			if wErr != nil && !isExitErr(wErr) {
				s.logCode(svc.Name, wErr)
			}
			return errors.New(code)
		}
	}
	if ctx.Err() != nil {
		if e := killGroup(pid, svc.UID); e != nil {
			wErr := cmd.Wait()
			s.removeKid(pid)
			s.exitLog(svc.Name, exitStatus(wErr), 0)
			return e
		}
	}
	var stopIdle func() bool
	if svc.Idle > 0 {
		timer := time.AfterFunc(svc.Idle, func() {
			if e := killGroup(pid, svc.UID); e != nil {
				s.logCode(svc.Name, e)
			}
		})
		stopIdle = timer.Stop
	}
	start := time.Now()
	waitErr := cmd.Wait()
	if stopIdle != nil {
		stopIdle()
	}
	s.removeKid(pid)
	s.exitLog(svc.Name, exitStatus(waitErr), time.Since(start))
	if waitErr == nil || isExitErr(waitErr) {
		return nil
	}
	return waitErr
}

// childStatus reads the helper's status pipe to its end and closes it. An
// empty read means the service was exec'd. A code the helper wrote, a read
// error or no answer within childStatusWait is a failure; only known codes
// are passed on. No answer (child_timeout) is also a helper that a process
// of the service's uid stopped after the helper's uid change: the caller
// kills it, which SIGKILL does to a stopped process too.
func childStatus(r *os.File) string {
	defer r.Close()
	if err := r.SetReadDeadline(time.Now().Add(childStatusWait)); err != nil {
		return "drop_failed"
	}
	var buf [64]byte
	n := 0
	for n < len(buf) {
		m, err := r.Read(buf[n:])
		n += m
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			if errors.Is(err, os.ErrDeadlineExceeded) {
				return "child_timeout"
			}
			return "drop_failed"
		}
	}
	switch got := string(buf[:n]); got {
	case "":
		return ""
	case "drop_failed", "drop_denied", "root_refused", "child_caps", "child_fds", "exec_not_found", "exec_failed", "bad_argv":
		return got
	default:
		return "drop_failed"
	}
}

func (s *Server) execTLS(ctx context.Context, v view, client net.Conn, peer, local string) error {
	fds, err := streamPair()
	if err != nil {
		return err
	}
	parent := &fileConn{f: os.NewFile(uintptr(fds[0]), "tls-parent"), fd: fds[0]}
	child := os.NewFile(uintptr(fds[1]), "tls-child")
	errc := make(chan error, 1)
	go func() {
		errc <- s.bridge(ctx, v.svc, client, parent)
	}()
	childErr := s.runChild(ctx, v.svc, child, peer, local)
	if childErr != nil {
		if e := closeErr(parent); e != nil {
			s.logCode(v.svc.Name, e)
		}
		if e := closeErr(client); e != nil {
			s.logCode(v.svc.Name, e)
		}
		bridgeErr := <-errc
		if bridgeErr != nil && !isClean(bridgeErr) {
			s.logCode(v.svc.Name, bridgeErr)
		}
		return childErr
	}
	bridgeErr := <-errc
	if e := closeErr(parent); e != nil {
		return e
	}
	if bridgeErr != nil && !isClean(bridgeErr) {
		return bridgeErr
	}
	return nil
}

// fileConn is the parent end of a TLS socketpair. *os.File is not a net.Conn.
// CloseWrite shuts the stored fd down so it does not call File.Fd, which
// would clear O_NONBLOCK on the shared description.
type fileConn struct {
	f  *os.File
	fd int
}

func (c *fileConn) Read(p []byte) (int, error) {
	if c == nil || c.f == nil {
		return 0, net.ErrClosed
	}
	return c.f.Read(p)
}

func (c *fileConn) Write(p []byte) (int, error) {
	if c == nil || c.f == nil {
		return 0, net.ErrClosed
	}
	return c.f.Write(p)
}

func (c *fileConn) Close() error {
	if c == nil || c.f == nil {
		return nil
	}
	return c.f.Close()
}

func (c *fileConn) LocalAddr() net.Addr  { return fileAddr{} }
func (c *fileConn) RemoteAddr() net.Addr { return fileAddr{} }

func (c *fileConn) SetDeadline(t time.Time) error {
	if c == nil || c.f == nil {
		return net.ErrClosed
	}
	return c.f.SetDeadline(t)
}

func (c *fileConn) SetReadDeadline(t time.Time) error {
	if c == nil || c.f == nil {
		return net.ErrClosed
	}
	return c.f.SetReadDeadline(t)
}

func (c *fileConn) SetWriteDeadline(t time.Time) error {
	if c == nil || c.f == nil {
		return net.ErrClosed
	}
	return c.f.SetWriteDeadline(t)
}

func (c *fileConn) CloseWrite() error {
	if c == nil {
		return nil
	}
	err := syscall.Shutdown(c.fd, syscall.SHUT_WR)
	if ignorableClose(err) {
		return nil
	}
	return err
}

type fileAddr struct{}

func (fileAddr) Network() string { return "unix" }
func (fileAddr) String() string  { return "socketpair" }

func listenerFile(sl *slot) (*os.File, error) {
	sl.mu.Lock()
	ln := sl.ln
	sl.mu.Unlock()
	switch v := ln.(type) {
	case *net.TCPListener:
		return v.File()
	case *net.UnixListener:
		return v.File()
	default:
		return nil, errors.New("bad_listen")
	}
}

func connFile(c net.Conn) (*os.File, error) {
	switch v := c.(type) {
	case *net.TCPConn:
		return v.File()
	case *net.UnixConn:
		return v.File()
	default:
		return nil, errors.New("bad_listen")
	}
}

func slotLocal(sl *slot) string {
	sl.mu.Lock()
	ln := sl.ln
	pc := sl.pc
	sl.mu.Unlock()
	if ln != nil {
		return addrString(ln.Addr())
	}
	if pc != nil {
		return addrString(pc.LocalAddr())
	}
	return "-"
}

// killGroup sends SIGKILL to the process group of an exec child that runs
// as uid (-1: the daemon's own uid, the lab). A child running as another
// uid is signalled through killAs (kill_linux.go), since the daemon holds
// no CAP_KILL. A failure is kill_failed.
func killGroup(pid, uid int) error {
	if pid <= 0 {
		return nil
	}
	if uid < 0 || uid == os.Geteuid() || os.Geteuid() == 0 {
		return signalGroup(pid)
	}
	return killAs(pid, uid)
}

// signalGroup sends SIGKILL to the group, or to pid alone if the group is
// gone. A process already gone (ESRCH) is success.
func signalGroup(pid int) error {
	err := syscall.Kill(-pid, syscall.SIGKILL)
	if err == nil || errors.Is(err, syscall.ESRCH) {
		return nil
	}
	err2 := syscall.Kill(pid, syscall.SIGKILL)
	if err2 == nil || errors.Is(err2, syscall.ESRCH) {
		return nil
	}
	return fmt.Errorf("kill_failed: %w", err)
}

func exitStatus(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok {
			if ws.Signaled() {
				return 128 + int(ws.Signal())
			}
			return ws.ExitStatus()
		}
	}
	return 1
}

func isExitErr(err error) bool {
	var ee *exec.ExitError
	return errors.As(err, &ee)
}

func isAgain(err error) bool {
	return errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EINTR)
}

func discardUDP(fd int) error {
	buf := make([]byte, 1)
	_, _, err := unix.Recvfrom(fd, buf, 0)
	return err
}

func sockaddrIP(sa unix.Sockaddr) net.IP {
	switch v := sa.(type) {
	case *unix.SockaddrInet4:
		ip := make(net.IP, 4)
		copy(ip, v.Addr[:])
		return ip
	case *unix.SockaddrInet6:
		ip := make(net.IP, 16)
		copy(ip, v.Addr[:])
		return ip
	default:
		return nil
	}
}

func sockaddrString(sa unix.Sockaddr) string {
	switch v := sa.(type) {
	case *unix.SockaddrInet4:
		ip := net.IP(append([]byte(nil), v.Addr[:]...))
		return net.JoinHostPort(ip.String(), itoa(v.Port))
	case *unix.SockaddrInet6:
		ip := net.IP(append([]byte(nil), v.Addr[:]...))
		return net.JoinHostPort(ip.String(), itoa(v.Port))
	default:
		return "-"
	}
}

func itoa(n int) string {
	return strconvItoa(n)
}

func setNonblock(c syscall.Conn, on bool) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var op error
	err = raw.Control(func(fd uintptr) {
		op = unix.SetNonblock(int(fd), on)
	})
	if err != nil {
		return err
	}
	return op
}

// strconvItoa avoids pulling strconv into the hot import set twice.
func strconvItoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [16]byte
	i := len(b)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
