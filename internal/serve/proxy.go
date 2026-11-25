package serve

import (
	"context"
	"errors"
	"io"
	"net"
	"time"

	"github.com/afterdarksys/sinetd/internal/config"
	"github.com/afterdarksys/sinetd/internal/policy"
	"github.com/afterdarksys/sinetd/internal/proxyproto"
)

// Threats: proxy bytes are copied and not logged. The upstream is checked
// again before dial. PROXY protocol v2 is written to the upstream and is
// never parsed from the peer. A dial failure is logged as a code, not as
// the upstream address.

func (s *Server) serveUDPProxy(ctx context.Context, sl *slot) {
	buf := make([]byte, 64*1024)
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
		if uc, ok := pc.(*net.UDPConn); ok {
			if err := uc.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil && !ignorableClose(err) {
				return
			}
		}
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if isTimeout(err) {
				continue
			}
			if ctx.Err() != nil || ignorableClose(err) {
				return
			}
			s.logCode(sl.view().svc.Name, err)
			return
		}
		v := sl.view()
		local := addrString(pc.LocalAddr())
		peer := addrString(addr)
		ip := peerIP(addr)
		d := policy.Gate(ip, v.svc.Nets, v.lim, s.now())
		if d != policy.Accept {
			s.decision(v.svc.Name, peer, local, string(d), v.svc.Backend)
			continue
		}
		payload := append([]byte(nil), buf[:n]...)
		s.decision(v.svc.Name, peer, local, string(policy.Accept), v.svc.Backend)
		go s.proxyDatagram(ctx, v, pc, addr, payload)
	}
}

func (s *Server) proxyDatagram(ctx context.Context, v view, pc net.PacketConn, addr net.Addr, payload []byte) {
	defer v.lim.Release()
	root := s.upstreamRoot()
	if err := config.ValidateUpstream(v.svc.Upstream, root); err != nil {
		s.logCode(v.svc.Name, err)
		return
	}
	network := "udp"
	if len(v.svc.Upstream) > 0 && v.svc.Upstream[0] == '/' {
		network = "unixgram"
	}
	parent := ctx
	if parent == nil {
		parent = context.Background()
	}
	dctx, cancel := context.WithTimeout(parent, 5*time.Second)
	var dialer net.Dialer
	up, err := dialer.DialContext(dctx, network, v.svc.Upstream)
	cancel()
	if err != nil {
		s.logCode(v.svc.Name, err)
		return
	}
	defer func() {
		if e := closeErr(up); e != nil {
			s.logCode(v.svc.Name, e)
		}
	}()
	packet := payload
	if v.svc.ProxyProtocol == "v2" {
		hdr, herr := proxyproto.Header("udp", pc.LocalAddr(), addr)
		if herr != nil {
			s.logCode(v.svc.Name, herr)
			return
		}
		packet = append(hdr, payload...)
	}
	// A silent UDP upstream must not hold an instance indefinitely.
	stop := context.AfterFunc(parent, func() { _ = up.Close() })
	defer stop()
	timeout := v.svc.Idle
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	{
		if err := up.SetDeadline(time.Now().Add(timeout)); err != nil && !ignorableClose(err) {
			s.logCode(v.svc.Name, err)
			return
		}
	}
	if _, err := up.Write(packet); err != nil {
		s.logCode(v.svc.Name, err)
		return
	}
	buf := make([]byte, 64*1024)
	n, err := up.Read(buf)
	if err != nil {
		if isTimeout(err) {
			s.logCode(v.svc.Name, err)
		}
		return
	}
	if _, err := pc.WriteTo(buf[:n], addr); err != nil && !ignorableClose(err) {
		s.logCode(v.svc.Name, err)
	}
}

func (s *Server) proxyConn(ctx context.Context, v view, client net.Conn) error {
	root := s.upstreamRoot()
	if err := config.ValidateUpstream(v.svc.Upstream, root); err != nil {
		s.logCode(v.svc.Name, err)
		return err
	}
	network := "tcp"
	if len(v.svc.Upstream) > 0 && v.svc.Upstream[0] == '/' {
		network = "unix"
	}
	parent := ctx
	if parent == nil {
		parent = context.Background()
	}
	dctx, cancel := context.WithTimeout(parent, 5*time.Second)
	var dialer net.Dialer
	up, err := dialer.DialContext(dctx, network, v.svc.Upstream)
	cancel()
	if err != nil {
		s.logCode(v.svc.Name, err)
		return err
	}
	defer func() {
		if e := closeErr(up); e != nil {
			s.logCode(v.svc.Name, e)
		}
	}()
	if v.svc.ProxyProtocol == "v2" {
		hdr, herr := proxyproto.Header(v.svc.Proto, client.LocalAddr(), client.RemoteAddr())
		if herr != nil {
			s.logCode(v.svc.Name, herr)
			return herr
		}
		if err := writeFull(up, hdr); err != nil {
			s.logCode(v.svc.Name, err)
			return err
		}
	}
	return s.bridge(ctx, v.svc, client, up)
}

func (s *Server) bridge(ctx context.Context, svc config.Service, a, b net.Conn) error {
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			if e := closeErr(a); e != nil {
				s.logCode(svc.Name, e)
			}
			if e := closeErr(b); e != nil {
				s.logCode(svc.Name, e)
			}
		case <-stop:
		}
	}()
	errc := make(chan error, 2)
	go func() { errc <- s.copyHalf(svc, a, b) }()
	go func() { errc <- s.copyHalf(svc, b, a) }()
	e1 := <-errc
	if !isClean(e1) {
		if e := closeErr(a); e != nil {
			s.logCode(svc.Name, e)
		}
		if e := closeErr(b); e != nil {
			s.logCode(svc.Name, e)
		}
		e2 := <-errc
		if e1 != nil {
			return e1
		}
		return e2
	}
	e2 := <-errc
	if !isClean(e2) {
		if e := closeErr(a); e != nil {
			s.logCode(svc.Name, e)
		}
		if e := closeErr(b); e != nil {
			s.logCode(svc.Name, e)
		}
		return e2
	}
	return nil
}

func (s *Server) copyHalf(svc config.Service, src, dst net.Conn) error {
	buf := make([]byte, 32*1024)
	for {
		if svc.Backend == "proxy" && svc.Idle > 0 {
			if err := src.SetReadDeadline(time.Now().Add(svc.Idle)); err != nil && !ignorableClose(err) {
				return err
			}
		}
		n, err := src.Read(buf)
		if n > 0 {
			if werr := writeFull(dst, buf[:n]); werr != nil {
				return werr
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return closeWrite(dst)
			}
			if isClean(err) {
				return nil
			}
			return err
		}
	}
}

func writeFull(c net.Conn, b []byte) error {
	for len(b) > 0 {
		n, err := c.Write(b)
		if n > 0 {
			b = b[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func closeWrite(c net.Conn) error {
	if c == nil {
		return nil
	}
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		err := cw.CloseWrite()
		if ignorableClose(err) {
			return nil
		}
		return err
	}
	return nil
}

func isClean(err error) bool {
	return err == nil || errors.Is(err, io.EOF) || ignorableClose(err)
}
