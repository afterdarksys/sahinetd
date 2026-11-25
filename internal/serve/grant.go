package serve

import (
	"errors"
	"net"
	"os"
	"time"

	"github.com/afterdarksys/sinetd/internal/lease"
)

// Threats: the grant socket is mode 0600. The peer uid is checked before the
// frame is read. A peer that cannot be identified, or whose uid is not the
// daemon uid, is refused. No response is written. The frame is not logged.

func (s *Server) openGrant(path string) error {
	if path == "" {
		return errors.New("grant_path")
	}
	if err := os.MkdirAll(dirOf(path), 0o755); err != nil {
		return errors.New("grant_path")
	}
	ln, err := listenUnix(s.ctx, path, "grant_path")
	if err != nil {
		return err
	}
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		if e := closeErr(ln); e != nil {
			return e
		}
		return errors.New("closed")
	}
	s.grant = ln
	s.mu.Unlock()
	return nil
}

func (s *Server) acceptGrant(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if s.ctx != nil && s.ctx.Err() != nil || ignorableClose(err) {
				return
			}
			s.logCode("grant", err)
			return
		}
		go s.oneGrant(c)
	}
}

func (s *Server) oneGrant(c net.Conn) {
	defer func() {
		if e := closeErr(c); e != nil {
			s.logCode("grant", e)
		}
	}()
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil && !ignorableClose(err) {
		s.logCode("grant", err)
		return
	}
	uid, err := peerUID(c)
	if err != nil || uid < 0 {
		s.logger().Info("grant", "decision", "peer_unidentified")
		return
	}
	if uid != os.Getuid() {
		s.logger().Info("grant", "decision", "peer_uid")
		return
	}
	frame, err := lease.ReadFrame(c)
	if err != nil {
		s.logger().Info("grant", "decision", Code(err))
		return
	}
	if err := s.ApplyGrant(uid, frame); err != nil {
		return
	}
}

func dirOf(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' {
			if i == 0 {
				return "/"
			}
			return path[:i]
		}
	}
	return "."
}
