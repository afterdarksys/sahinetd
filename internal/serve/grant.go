package serve

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/afterdarksys/sinetd/internal/lease"
)

// Threats: the grant socket is mode 0600, in a state directory no exec
// child can write (checkStateDir), and no child runs as the daemon's uid
// (DropRule), so a child can neither connect nor replace it. The peer uid is checked before the
// frame is read. A peer that cannot be identified, or whose uid is not the
// daemon uid, is refused. Root may deliver grants on behalf of the agent. Responses
// contain only a result code and generation metadata; the frame is not logged.

func (s *Server) openGrant(path string) error {
	if path == "" {
		return errors.New("grant_path")
	}
	if err := checkStateDir(dirOf(path)); err != nil {
		return err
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
	var bo backoff
	for {
		c, err := ln.Accept()
		if err != nil {
			if s.ctx != nil && s.ctx.Err() != nil || ignorableClose(err) {
				return
			}
			s.logCode("grant", err)
			// A dead grant loop would let every fleet listener lapse.
			if !bo.wait(s.ctx) {
				return
			}
			continue
		}
		bo.reset()
		select {
		case s.grantSlots <- struct{}{}:
			go func() { defer func() { <-s.grantSlots }(); s.oneGrant(c) }()
		default:
			_ = c.Close()
		}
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
	if uid != 0 && uid != os.Getuid() {
		s.logger().Info("grant", "decision", "peer_uid")
		return
	}
	frame, err := lease.ReadFrame(c)
	if err != nil {
		s.logger().Info("grant", "decision", Code(err))
		return
	}
	// Serialize the apply and its snapshot so another grant cannot change the receipt.
	var result GrantResult
	if s.applyMu.TryLock() {
		err = s.applyGrantLocked(uid, frame)
		result = s.grantResult(err)
		s.applyMu.Unlock()
	} else {
		result = s.grantResult(errors.New("busy"))
	}
	// Application has a separate bounded window from reading the request.
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	body, marshalErr := json.Marshal(result)
	if marshalErr != nil {
		return
	}
	response := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(response[:4], uint32(len(body)))
	copy(response[4:], body)
	if err := writeFull(c, response); err != nil {
		s.logCode("grant", err)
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

// GrantResult is an observation of the daemon, not a signed authorization.
// Generation is scoped to InstanceID and advances only when a table changes.
type GrantResult struct {
	Version     int    `json:"v"`
	OK          bool   `json:"ok"`
	Error       string `json:"error,omitempty"`
	InstanceID  string `json:"instance_id"`
	Generation  uint64 `json:"generation"`
	TableSHA256 string `json:"table_sha256"`
	ExpiresUnix int64  `json:"expires_unix"`
	Listeners   int    `json:"listeners"`
}

func (s *Server) grantResult(err error) GrantResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	hash := ""
	if s.hasHash {
		hash = fmt.Sprintf("%x", s.tableHash)
	}
	return GrantResult{Version: 1, OK: err == nil, Error: Code(err), InstanceID: s.instanceID,
		Generation: s.generation, TableSHA256: hash, ExpiresUnix: s.expires, Listeners: len(s.slots)}
}
