package serve

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/afterdarksys/sinetd/internal/config"
	"github.com/afterdarksys/sinetd/internal/lease"
	"github.com/afterdarksys/sinetd/internal/metrics"
	"github.com/afterdarksys/sinetd/internal/policy"
	"golang.org/x/sys/unix"
)

// Threats: a peer is denied unless it matches an allow CIDR, and an empty
// allow list denies every peer. Unix peers must share the daemon uid. TLS is
// 1.3 minimum and client certificates are required when a client CA is set.
// A failed bind of a new address leaves the running generation in place. A
// changed control public key stops the process. A lapsed lease closes fleet
// listeners and the process stays up. Logs carry decisions, not payloads,
// keys, or tokens. The control key is logged as a SHA-256 fingerprint.

// Server is one sinetd process.
type Server struct {
	Log  *slog.Logger
	Now  func() time.Time
	File *config.File

	metrics *metrics.Reg
	pinned  ed25519.PublicKey
	nonces  *lease.Nonces
	// nonceFile persists nonces. coldFloor is non-zero while the daemon is
	// cold: a lease expiring at or before it is refused (see loadNonces).
	nonceFile string
	coldFloor int64
	// warm latches once the state file has been written: from then on
	// every consumed nonce is written, even if the clock steps back below
	// coldFloor.
	warm bool
	// hwm is the highest v2 sequence that passed the order check, and v2
	// latches once a v2 lease has: from then on a v1 lease is stale. Both
	// are written with the nonces (see applyGrantLocked); a cold start
	// begins at 0 and false. keyFP is the control key's fingerprint the
	// state file is bound to.
	hwm    int64
	v2     bool
	keyFP  string
	denies denyLog

	applyMu sync.Mutex
	mu      sync.Mutex

	slots  map[string]*slot
	byName map[string]*slot
	// kids maps each running exec child to the uid it runs as (-1: the
	// daemon's), which killGroup needs.
	kids map[int]int

	ctx    context.Context
	cancel context.CancelFunc

	started bool
	stopped bool

	grant       net.Listener
	httpSrv     *http.Server
	pidPath     string
	metricsPath string

	// tableHash is SHA-256 of the exact signed payload of the lease last
	// applied or renewed (the receipt's table_sha256); rowsHash is SHA-256
	// of its v1-equivalent table, which decides "same table".
	tableHash [32]byte
	rowsHash  [32]byte
	hasHash   bool
	expires   int64

	instanceID string
	generation uint64
	grantSlots chan struct{}
	closeOnce  sync.Once
}

type slot struct {
	mu         sync.Mutex
	name       string
	epoch      uint64
	svc        config.Service
	tlsCfg     *tls.Config
	lim        *policy.Lim
	ln         net.Listener
	pc         net.PacketConn
	cancel     context.CancelFunc
	done       chan struct{}
	finishOnce sync.Once
}

type view struct {
	svc    config.Service
	tlsCfg *tls.Config
	lim    *policy.Lim
}

func (sl *slot) finish() {
	sl.finishOnce.Do(func() { close(sl.done) })
}

func (sl *slot) view() view {
	sl.mu.Lock()
	defer sl.mu.Unlock()
	return view{svc: copySvc(sl.svc), tlsCfg: sl.tlsCfg, lim: sl.lim}
}

func (sl *slot) shutdown() error {
	sl.mu.Lock()
	ln := sl.ln
	pc := sl.pc
	cancel := sl.cancel
	done := sl.done
	sl.ln = nil
	sl.pc = nil
	sl.cancel = nil
	sl.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	err := closeListen(ln, pc)
	if done != nil {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
	return err
}

func closeErr(c io.Closer) error {
	if c == nil {
		return nil
	}
	err := c.Close()
	if ignorableClose(err) {
		return nil
	}
	return err
}

func copySvc(in config.Service) config.Service {
	out := in
	if in.Command != nil {
		out.Command = append([]string(nil), in.Command...)
	}
	if in.Allow != nil {
		out.Allow = append([]string(nil), in.Allow...)
	}
	if in.Nets != nil {
		out.Nets = append([]net.IPNet(nil), in.Nets...)
	}
	return out
}

func sameSocket(a, b config.Service) bool {
	return a.Proto == b.Proto && a.Addr == b.Addr && a.TLS == b.TLS &&
		a.Backend == b.Backend && a.CertFile == b.CertFile && a.KeyFile == b.KeyFile &&
		a.ClientCAFile == b.ClientCAFile && a.Wait == b.Wait
}

func (s *Server) logCode(name string, err error) {
	if err == nil {
		return
	}
	s.logger().Info("code", "service", name, "code", Code(err))
}

func (s *Server) upstreamRoot() string {
	s.mu.Lock()
	root := ""
	if s.File != nil {
		root = s.File.UpstreamRoot
	}
	s.mu.Unlock()
	if root == "" {
		return "/run/sinetd/upstreams"
	}
	return root
}

func (s *Server) addKid(pid, uid int) {
	if pid <= 0 {
		return
	}
	s.mu.Lock()
	stopped := s.stopped
	if !stopped {
		if s.kids == nil {
			s.kids = map[int]int{}
		}
		s.kids[pid] = uid
	}
	s.mu.Unlock()
	if stopped {
		if err := killGroup(pid, uid); err != nil {
			s.logCode("", err)
		}
	}
}

func (s *Server) removeKid(pid int) {
	s.mu.Lock()
	delete(s.kids, pid)
	s.mu.Unlock()
}

func listenKey(svc config.Service) string {
	return svc.Proto + " " + svc.Addr
}

// Start binds local listeners, or the grant socket in fleet mode.
// A second call returns started. Close before Start returns closed.
func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return errors.New("started")
	}
	if s.stopped {
		s.mu.Unlock()
		return errors.New("closed")
	}
	if s.File == nil {
		s.mu.Unlock()
		return errors.New("bad_config")
	}
	if err := s.File.CheckRunAs(); err != nil {
		s.mu.Unlock()
		return err
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		s.mu.Unlock()
		return err
	}
	s.instanceID = hex.EncodeToString(id)
	s.grantSlots = make(chan struct{}, 16)
	s.started = true
	if s.Log == nil {
		s.Log = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	if s.Now == nil {
		s.Now = time.Now
	}
	if s.nonces == nil {
		s.nonces = lease.NewNonces()
	}
	if s.slots == nil {
		s.slots = map[string]*slot{}
	}
	if s.byName == nil {
		s.byName = map[string]*slot{}
	}
	if s.kids == nil {
		s.kids = map[int]int{}
	}
	parent := ctx
	if parent == nil {
		parent = context.Background()
	}
	s.ctx, s.cancel = context.WithCancel(parent)
	file := s.File
	s.mu.Unlock()

	if err := s.openMetrics(file); err != nil {
		s.Close()
		return err
	}
	if file.LabExecAsDaemon {
		s.logger().Warn("lab", "decision", "lab_exec_as_daemon",
			"note", "exec children without a user run as the daemon and can take it over; never in production")
	}
	if file.Source == "local" {
		if err := s.applyServices(file.Active()); err != nil {
			s.Close()
			return err
		}
		if err := notifyReady(); err != nil {
			s.Close()
			return err
		}
		return nil
	}
	if file.ControlPub == "" {
		s.Close()
		return errors.New("not_enrolled")
	}
	key, fp, err := s.readPin(file.ControlPub, nil)
	if err != nil {
		s.Close()
		return err
	}
	if file.NonceFile == "" {
		s.Close()
		return errors.New("bad_path: nonce_file")
	}
	nonceFile, err := stateFile(file.NonceFile)
	if err != nil {
		s.Close()
		return err
	}
	s.loadNonces(nonceFile, fp, file.HostID)
	s.mu.Lock()
	s.pinned = key
	s.mu.Unlock()
	s.logger().Info("pin", "sha256", fp)
	if err := s.openGrant(file.GrantSocket); err != nil {
		s.Close()
		return err
	}
	if err := notifyReady(); err != nil {
		s.Close()
		return err
	}
	s.mu.Lock()
	ln := s.grant
	s.mu.Unlock()
	go s.acceptGrant(ln)
	return nil
}

// Run starts the process, writes the pid file, and serves until SIGTERM,
// SIGINT, or ctx cancel. SIGHUP reloads. A changed control key is returned
// so the process exits. Tests use Start.
func (s *Server) Run(ctx context.Context) error {
	if err := s.Start(ctx); err != nil {
		return err
	}
	defer s.Close()
	s.mu.Lock()
	pidPath := ""
	if s.File != nil {
		pidPath = s.File.PIDFile
	}
	s.mu.Unlock()
	if pidPath != "" {
		resolved, err := stateFile(pidPath)
		if err != nil {
			return err
		}
		pidPath = resolved
		if err := WritePID(pidPath, os.Getpid()); err != nil {
			return err
		}
		s.mu.Lock()
		s.pidPath = pidPath
		s.mu.Unlock()
	}
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGHUP, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigs)
	go s.sweepLoop()
	for {
		select {
		case <-s.ctx.Done():
			return nil
		case sig := <-sigs:
			switch sig {
			case syscall.SIGHUP:
				err := s.Reload()
				if err != nil && Code(err) == "control_pubkey_changed" {
					return err
				}
				if err != nil {
					s.logCode("reload", err)
				}
			case syscall.SIGTERM, syscall.SIGINT:
				return nil
			}
		}
	}
}

func (s *Server) sweepLoop() {
	t := time.NewTicker(200 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
			s.tick()
		}
	}
}

// tick is one sweepLoop step: lapse an expired lease, then log the count of
// refusal lines left out for any service whose flood has stopped.
func (s *Server) tick() {
	s.Sweep()
	for svc, n := range s.denies.flush(s.now()) {
		s.logger().Info("decision", "service", svc, "decision", "suppressed", "suppressed", n)
	}
}

// Reload validates a new file. A bad file keeps the running generation.
// A changed control public key is returned and the file is left in place.
func (s *Server) Reload() error {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	s.mu.Lock()
	if s.stopped || s.ctx == nil {
		s.mu.Unlock()
		return errors.New("closed")
	}
	path := ""
	var old *config.File
	if s.File != nil {
		path = s.File.Path
		old = s.File
	}
	pinned := append(ed25519.PublicKey(nil), s.pinned...)
	s.mu.Unlock()
	if path == "" {
		return errors.New("bad_config")
	}
	f, err := config.Load(path)
	if err != nil {
		return err
	}
	if old != nil && f.Source != old.Source {
		return errors.New("bad_source")
	}
	if err := f.CheckRunAs(); err != nil {
		return err
	}
	if old != nil && f.Source == "fleet" && f.NonceFile != old.NonceFile {
		return errors.New("restart_required")
	}
	if f.ControlPub != "" {
		key, fp, err := s.readPin(f.ControlPub, pinned)
		if err != nil {
			return err
		}
		s.mu.Lock()
		s.pinned = key
		s.mu.Unlock()
		s.logger().Info("pin", "sha256", fp)
	}
	if f.Source == "local" {
		if err := s.applyLocked(f.Active()); err != nil {
			return err
		}
	}
	s.mu.Lock()
	s.File = f
	s.mu.Unlock()
	return nil
}

// Close stops listeners and children. It is safe to call more than once.
func (s *Server) Close() {
	s.closeOnce.Do(func() {
		s.applyMu.Lock()
		s.mu.Lock()
		s.stopped = true
		grant := s.grant
		httpSrv := s.httpSrv
		pid := s.pidPath
		metricsPath := s.metricsPath
		cancel := s.cancel
		slots := s.slots
		kids := s.kids
		s.slots = map[string]*slot{}
		s.byName = map[string]*slot{}
		s.kids = map[int]int{}
		s.grant = nil
		s.httpSrv = nil
		s.mu.Unlock()
		s.applyMu.Unlock()
		if cancel != nil {
			cancel()
		}
		if grant != nil {
			if err := closeListen(grant, nil); err != nil {
				s.logCode("grant", err)
			}
		}
		if httpSrv != nil {
			hctx, hcancel := context.WithTimeout(context.Background(), 2*time.Second)
			err := httpSrv.Shutdown(hctx)
			hcancel()
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.logCode("metrics", err)
			}
		}
		for _, sl := range slots {
			sl.mu.Lock()
			name := sl.name
			sl.mu.Unlock()
			if err := sl.shutdown(); err != nil {
				s.logCode(name, err)
			}
		}
		for pid, uid := range kids {
			if err := killGroup(pid, uid); err != nil {
				s.logCode("", err)
			}
		}
		if pid != "" {
			if err := os.Remove(pid); err != nil && !errors.Is(err, os.ErrNotExist) {
				s.logCode("pid", err)
			}
		}
		if metricsPath != "" {
			if err := os.Remove(metricsPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				s.logCode("metrics", err)
			}
		}
	})
}

// Sweep closes fleet listeners once now is strictly after the lease expiry.
// expires == 0 is a no-op. Tests call Sweep directly.
func (s *Server) Sweep() {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return
	}
	exp := s.expires
	nowUnix := s.now().Unix()
	s.mu.Unlock()
	if exp == 0 || nowUnix <= exp {
		return
	}
	if err := s.applyLocked(nil); err != nil && Code(err) != "closed" {
		s.logCode("lease", err)
	}
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return
	}
	s.hasHash = false
	s.tableHash = [32]byte{}
	s.rowsHash = [32]byte{}
	s.expires = 0
	s.mu.Unlock()
	if s.metrics != nil {
		s.metrics.SetDegraded("lapsed")
	}
}

// ApplyGrant verifies one listen frame and installs it. uid is the peer uid
// the caller already observed. A mismatch is refused before the nonce is spent.
func (s *Server) ApplyGrant(uid int, frame []byte) error {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	return s.applyGrantLocked(uid, frame)
}

func (s *Server) applyGrantLocked(uid int, frame []byte) error {
	s.mu.Lock()
	if s.stopped || s.ctx == nil {
		s.mu.Unlock()
		return errors.New("closed")
	}
	file := s.File
	pinned := append(ed25519.PublicKey(nil), s.pinned...)
	hasHash := s.hasHash
	oldRows := s.rowsHash
	s.mu.Unlock()
	if file == nil || file.Source != "fleet" {
		err := errors.New("source_local")
		s.grantLog(err)
		return err
	}
	if uid < 0 {
		err := errors.New("peer_unidentified")
		s.grantLog(err)
		return err
	}
	if uid != 0 && uid != os.Getuid() {
		err := errors.New("peer_uid")
		s.grantLog(err)
		return err
	}
	l, payload, err := lease.DecodeFrame(frame)
	if err != nil {
		s.grantLog(err)
		return err
	}
	if err := lease.Verify(pinned, &l, file.HostID, payload, s.now()); err != nil {
		s.grantLog(err)
		return err
	}
	if l.ExpiresUnix <= s.now().Unix() {
		return errors.New("expired")
	}
	// The order (batch B): a v2 payload carries a signed seq, tied to the
	// lease's own expiry. It must be above the high-water mark, and once a
	// v2 lease has applied a v1 lease is stale. All of it is checked before
	// the nonce is spent.
	table, seq, isV2, err := lease.SplitSeq(payload)
	if err == nil && isV2 && !lease.SeqWindowOK(seq, l.ExpiresUnix) {
		err = errors.New("bad_seq")
	}
	if err == nil && !isV2 && file.RequireSeq {
		err = errors.New("seq_required")
	}
	if err != nil {
		s.grantLog(err)
		return err
	}
	s.mu.Lock()
	coldFloor, nonceFile, warm := s.coldFloor, s.nonceFile, s.warm
	hwm, latched, keyFP := s.hwm, s.v2, s.keyFP
	s.mu.Unlock()
	// Cold: an earlier instance may have consumed this lease, unless it
	// expires after coldFloor (loadNonces). Refused before the nonce is
	// spent.
	if coldFloor != 0 && l.ExpiresUnix <= coldFloor {
		err := errors.New("lease_state_cold")
		s.grantLog(err)
		return err
	}
	if isV2 && seq <= hwm || !isV2 && latched {
		err := errors.New("lease_stale")
		s.grantLog(err)
		return err
	}
	if s.nonces == nil || nonceFile == "" {
		err := errors.New("replay")
		s.grantLog(err)
		return err
	}
	lines, err := s.nonces.Consume(l.NonceHex, l.ExpiresUnix, s.now())
	if err != nil {
		s.grantLog(err)
		return err
	}
	next := lease.State{Key: keyFP, Host: file.HostID, Seq: hwm, V2: latched}
	if isV2 {
		next.Seq, next.V2 = seq, true
	}
	// The nonce, the high-water mark and the latch are on disk, in one
	// file, before the lease takes effect, so a restart can neither replay
	// it nor apply an older lease. A failed write refuses the lease and
	// leaves the mark where it was. While cold the file is left missing or
	// malformed and the nonce and the mark stay in memory: a restart is
	// then cold again with a later floor, which covers every lease this
	// instance consumed. Once now reaches coldFloor every lease an earlier
	// instance consumed has expired, so the full set and the mark are
	// written, and the warm latch keeps every later one written: if the
	// clock then stepped back below coldFloor and writes stopped, a restart
	// would find a valid file missing those nonces and start warm.
	// coldFloor itself stays set, so a lease at or below it is still
	// refused after such a step.
	if coldFloor == 0 || warm || s.now().Unix() >= coldFloor {
		if err := writeNonceState(nonceFile, lease.EncodeState(next, lines)); err != nil {
			err = fmt.Errorf("lease_state: %w", err)
			s.grantLog(err)
			return err
		}
		if !warm {
			s.mu.Lock()
			s.warm = true
			s.mu.Unlock()
		}
	}
	s.mu.Lock()
	s.hwm, s.v2 = next.Seq, next.V2
	s.mu.Unlock()
	rows, err := lease.Parse(table)
	if err != nil {
		s.grantLog(err)
		return err
	}
	svcs, err := config.Materialize(rows, file.CertDir, file.UpstreamRoot, file.ProcessPolicy())
	if err != nil {
		s.grantLog(err)
		return err
	}
	sum := lease.TableHash(payload)
	rowsSum := lease.TableHash(table)
	// Same rows (whatever the seq or header): extend, keep the generation,
	// no rebind. The receipt then names this payload. A later seq with a
	// shorter expiry is the control plane's choice and is accepted.
	if hasHash && subtle.ConstantTimeCompare(oldRows[:], rowsSum[:]) == 1 {
		s.mu.Lock()
		s.expires = l.ExpiresUnix
		s.tableHash = sum
		s.mu.Unlock()
		if s.metrics != nil {
			s.metrics.SetDegraded("")
		}
		return nil
	}
	timeout := time.Unix(l.ExpiresUnix, 0).Sub(s.now())
	if timeout > 20*time.Second {
		timeout = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(s.ctx, timeout)
	defer cancel()
	if err := s.applyContext(ctx, svcs); err != nil {
		s.grantLog(err)
		return err
	}
	s.mu.Lock()
	s.tableHash = sum
	s.rowsHash = rowsSum
	s.hasHash = true
	s.expires = l.ExpiresUnix
	s.mu.Unlock()
	if s.metrics != nil {
		s.metrics.SetDegraded("")
	}
	return nil
}

func (s *Server) grantLog(err error) {
	if err == nil {
		return
	}
	s.logger().Info("grant", "decision", Code(err))
}

// LocalAddr is the kernel address of a service, or nil when it is not listening.
func (s *Server) LocalAddr(name string) net.Addr {
	s.mu.Lock()
	sl := s.byName[name]
	s.mu.Unlock()
	if sl == nil {
		return nil
	}
	sl.mu.Lock()
	ln := sl.ln
	pc := sl.pc
	sl.mu.Unlock()
	if ln != nil {
		return ln.Addr()
	}
	if pc != nil {
		return pc.LocalAddr()
	}
	return nil
}

// Epoch is the bind generation of a service. It increments when the socket
// is opened, not when policy is updated in place.
func (s *Server) Epoch(name string) uint64 {
	s.mu.Lock()
	sl := s.byName[name]
	s.mu.Unlock()
	if sl == nil {
		return 0
	}
	sl.mu.Lock()
	e := sl.epoch
	sl.mu.Unlock()
	return e
}

// Expires is the active lease deadline, unix seconds. Zero means no lease.
func (s *Server) Expires() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.expires
}

// MetricsText is the Prometheus page.
func (s *Server) MetricsText() string {
	if s.metrics == nil {
		return ""
	}
	return s.metrics.Text()
}

// WritePID creates path mode 0644 containing pid.
// WritePID writes pid to path through a fresh temporary file renamed into
// place, so a symlink or another file planted at path is replaced, never
// written through (review 1 L7).
func WritePID(path string, pid int) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".pid-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, werr := tmp.WriteString(strconv.Itoa(pid) + "\n")
	cerr := tmp.Chmod(0o644)
	if err := errors.Join(werr, cerr, tmp.Close()); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

// loadNonces restores the state an earlier instance wrote: its nonces, the
// sequence high-water mark and the v2 latch. A missing, unreadable,
// malformed or legacy (sinetd-nonces/1) file, or one written for another
// control key (keyFP) or host, makes this instance cold, with mark 0, no
// latch and floor startUnix + MaxTTL, where startUnix is now.Unix() here.
// An earlier instance consumed any lease at some wall time t0 <= start,
// and lease.Verify refused an expiry past floor(t0) + MaxTTL (its only
// upper bound; the Skew allowance is for past expiries only), and
// floor(t0) <= startUnix. So a lease expiring after the floor was never
// consumed before, and one at or before it is refused (lease_state_cold):
// that covers both replay and order, since a lease issued before the
// start is refused whatever its seq. This assumes the wall clock did not
// step back between t0 and start, the same clock lease expiry uses, and
// that the earlier instance ran this Verify (MaxTTL 300 s). A fresh 300 s
// lease is accepted about a second after start; a shorter one waits.
//
// A well-formed file whose mark or a nonce expiry is beyond this clock
// plus MaxTTL and Skew (lease_state_ahead) shows the clock stepped back,
// which breaks that assumption. The daemon is cold as above, but keeps the
// file's mark, latch and nonces: the mark is the control plane's clock, so
// ordering by seq still holds and the nonces still refuse replays. Every
// lease is lease_stale until the control plane signs past the mark;
// `sinetd reset-state` is the override if it never will.
func (s *Server) loadNonces(path, keyFP, host string) {
	now := s.now()
	s.removeStaleTemps(path)
	var st lease.State
	body, err := config.ReadTrusted(path, lease.MaxNonceState)
	if err == nil {
		st, err = s.nonces.LoadState(body, now, keyFP, host)
	}
	s.mu.Lock()
	s.nonceFile = path
	s.keyFP = keyFP
	s.hwm, s.v2 = st.Seq, st.V2
	if err != nil {
		s.coldFloor = now.Unix() + int64(lease.MaxTTL.Seconds())
	}
	s.mu.Unlock()
	if err != nil {
		reason := Code(err)
		if errors.Is(err, os.ErrNotExist) {
			reason = "missing"
		}
		s.logger().Info("nonces", "decision", "lease_state_cold", "reason", reason, "floor", now.Unix()+int64(lease.MaxTTL.Seconds()))
	}
}

// maxTempScan bounds the directory entries removeStaleTemps reads.
const maxTempScan = 256

// removeStaleTemps deletes .nonces-* temp files a crashed writeNonceState
// left beside path, so they cannot pile up on the state filesystem. It reads
// at most maxTempScan entries of that one directory, opened with
// O_NOFOLLOW, and unlinks only regular files this uid owns, relative to the
// directory fd: a symlink or directory with the prefix is left alone, and
// nothing outside the directory is touched.
func (s *Server) removeStaleTemps(path string) {
	fd, err := unix.Open(filepath.Dir(path), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if !errors.Is(err, unix.ENOENT) {
			s.logCode("nonces", err)
		}
		return
	}
	d := os.NewFile(uintptr(fd), filepath.Dir(path))
	defer d.Close()
	names, err := d.Readdirnames(maxTempScan)
	if err != nil && !errors.Is(err, io.EOF) {
		s.logCode("nonces", err)
	}
	removed := 0
	for _, name := range names {
		if !strings.HasPrefix(name, ".nonces-") {
			continue
		}
		var st unix.Stat_t
		if unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
			continue
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Geteuid()) {
			continue
		}
		if err := unix.Unlinkat(fd, name, 0); err != nil {
			s.logCode("nonces", err)
			continue
		}
		removed++
	}
	if removed > 0 {
		s.logger().Info("nonces", "decision", "stale_temps_removed", "count", removed)
	}
}

// writeNonceState replaces path with body: a fresh 0600 temp file in the
// same directory, written and fsynced, renamed into place, then the
// directory fsynced, so a crash leaves the old file or the new one.
func writeNonceState(path string, body []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".nonces-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, werr := tmp.Write(body)
	cerr := tmp.Chmod(0o600)
	serr := tmp.Sync()
	if err := errors.Join(werr, cerr, serr, tmp.Close()); err != nil {
		return errors.Join(err, os.Remove(name))
	}
	if err := os.Rename(name, path); err != nil {
		return errors.Join(err, os.Remove(name))
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

func (s *Server) applyServices(svcs []config.Service) error {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	return s.applyLocked(svcs)
}

func (s *Server) applyLocked(svcs []config.Service) error {
	ctx, cancel := context.WithTimeout(s.ctx, 20*time.Second)
	defer cancel()
	return s.applyContext(ctx, svcs)
}

func (s *Server) applyContext(ctx context.Context, svcs []config.Service) error {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return errors.New("closed")
	}
	old := make(map[string]*slot, len(s.slots))
	for k, sl := range s.slots {
		old[k] = sl
	}
	s.mu.Unlock()

	s.mu.Lock()
	policy := s.File.ProcessPolicy()
	s.mu.Unlock()
	desired := make(map[string]config.Service, len(svcs))
	for i := range svcs {
		svc := copySvc(svcs[i])
		// The file and the signed table were checked already; this
		// covers a service built any other way, as the running process.
		if err := config.DropRule(svc, policy); err != nil {
			return err
		}
		desired[listenKey(svc)] = svc
	}

	type held struct {
		key string
		sl  *slot
		svc config.Service
	}
	var keep []held
	var fresh []config.Service
	var remove []*slot
	for key, sl := range old {
		sl.mu.Lock()
		cur := copySvc(sl.svc)
		sl.mu.Unlock()
		if want, ok := desired[key]; ok {
			if sameSocket(cur, want) {
				keep = append(keep, held{key: key, sl: sl, svc: want})
			} else {
				return errors.New("restart_required")
			}
		} else {
			remove = append(remove, sl)
		}
	}
	for key, svc := range desired {
		if _, ok := old[key]; !ok {
			fresh = append(fresh, svc)
		}
	}

	type opened struct {
		svc    config.Service
		tlsCfg *tls.Config
		ln     net.Listener
		pc     net.PacketConn
	}
	var openedFresh []opened
	abortFresh := func() {
		for _, o := range openedFresh {
			if err := closeListen(o.ln, o.pc); err != nil {
				s.logCode(o.svc.Name, err)
			}
		}
		openedFresh = nil
	}
	for _, svc := range fresh {
		tlsCfg, err := prepTLS(svc)
		if err != nil {
			abortFresh()
			return err
		}
		ln, pc, err := openService(ctx, svc)
		if err != nil {
			abortFresh()
			return err
		}
		openedFresh = append(openedFresh, opened{svc: svc, tlsCfg: tlsCfg, ln: ln, pc: pc})
	}

	type inplace struct {
		h      held
		tlsCfg *tls.Config
	}
	prepared := make([]inplace, 0, len(keep))
	for _, h := range keep {
		tlsCfg, err := prepTLS(h.svc)
		if err != nil {
			abortFresh()
			return err
		}
		prepared = append(prepared, inplace{h: h, tlsCfg: tlsCfg})
	}
	if err := ctx.Err(); err != nil {
		abortFresh()
		return err
	}
	for _, p := range prepared {
		s.updateInPlace(p.h.sl, p.h.svc, p.tlsCfg)
	}

	for i, o := range openedFresh {
		if s.install(listenKey(o.svc), o.svc, o.tlsCfg, o.ln, o.pc, 1) == nil {
			for _, rest := range openedFresh[i+1:] {
				if err := closeListen(rest.ln, rest.pc); err != nil {
					s.logCode(rest.svc.Name, err)
				}
			}
			return errors.New("closed")
		}
	}

	var stopping sync.WaitGroup
	for _, sl := range remove {
		stopping.Add(1)
		go func() { defer stopping.Done(); s.removeSlot(sl) }()
	}
	stopping.Wait()
	s.mu.Lock()
	s.generation++
	s.mu.Unlock()
	return nil
}

func prepTLS(svc config.Service) (*tls.Config, error) {
	if !svc.TLS {
		return nil, nil
	}
	return config.ServerTLS(svc)
}

func (s *Server) updateInPlace(sl *slot, svc config.Service, tlsCfg *tls.Config) {
	sl.mu.Lock()
	oldName := sl.name
	sl.svc = copySvc(svc)
	sl.name = svc.Name
	sl.tlsCfg = tlsCfg
	lim := sl.lim
	sl.mu.Unlock()
	if lim != nil {
		lim.Set(svc.Instances, svc.CPSN, svc.CPSPause)
	}
	if oldName == svc.Name {
		return
	}
	s.mu.Lock()
	if s.byName[oldName] == sl {
		delete(s.byName, oldName)
	}
	if s.byName == nil {
		s.byName = map[string]*slot{}
	}
	s.byName[svc.Name] = sl
	s.mu.Unlock()
}

func (s *Server) removeSlot(sl *slot) {
	sl.mu.Lock()
	name := sl.name
	sl.mu.Unlock()
	s.mu.Lock()
	for k, v := range s.slots {
		if v == sl {
			delete(s.slots, k)
		}
	}
	if s.byName[name] == sl {
		delete(s.byName, name)
	}
	s.mu.Unlock()
	if err := sl.shutdown(); err != nil {
		s.logCode(name, err)
	}
}

func (s *Server) install(key string, svc config.Service, tlsCfg *tls.Config, ln net.Listener, pc net.PacketConn, epoch uint64) *slot {
	sl := &slot{
		name:   svc.Name,
		epoch:  epoch,
		svc:    copySvc(svc),
		tlsCfg: tlsCfg,
		lim:    policy.NewLim(svc.Instances, svc.CPSN, svc.CPSPause),
		ln:     ln,
		pc:     pc,
		done:   make(chan struct{}),
	}
	s.mu.Lock()
	if s.stopped || s.ctx == nil {
		s.mu.Unlock()
		sl.finish()
		if err := closeListen(ln, pc); err != nil {
			s.logCode(svc.Name, err)
		}
		return nil
	}
	child, cancel := context.WithCancel(s.ctx)
	sl.cancel = cancel
	if s.slots == nil {
		s.slots = map[string]*slot{}
	}
	if s.byName == nil {
		s.byName = map[string]*slot{}
	}
	s.slots[key] = sl
	s.byName[svc.Name] = sl
	s.mu.Unlock()
	go s.serveSlot(child, sl)
	return sl
}

func (s *Server) serveSlot(ctx context.Context, sl *slot) {
	defer sl.finish()
	v := sl.view()
	switch {
	case v.svc.Proto == "udp" && v.svc.Backend == "exec":
		s.serveUDPExec(ctx, sl)
	case v.svc.Proto == "udp":
		s.serveUDPProxy(ctx, sl)
	case v.svc.Wait && v.svc.Backend == "exec" && v.tlsCfg == nil:
		s.serveWaitExec(ctx, sl)
	default:
		s.serveAccept(ctx, sl)
	}
}

// metricsConns is the most metrics connections served at once.
const metricsConns = 64

// metricsTimeout bounds reading a whole metrics request and writing its
// response. Tests shorten it.
var metricsTimeout = time.Second

// metricsServer serves one request per connection: keep-alives are off, so
// a slot is held for at most one request, reading it (headers included) is
// bounded by ReadTimeout, writing the answer by WriteTimeout, and headers
// by MaxHeaderBytes (review 1 M3, recheck R4).
func metricsServer(h http.Handler) *http.Server {
	srv := &http.Server{
		Handler:        h,
		ReadTimeout:    metricsTimeout,
		WriteTimeout:   metricsTimeout,
		MaxHeaderBytes: 8 << 10,
	}
	srv.SetKeepAlivesEnabled(false)
	return srv
}

func (s *Server) serveAccept(ctx context.Context, sl *slot) {
	var bo backoff
	for {
		if ctx.Err() != nil {
			return
		}
		sl.mu.Lock()
		ln := sl.ln
		sl.mu.Unlock()
		if ln == nil {
			return
		}
		if err := setAcceptDeadline(ln, time.Now().Add(200*time.Millisecond)); err != nil {
			if ctx.Err() != nil || ignorableClose(err) {
				return
			}
			s.logCode(sl.view().svc.Name, err)
			return
		}
		c, err := ln.Accept()
		if err != nil {
			if isTimeout(err) {
				continue
			}
			if ctx.Err() != nil || ignorableClose(err) {
				return
			}
			s.logCode(sl.view().svc.Name, err)
			if !bo.wait(ctx) {
				return
			}
			continue
		}
		bo.reset()
		go s.handleConn(ctx, sl, c)
	}
}

func (s *Server) handleConn(ctx context.Context, sl *slot, c net.Conn) {
	v := sl.view()
	defer func() {
		if err := closeErr(c); err != nil {
			s.logCode(v.svc.Name, err)
		}
	}()
	local := addrString(c.LocalAddr())
	peer := addrString(c.RemoteAddr())
	if v.svc.Proto == "unix" {
		uid, err := peerUID(c)
		if err != nil || uid < 0 || uid != os.Getuid() {
			s.decision(v.svc.Name, peer, local, string(policy.Deny), v.svc.Backend)
			return
		}
		if v.lim == nil {
			s.decision(v.svc.Name, peer, local, string(policy.Deny), v.svc.Backend)
			return
		}
		d := v.lim.Admit(s.now())
		if d != policy.Accept {
			s.decision(v.svc.Name, peer, local, string(d), v.svc.Backend)
			return
		}
	} else {
		ip := peerIP(c.RemoteAddr())
		d := policy.Gate(ip, v.svc.Nets, v.lim, s.now())
		if d != policy.Accept {
			s.decision(v.svc.Name, peer, local, string(d), v.svc.Backend)
			return
		}
	}
	defer v.lim.Release()
	conn := c
	if v.tlsCfg != nil {
		tlsConn := tls.Server(c, v.tlsCfg)
		hsCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := tlsConn.HandshakeContext(hsCtx)
		cancel()
		if err != nil {
			s.decision(v.svc.Name, peer, local, string(policy.Deny), v.svc.Backend)
			return
		}
		if err := tlsConn.SetDeadline(time.Time{}); err != nil && !ignorableClose(err) {
			s.logCode(v.svc.Name, err)
			return
		}
		conn = tlsConn
	} else if err := c.SetDeadline(time.Time{}); err != nil && !ignorableClose(err) {
		s.logCode(v.svc.Name, err)
		return
	}
	s.decision(v.svc.Name, peer, local, string(policy.Accept), v.svc.Backend)
	var err error
	switch {
	case v.svc.Backend == "exec" && v.tlsCfg != nil:
		err = s.execTLS(ctx, v, conn, peer, local)
	case v.svc.Backend == "exec":
		f, ferr := connFile(conn)
		if ferr != nil {
			s.logCode(v.svc.Name, ferr)
			return
		}
		err = s.runChild(ctx, v.svc, f, peer, local)
	default:
		err = s.proxyConn(ctx, v, conn)
	}
	if err != nil {
		s.logCode(v.svc.Name, err)
	}
}

func (s *Server) openMetrics(f *config.File) error {
	source := f.Source
	reason := "no_lease"
	if source == "local" {
		reason = "source_local"
		if f.LabExecAsDaemon {
			reason = "lab_exec_as_daemon"
		}
	} else {
		source = "fleet"
	}
	s.metrics = metrics.New(source, reason)
	if f.MetricsAddr == "" {
		return nil
	}
	if err := metrics.CheckAddr(f.MetricsNet, f.MetricsAddr); err != nil {
		return err
	}
	var ln net.Listener
	var err error
	var metricsSock string
	if f.MetricsNet == "unix" {
		if metricsSock, err = stateFile(f.MetricsAddr); err != nil {
			return err
		}
		ln, err = listenUnix(s.ctx, metricsSock, "metrics_addr")
	} else {
		ln, err = listenTCP(s.ctx, f.MetricsAddr)
	}
	if err != nil {
		return err
	}
	srv := metricsServer(s.metrics.Handler())
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		if cerr := closeListen(ln, nil); cerr != nil {
			return cerr
		}
		return errors.New("closed")
	}
	s.httpSrv = srv
	if f.MetricsNet == "unix" {
		s.metricsPath = metricsSock
	}
	s.mu.Unlock()
	go func() {
		serr := srv.Serve(newCapListener(ln, metricsConns))
		if serr != nil && !errors.Is(serr, http.ErrServerClosed) {
			s.logCode("metrics", serr)
		}
	}()
	return nil
}

func (s *Server) readPin(path string, existing ed25519.PublicKey) (ed25519.PublicKey, string, error) {
	if path == "" {
		return nil, "", errors.New("not_enrolled")
	}
	body, err := config.ReadTrusted(path, 256)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, "", errors.New("not_enrolled")
		}
		return nil, "", fmt.Errorf("bad_control_pubkey: %w", err)
	}
	return lease.Pin(existing, strings.TrimSpace(string(body)))
}
