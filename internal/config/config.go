// Package config loads a sinetd/1 TOML file.
//
// Threats: the file is untrusted until it parses. Unknown fields, duplicate
// keys, relative exec paths, a public bind with an empty allow list, a
// metrics listener that is not loopback, and a proxy upstream that is not
// 127.0.0.1, ::1, or a socket under upstream_root are rejected. An empty
// allow list denies every peer. source=fleet ignores the service list at
// runtime. This package does not bind or spawn.
package config

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/afterdarksys/sinetd/internal/lease"
)

const (
	maxFile     = 64 * 1024
	maxCert     = 256 * 1024
	maxServices = 64
	maxArgv     = 32
	maxArg      = 256
	maxAllow    = 32
	version     = Schema
	// DefaultInstances is the cap when a service omits instances.
	DefaultInstances = 40
)

// Schema is the config file's version, the one schema this build reads.
const Schema = "sinetd/1"

// PrimaryIPv4 resolves bind=public. Tests replace it. The default returns
// the first non-loopback global-unicast IPv4 on an up interface.
var PrimaryIPv4 = defaultPrimaryIPv4

// File is a checked configuration.
type File struct {
	Path         string
	Source       string
	HostID       string
	ControlPub   string
	GrantSocket  string
	UpstreamRoot string
	// UpstreamRootSet is whether the file names upstream_root itself.
	UpstreamRootSet bool
	// UnixUpstream is whether a local proxy service names a Unix upstream.
	UnixUpstream bool
	CertDir      string
	PIDFile      string
	// NonceFile is the lease state file (fleet): consumed nonces, the
	// sequence high-water mark and the v2 latch, across restarts.
	NonceFile string
	// RequireSeq refuses a v1 (unsequenced) listen table (seq_required).
	RequireSeq bool
	// RunAs is set when the file names run_as, the uid and gid the daemon
	// runs as. check run as root reads private keys as that identity would,
	// and run refuses to start as any other.
	RunAs  bool
	RunUID int
	RunGID int
	// LabExecAsDaemon lets a local exec service run as the daemon's own
	// ids (lab_exec_as_daemon). It is refused in fleet mode.
	LabExecAsDaemon bool
	// SetuidTo and SetgidTo, when set, mirror the supervisor unit's
	// sandbox.setuid_to and setgid_to: the only ids a child may run as.
	SetuidTo    []int
	SetgidTo    []int
	MetricsNet  string
	MetricsAddr string
	Services    []Service
}

// Active is the table Run serves. Fleet mode ignores Services from the file.
func (f *File) Active() []Service {
	if f == nil || f.Source != "local" {
		return nil
	}
	return f.Services
}

// Service is one listener.
type Service struct {
	Name          string
	Proto         string
	Bind          string
	Port          int
	Addr          string
	Backend       string
	Command       []string
	Upstream      string
	Allow         []string
	Nets          []net.IPNet
	Instances     int
	CPSN          int
	CPSPause      time.Duration
	Idle          time.Duration
	Wait          bool
	Stderr        string
	User          string
	Group         string
	UID           int
	GID           int
	TLS           bool
	CertFile      string
	KeyFile       string
	ClientCAFile  string
	ProxyProtocol string
	// CertPEM, KeyPEM, and ClientCAPEM are the bytes a fleet grant checked.
	// Local services leave them nil; the server reads the paths at bind.
	CertPEM     []byte
	KeyPEM      []byte
	ClientCAPEM []byte
}

type rawFile struct {
	Version  string       `toml:"version"`
	Defaults rawDefaults  `toml:"defaults"`
	Daemon   rawDaemon    `toml:"daemon"`
	Service  []rawService `toml:"service"`
}

type rawDefaults struct {
	User  string `toml:"user"`
	Group string `toml:"group"`
}

type rawDaemon struct {
	Source       string  `toml:"source"`
	HostID       string  `toml:"host_id"`
	ControlPub   string  `toml:"control_pub_file"`
	GrantSocket  string  `toml:"grant_socket"`
	UpstreamRoot string  `toml:"upstream_root"`
	CertDir      string  `toml:"cert_dir"`
	PIDFile      string  `toml:"pid_file"`
	RunAs        string  `toml:"run_as"`
	NonceFile    string  `toml:"nonce_file"`
	RequireSeq   bool    `toml:"require_seq"`
	Metrics      string  `toml:"metrics"`
	Lab          bool    `toml:"lab_exec_as_daemon"`
	SetuidTo     []int64 `toml:"setuid_to"`
	SetgidTo     []int64 `toml:"setgid_to"`
}

type rawService struct {
	Name          string   `toml:"name"`
	Listen        string   `toml:"listen"`
	Bind          string   `toml:"bind"`
	Port          int      `toml:"port"`
	Proto         string   `toml:"proto"`
	Backend       string   `toml:"backend"`
	Command       []string `toml:"command"`
	Upstream      string   `toml:"upstream"`
	Allow         []string `toml:"allow"`
	Instances     *int     `toml:"instances"`
	CPS           string   `toml:"cps"`
	Idle          string   `toml:"idle"`
	Wait          *bool    `toml:"wait"`
	Stderr        string   `toml:"stderr"`
	User          string   `toml:"user"`
	Group         string   `toml:"group"`
	TLS           bool     `toml:"tls"`
	Cert          string   `toml:"cert"`
	Key           string   `toml:"key"`
	ClientCA      string   `toml:"client_ca"`
	ProxyProtocol string   `toml:"proxy_protocol"`
}

// Load reads path and validates it. The file must be owned by root or the
// euid and must not be group- or other-writable.
func Load(path string) (*File, error) {
	body, err := ReadTrusted(path, maxFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("config_missing")
		}
		return nil, err
	}
	f, err := parse(body, path)
	if err != nil {
		return nil, err
	}
	f.Path = path
	return f, nil
}

// LoadDirs reads path as Load does, for `sinetd setup-dirs`, which runs as
// root: it checks the file as strictly (unknown fields, version, source,
// run_as, the state paths, upstream_root, metrics, the id lists and the
// service count), but reads no other file and stats nothing: no control
// key, no certificate or private key, no command, no user database. Of the
// services it reads only whether a proxy names a Unix upstream, which must
// still be under upstream_root.
func LoadDirs(path string) (*File, error) {
	body, err := ReadTrusted(path, maxFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("config_missing")
		}
		return nil, err
	}
	f, err := parseFile(body, path, true)
	if err != nil {
		return nil, err
	}
	f.Path = path
	return f, nil
}

// Parse validates TOML bytes. path is recorded for errors and reloads; the
// bytes are not read from disk, so Parse does not check permissions. Load does.
func Parse(body []byte, path string) (*File, error) {
	f, err := parse(body, path)
	if err != nil {
		return nil, err
	}
	f.Path = path
	return f, nil
}

func parse(body []byte, path string) (*File, error) {
	return parseFile(body, path, false)
}

// parseFile is parse; dirsOnly stops after the daemon table (LoadDirs).
func parseFile(body []byte, path string, dirsOnly bool) (*File, error) {
	if len(body) > maxFile {
		return nil, errors.New("file_size")
	}
	var raw rawFile
	// v1.6.0 has no DisallowUnknownFields. Undecoded is the strict check.
	md, err := toml.NewDecoder(bytes.NewReader(body)).Decode(&raw)
	if err != nil {
		return nil, fmt.Errorf("bad_config: %w", err)
	}
	if undec := md.Undecoded(); len(undec) > 0 {
		return nil, unknownField(undec[0].String())
	}
	if raw.Version != version {
		return nil, errors.New("bad_version")
	}
	src := raw.Daemon.Source
	if src != "local" && src != "fleet" {
		return nil, errors.New("bad_source")
	}
	f := &File{
		Path:         path,
		Source:       src,
		HostID:       raw.Daemon.HostID,
		ControlPub:   raw.Daemon.ControlPub,
		GrantSocket:  raw.Daemon.GrantSocket,
		UpstreamRoot: raw.Daemon.UpstreamRoot,
		CertDir:      raw.Daemon.CertDir,
		PIDFile:      raw.Daemon.PIDFile,
		NonceFile:    raw.Daemon.NonceFile,
		RequireSeq:   raw.Daemon.RequireSeq,
		Services:     make([]Service, 0, len(raw.Service)),
	}
	f.UpstreamRootSet = f.UpstreamRoot != ""
	if f.UpstreamRoot == "" {
		f.UpstreamRoot = "/run/sinetd/upstreams"
	}
	if f.CertDir == "" {
		f.CertDir = "/etc/sinetd/certs"
	}
	if f.GrantSocket == "" {
		f.GrantSocket = "/run/sinetd/grant.sock"
	}
	if f.NonceFile == "" {
		// The state directory /run/sinetd is the daemon's own, and no
		// child runs as the daemon (batch P), so this default is final.
		f.NonceFile = "/run/sinetd/nonces"
	}
	if err := absPath("upstream_root", f.UpstreamRoot); err != nil {
		return nil, err
	}
	if err := absPath("cert_dir", f.CertDir); err != nil {
		return nil, err
	}
	if err := absPath("grant_socket", f.GrantSocket); err != nil {
		return nil, err
	}
	if err := absPath("nonce_file", f.NonceFile); err != nil {
		return nil, err
	}
	f.UpstreamRoot = filepath.Clean(f.UpstreamRoot)
	f.CertDir = filepath.Clean(f.CertDir)
	f.GrantSocket = filepath.Clean(f.GrantSocket)
	f.NonceFile = filepath.Clean(f.NonceFile)
	if f.PIDFile != "" {
		if err := absPath("pid_file", f.PIDFile); err != nil {
			return nil, err
		}
		f.PIDFile = filepath.Clean(f.PIDFile)
	}
	if raw.Daemon.RunAs != "" {
		uid, gid, rerr := parseRunAs(raw.Daemon.RunAs)
		if rerr != nil {
			return nil, rerr
		}
		f.RunAs, f.RunUID, f.RunGID = true, uid, gid
	}
	if raw.Daemon.Lab && src != "local" {
		return nil, errors.New("lab_fleet")
	}
	f.LabExecAsDaemon = raw.Daemon.Lab
	if f.SetuidTo, err = parseIDs(raw.Daemon.SetuidTo); err != nil {
		return nil, err
	}
	if f.SetgidTo, err = parseIDs(raw.Daemon.SetgidTo); err != nil {
		return nil, err
	}
	netw, addr, err := parseMetrics(raw.Daemon.Metrics)
	if err != nil {
		return nil, err
	}
	f.MetricsNet, f.MetricsAddr = netw, addr
	if dirsOnly {
		if len(raw.Service) > maxServices {
			return nil, errors.New("too_many_services")
		}
		for _, rs := range raw.Service {
			if rs.Backend == "proxy" && strings.HasPrefix(rs.Upstream, "/") {
				if err := ValidateUpstream(rs.Upstream, f.UpstreamRoot); err != nil {
					return nil, err
				}
				f.UnixUpstream = src == "local"
			}
		}
		return f, nil
	}
	if src == "fleet" {
		if err := fleetIdentity(f); err != nil {
			return nil, err
		}
	}
	if len(raw.Service) > maxServices {
		return nil, errors.New("too_many_services")
	}
	seenName := map[string]struct{}{}
	seenAddr := map[string]string{}
	for _, rs := range raw.Service {
		svc, err := buildService(rs, raw.Defaults, f)
		if err != nil {
			if nameOK(rs.Name) {
				err = &Detail{Service: rs.Name, Err: err}
			}
			return nil, err
		}
		if _, ok := seenName[svc.Name]; ok {
			return nil, &Detail{Service: svc.Name, Err: fmt.Errorf("duplicate_name: %s", svc.Name)}
		}
		seenName[svc.Name] = struct{}{}
		key := svc.Proto + " " + svc.Addr
		if other, ok := seenAddr[key]; ok {
			return nil, &Detail{Service: svc.Name, Err: fmt.Errorf("overlap: %s and %s", other, svc.Name)}
		}
		seenAddr[key] = svc.Name
		if src == "local" {
			if err := checkMaterial(&svc, f); err != nil {
				return nil, &Detail{Service: svc.Name, Err: err}
			}
		}
		if src == "local" && svc.Backend == "proxy" && strings.HasPrefix(svc.Upstream, "/") {
			f.UnixUpstream = true
		}
		f.Services = append(f.Services, svc)
	}
	return f, nil
}

func fleetIdentity(f *File) error {
	if !hostOK(f.HostID) {
		return errors.New("bad_host")
	}
	if f.ControlPub == "" {
		return errors.New("not_enrolled")
	}
	if err := absPath("control_pub_file", f.ControlPub); err != nil {
		return err
	}
	body, err := ReadTrusted(f.ControlPub, 256)
	if err != nil {
		return fmt.Errorf("bad_control_pubkey: %w", err)
	}
	if _, _, err := lease.Pin(nil, strings.TrimSpace(string(body))); err != nil {
		return err
	}
	return nil
}

func hostOK(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == ' ' {
			return false
		}
	}
	return true
}

func buildService(rs rawService, def rawDefaults, f *File) (Service, error) {
	svc := Service{UID: -1, GID: -1, Name: rs.Name, Backend: rs.Backend}
	if !nameOK(rs.Name) {
		return Service{}, errors.New("bad_name")
	}
	if rs.Backend != "exec" && rs.Backend != "proxy" {
		return Service{}, errors.New("bad_backend")
	}
	if err := fillListen(&svc, rs); err != nil {
		return Service{}, err
	}
	svc.Stderr = rs.Stderr
	if svc.Stderr == "" {
		svc.Stderr = "socket"
	}
	if svc.Stderr != "socket" && svc.Stderr != "log" {
		return Service{}, errors.New("bad_stderr")
	}
	svc.ProxyProtocol = rs.ProxyProtocol
	if svc.ProxyProtocol == "" {
		svc.ProxyProtocol = "off"
	}
	if svc.ProxyProtocol != "off" && svc.ProxyProtocol != "v2" {
		return Service{}, errors.New("bad_proxy_protocol")
	}
	if svc.ProxyProtocol == "v2" && svc.Backend != "proxy" {
		return Service{}, errors.New("bad_proxy_protocol")
	}
	inst := DefaultInstances
	if rs.Instances != nil {
		inst = *rs.Instances
	}
	if inst < 1 || inst > 4096 {
		return Service{}, errors.New("bad_instances")
	}
	svc.Instances = inst
	n, pause, err := parseCPS(rs.CPS)
	if err != nil {
		return Service{}, err
	}
	svc.CPSN, svc.CPSPause = n, pause
	idle, err := parseIdle(rs.Idle)
	if err != nil {
		return Service{}, err
	}
	svc.Idle = idle
	if rs.Wait != nil {
		svc.Wait = *rs.Wait
	} else {
		svc.Wait = svc.Proto == "udp"
	}
	if svc.Proto == "udp" && !svc.Wait {
		return Service{}, errors.New("udp_nowait")
	}
	if svc.Proto == "unix" && svc.Wait {
		// The parent must accept so it can check the peer uid. A wait child
		// would own the listener and skip that check.
		return Service{}, errors.New("bad_listen")
	}
	if svc.Proto == "udp" && rs.TLS {
		return Service{}, errors.New("udp_tls")
	}
	userName := rs.User
	groupName := rs.Group
	if userName == "" {
		userName = def.User
	}
	if groupName == "" {
		groupName = def.Group
	}
	uid, gid, err := resolveUser(userName, groupName)
	if err != nil {
		return Service{}, err
	}
	svc.User, svc.Group, svc.UID, svc.GID = userName, groupName, uid, gid
	if svc.UID == 0 || svc.GID == 0 {
		return Service{}, errors.New("root_refused")
	}
	if runtime.GOOS != "linux" && svc.UID >= 0 {
		return Service{}, errors.New("drop_unsupported")
	}
	nets, err := parseAllow(rs.Allow)
	if err != nil {
		return Service{}, err
	}
	svc.Allow, svc.Nets = append([]string(nil), rs.Allow...), nets
	svc.TLS = rs.TLS
	if err := allowRule(&svc); err != nil {
		return Service{}, err
	}
	switch svc.Backend {
	case "exec":
		if rs.Upstream != "" {
			return Service{}, errors.New("upstream_on_exec")
		}
		if err := checkCommand(rs.Command, f.Source == "local"); err != nil {
			return Service{}, err
		}
		svc.Command = append([]string(nil), rs.Command...)
	case "proxy":
		if len(rs.Command) != 0 {
			return Service{}, errors.New("argv_on_proxy")
		}
		if err := ValidateUpstream(rs.Upstream, f.UpstreamRoot); err != nil {
			return Service{}, err
		}
		svc.Upstream = rs.Upstream
	}
	svc.CertFile = rs.Cert
	svc.KeyFile = rs.Key
	svc.ClientCAFile = rs.ClientCA
	if svc.TLS {
		if svc.CertFile == "" || svc.KeyFile == "" {
			return Service{}, errors.New("bad_cert")
		}
		if err := absPath("cert", svc.CertFile); err != nil {
			return Service{}, err
		}
		if err := absPath("key", svc.KeyFile); err != nil {
			return Service{}, err
		}
		if svc.ClientCAFile != "" {
			if err := absPath("client_ca", svc.ClientCAFile); err != nil {
				return Service{}, err
			}
		}
	} else if svc.CertFile != "" || svc.KeyFile != "" || svc.ClientCAFile != "" {
		return Service{}, errors.New("bad_cert")
	}
	// Last, so every other refusal keeps its code: the identity a child
	// would run as, judged for the daemon's run_as (or this process). A
	// fleet file's services never run, so only a local file is judged.
	if f.Source == "local" {
		duid, dgid := f.daemonID()
		if err := DropRule(svc, f.Policy(int(duid), int(dgid))); err != nil {
			return Service{}, err
		}
		// A unix listener admits only a peer with the daemon's uid. No child
		// has it any more, so outside the lab only a root daemon (peer root)
		// can be reached. An explicit peer_uids list is the later design.
		if svc.Proto == "unix" && !f.LabExecAsDaemon && duid != 0 {
			return Service{}, errors.New("unix_unreachable")
		}
	}
	return svc, nil
}

func fillListen(svc *Service, rs rawService) error {
	hasListen := rs.Listen != ""
	hasBind := rs.Bind != "" || rs.Port != 0 || rs.Proto != ""
	if hasListen == hasBind {
		return errors.New("listen_form")
	}
	if hasListen {
		proto, addr, port, err := parseListen(rs.Listen)
		if err != nil {
			return err
		}
		svc.Proto, svc.Addr, svc.Port = proto, addr, port
		if proto == "unix" {
			svc.Bind = "unix"
		} else if ip := hostIP(addr); ip != nil && ip.IsLoopback() {
			svc.Bind = "loopback"
		} else {
			svc.Bind = "literal"
		}
		return nil
	}
	if rs.Proto != "tcp" && rs.Proto != "udp" {
		return errors.New("bad_proto")
	}
	if rs.Port < 1 || rs.Port > 65535 {
		return errors.New("bad_port")
	}
	svc.Proto, svc.Port, svc.Bind = rs.Proto, rs.Port, rs.Bind
	switch rs.Bind {
	case "loopback":
		svc.Addr = net.JoinHostPort("127.0.0.1", strconv.Itoa(rs.Port))
	case "public":
		ip, err := PrimaryIPv4()
		if err != nil {
			return err
		}
		if ip == nil || ip.To4() == nil || !ip.IsGlobalUnicast() || ip.IsLoopback() {
			return errors.New("no_public_addr")
		}
		svc.Addr = net.JoinHostPort(ip.To4().String(), strconv.Itoa(rs.Port))
	default:
		ip := net.ParseIP(rs.Bind)
		if ip == nil || ip.IsUnspecified() {
			return errors.New("bad_bind")
		}
		svc.Addr = net.JoinHostPort(ip.String(), strconv.Itoa(rs.Port))
		svc.Bind = "literal"
	}
	return nil
}

func parseListen(s string) (proto, addr string, port int, err error) {
	if strings.HasPrefix(s, "unix:") {
		p := strings.TrimPrefix(s, "unix:")
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || hasControl(p) {
			return "", "", 0, errors.New("bad_listen")
		}
		return "unix", p, 0, nil
	}
	proto, rest, ok := strings.Cut(s, "/")
	if !ok || (proto != "tcp" && proto != "udp") {
		return "", "", 0, errors.New("bad_listen")
	}
	host, portStr, err := net.SplitHostPort(rest)
	if err != nil {
		return "", "", 0, errors.New("bad_listen")
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsUnspecified() {
		return "", "", 0, errors.New("bad_listen")
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 0 || p > 65535 {
		return "", "", 0, errors.New("bad_port")
	}
	if proto == "udp" && p == 0 {
		return "", "", 0, errors.New("bad_port")
	}
	return proto, net.JoinHostPort(ip.String(), strconv.Itoa(p)), p, nil
}

func hostIP(addr string) net.IP {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil
	}
	return net.ParseIP(host)
}

func allowRule(svc *Service) error {
	if svc.Proto == "unix" {
		if len(svc.Allow) != 0 {
			return errors.New("bad_allow")
		}
		return nil
	}
	nonLoop := svc.Bind == "public" || svc.Bind == "literal" && !loopbackAddr(svc.Addr)
	if nonLoop && len(svc.Nets) == 0 {
		return errors.New("public_allow")
	}
	if svc.Wait && svc.Backend == "exec" {
		// A TCP wait child accepts for itself, so no allow list can apply
		// to its peers: the list must already admit every peer that can
		// reach the socket (review 1 M4). With TLS the parent accepts and
		// gates each connection, so wait does not hand the listener over.
		if svc.Proto == "tcp" && !svc.TLS && !admitsAll(svc.Nets, hostIP(svc.Addr), nonLoop) {
			return errors.New("wait_allow")
		}
		// A UDP child owns the socket after the first datagram; idle
		// makes it end so the parent gates the next peer again.
		if svc.Proto == "udp" && svc.Idle <= 0 {
			return errors.New("udp_idle_required")
		}
	}
	return nil
}

// admitsAll reports whether nets admit every peer that can reach a socket
// bound to bind, counting only nets of bind's address family (recheck R3):
// for a non-loopback bind a /0, and for a loopback bind a net holding the
// bind address and, for IPv4, all of 127.0.0.0/8 (a prefix of at most 8),
// since any 127/8 source can connect. A nil bind admits nothing.
func admitsAll(nets []net.IPNet, bind net.IP, nonLoop bool) bool {
	if bind == nil {
		return false
	}
	v4 := bind.To4() != nil
	for _, n := range nets {
		netV4, ones := netFamily(n)
		if netV4 != v4 {
			continue
		}
		if nonLoop && ones == 0 {
			return true
		}
		if !nonLoop && n.Contains(bind) && (!v4 || ones <= 8) {
			return true
		}
	}
	return false
}

// netFamily reports whether n is an IPv4 net and its prefix length in that
// family. An IPv4-mapped IPv6 net (::ffff:a.b.c.d/96 and longer) is IPv4,
// as Contains treats it, so ::ffff:0.0.0.0/96 is 0.0.0.0/0.
func netFamily(n net.IPNet) (bool, int) {
	ones, bits := n.Mask.Size()
	if bits == 32 {
		return true, ones
	}
	if bits == 128 && ones >= 96 && n.IP.To4() != nil {
		return true, ones - 96
	}
	return false, ones
}

func loopbackAddr(addr string) bool {
	ip := hostIP(addr)
	return ip != nil && ip.IsLoopback()
}

func parseAllow(in []string) ([]net.IPNet, error) {
	if len(in) > maxAllow {
		return nil, errors.New("bad_allow")
	}
	out := make([]net.IPNet, 0, len(in))
	for _, s := range in {
		if _, n, err := net.ParseCIDR(s); err != nil || n == nil {
			return nil, errors.New("bad_allow")
		} else {
			out = append(out, *n)
		}
	}
	return out, nil
}

func checkCommand(cmd []string, exist bool) error {
	if len(cmd) == 0 || len(cmd) > maxArgv {
		return errors.New("bad_argv")
	}
	for _, a := range cmd {
		if a == "" || len(a) > maxArg || strings.ContainsAny(a, "\r\n") || strings.ContainsRune(a, 0) {
			return errors.New("bad_field")
		}
	}
	p := cmd[0]
	if hasControl(p) {
		return &Detail{Field: "command", Err: errors.New("bad_path: command")}
	}
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.Contains(p, "..") {
		return errors.New("exec_relative")
	}
	if !exist {
		return nil
	}
	fi, err := os.Stat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
		return errors.New("exec_not_found")
	}
	return nil
}

// ValidateUpstream allows 127.0.0.1, ::1, or an absolute socket under root.
// Hostnames are refused. There is no DNS lookup.
func ValidateUpstream(upstream, root string) error {
	if upstream == "" || len(upstream) > maxArg || hasControl(upstream) {
		return errors.New("bad_upstream")
	}
	if strings.HasPrefix(upstream, "/") {
		return underRoot(upstream, root)
	}
	host, portStr, err := net.SplitHostPort(upstream)
	if err != nil {
		return errors.New("bad_upstream")
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return errors.New("bad_upstream")
	}
	v4 := ip.To4()
	if v4 != nil {
		if !v4.Equal(net.IPv4(127, 0, 0, 1)) {
			return errors.New("bad_upstream")
		}
	} else if !ip.Equal(net.IPv6loopback) {
		return errors.New("bad_upstream")
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return errors.New("bad_upstream")
	}
	return nil
}

func underRoot(path, root string) error {
	if root == "" {
		return errors.New("bad_upstream")
	}
	path = filepath.Clean(path)
	root = filepath.Clean(root)
	if !filepath.IsAbs(path) || !filepath.IsAbs(root) || path == root {
		return errors.New("bad_upstream")
	}
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return errors.New("bad_upstream")
	}
	return nil
}

func checkMaterial(svc *Service, f *File) error {
	if !svc.TLS {
		return nil
	}
	if _, err := ReadTrusted(svc.CertFile, maxCert); err != nil {
		return fmt.Errorf("bad_cert: %w", err)
	}
	uid, gid := f.daemonID()
	if _, err := readSecretAs(svc.KeyFile, maxCert, uid, gid); err != nil {
		return fmt.Errorf("bad_cert: %w", err)
	}
	if _, err := tls.LoadX509KeyPair(svc.CertFile, svc.KeyFile); err != nil {
		return errors.New("bad_cert")
	}
	if svc.ClientCAFile == "" {
		return nil
	}
	b, err := ReadTrusted(svc.ClientCAFile, maxCert)
	if err != nil {
		return fmt.Errorf("bad_cert: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return errors.New("bad_cert")
	}
	return nil
}

// parseRunAs reads run_as, "uid:gid" in decimal.
func parseRunAs(s string) (int, int, error) {
	u, g, ok := strings.Cut(s, ":")
	if !ok {
		return -1, -1, errors.New("bad_run_as")
	}
	uid, uerr := strconv.ParseUint(u, 10, 32)
	gid, gerr := strconv.ParseUint(g, 10, 32)
	if uerr != nil || gerr != nil || uid == 1<<32-1 || gid == 1<<32-1 {
		return -1, -1, errors.New("bad_run_as")
	}
	return int(uid), int(gid), nil
}

// daemonID is the identity whose view of a private key counts: run_as when
// the file sets it, otherwise this process's euid and egid.
func (f *File) daemonID() (uint32, uint32) {
	if f != nil && f.RunAs {
		return uint32(f.RunUID), uint32(f.RunGID)
	}
	return uint32(os.Geteuid()), uint32(os.Getegid())
}

// CheckRunAs refuses a process whose euid or egid is not run_as
// (run_as_mismatch), so the key layout check approved is the one run reads.
// A file without run_as passes.
func (f *File) CheckRunAs() error {
	if f == nil || !f.RunAs {
		return nil
	}
	if os.Geteuid() != f.RunUID || os.Getegid() != f.RunGID {
		return errors.New("run_as_mismatch")
	}
	return nil
}

// resolveUser maps user and group to ids. A decimal user is a uid, read
// without the user database, which the shipped unit's Landlock domain
// cannot read; it then needs a group, decimal or a name.
func resolveUser(name, group string) (int, int, error) {
	if name == "" && group == "" {
		return -1, -1, nil
	}
	if name == "" {
		return -1, -1, errors.New("bad_user")
	}
	if uid, ok := decimalID(name); ok {
		if group == "" {
			return -1, -1, errors.New("bad_user")
		}
		gid, ok := decimalID(group)
		if !ok {
			g, err := user.LookupGroup(group)
			if err != nil {
				return -1, -1, errors.New("bad_user")
			}
			if gid, err = strconv.Atoi(g.Gid); err != nil || !lease.ValidID(gid) {
				return -1, -1, errors.New("bad_user")
			}
		}
		return uid, gid, nil
	}
	if !nameOKUser(name) {
		return -1, -1, errors.New("bad_user")
	}
	u, err := user.Lookup(name)
	if err != nil {
		return -1, -1, errors.New("bad_user")
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil || uid < 0 {
		return -1, -1, errors.New("bad_user")
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil || gid < 0 {
		return -1, -1, errors.New("bad_user")
	}
	if group != "" {
		if id, ok := decimalID(group); ok {
			return uid, id, nil
		}
		g, err := user.LookupGroup(group)
		if err != nil {
			return -1, -1, errors.New("bad_user")
		}
		gid, err = strconv.Atoi(g.Gid)
		if err != nil || gid < 0 {
			return -1, -1, errors.New("bad_user")
		}
	}
	return uid, gid, nil
}

// decimalID reads s as a decimal id when it is all digits. An id that does
// not fit a Linux credential is reported as decimal but not ok, which
// callers treat as bad_user.
func decimalID(s string) (int, bool) {
	if s == "" || len(s) > 10 {
		return 0, false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || !lease.ValidID(n) {
		return 0, false
	}
	return n, true
}

// nameOKUser refuses a user name that is all digits but not a valid id, so
// it is never looked up as a name.
func nameOKUser(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return true
		}
	}
	return false
}

func parseCPS(s string) (int, time.Duration, error) {
	if s == "" {
		return 0, 0, nil
	}
	a, b, ok := strings.Cut(s, "/")
	if !ok {
		return 0, 0, errors.New("bad_cps")
	}
	n, err1 := strconv.Atoi(a)
	p, err2 := strconv.Atoi(b)
	if err1 != nil || err2 != nil || n < 1 || n > 1_000_000 || p < 1 || p > 86400 {
		return 0, 0, errors.New("bad_cps")
	}
	return n, time.Duration(p) * time.Second, nil
}

func parseIdle(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < time.Second || d > 24*time.Hour || d%time.Second != 0 {
		return 0, errors.New("bad_idle")
	}
	return d, nil
}

func parseMetrics(s string) (string, string, error) {
	if s == "" {
		return "", "", nil
	}
	if strings.HasPrefix(s, "unix:") {
		p := strings.TrimPrefix(s, "unix:")
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || hasControl(p) {
			return "", "", errors.New("metrics_addr")
		}
		return "unix", p, nil
	}
	netw, rest, ok := strings.Cut(s, "/")
	if !ok || netw != "tcp" {
		return "", "", errors.New("metrics_addr")
	}
	host, _, err := net.SplitHostPort(rest)
	if err != nil {
		return "", "", errors.New("metrics_addr")
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return "", "", errors.New("metrics_addr")
	}
	return "tcp", rest, nil
}

// hasControl reports whether s holds a byte below 0x20 or 0x7f: no path
// sinetd uses needs one, and one printed raw could forge a line.
func hasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func absPath(what, p string) error {
	if p == "" || !filepath.IsAbs(p) || hasControl(p) || filepath.Clean(p) != p {
		return &Detail{Field: what, Err: fmt.Errorf("bad_path: %s", what)}
	}
	return nil
}

// Detail says which service or field an error is about, for `sinetd
// check --json`. Its text is the wrapped error's, unchanged, so the
// printed code and serve.Code are the same with or without it.
type Detail struct {
	Service string
	Field   string
	Err     error
}

func (d *Detail) Error() string { return d.Err.Error() }

func (d *Detail) Unwrap() error { return d.Err }

// fieldKey is the only spelling of an unknown key that --json echoes:
// lowercase snake_case words of 1 to 12 letters joined by dots, at most
// 40 bytes, as every real sinetd/1 key is. Anything else (a quoted key,
// mixed case, digits, a long run of letters, a pasted token) is left out,
// so a secret mistyped as a key does not reach JSON output.
var fieldKey = regexp.MustCompile(`^[a-z]{1,12}(_[a-z]{1,12})*(\.[a-z]{1,12}(_[a-z]{1,12})*)*$`)

// unknownField is bad_config for an unknown key, with the key as the
// field detail only when it is spelt like a key (fieldKey).
func unknownField(key string) error {
	err := fmt.Errorf("bad_config: unknown field %s", key)
	if len(key) > 40 || !fieldKey.MatchString(key) {
		return err
	}
	return &Detail{Field: key, Err: err}
}

// Fields returns every key of the sinetd/1 schema: the top-level keys and
// tables (version, defaults, daemon, service) and each key inside them,
// sorted. It is read from the decoder's own struct tags.
func Fields() []string {
	set := map[string]bool{}
	var walk func(t reflect.Type)
	walk = func(t reflect.Type) {
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			tag := f.Tag.Get("toml")
			if tag == "" {
				continue
			}
			set[tag] = true
			ft := f.Type
			for ft.Kind() == reflect.Slice || ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				walk(ft)
			}
		}
	}
	walk(reflect.TypeOf(rawFile{}))
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func nameOK(s string) bool {
	if s == "" || len(s) > 63 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for _, r := range s {
		if r != '-' && (r < 'a' || r > 'z') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

func defaultPrimaryIPv4() (net.IP, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, errors.New("no_public_addr")
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok || ipnet.IP == nil {
				continue
			}
			ip := ipnet.IP.To4()
			if ip == nil || !ip.IsGlobalUnicast() || ip.IsLoopback() {
				continue
			}
			return append(net.IP(nil), ip...), nil
		}
	}
	return nil, errors.New("no_public_addr")
}
