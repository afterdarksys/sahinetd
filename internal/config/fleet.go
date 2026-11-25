package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"runtime"
	"strconv"

	"github.com/afterdarksys/sinetd/internal/lease"
)

// Threats: a signed row is still not a program. Materialize resolves only
// loopback or the host primary address, refuses an upstream that is not
// local, checks cert hashes against the files it reads, and on non-Linux
// refuses a uid. An exec row must name ids other than the daemon's and
// root's, and inside setuid_to and setgid_to when those are set (DropRule:
// a row's uid "-" is drop_required). A hash mismatch or a missing binary fails the grant and
// leaves the running generation alone. Names cannot contain a slash.

// Materialize turns signed rows into services. certDir holds name.crt,
// name.key, and name.client.crt. upstreamRoot bounds socket upstreams.
// policy is the daemon's drop policy; Lab is ignored, since a signed table
// is never the lab.
func Materialize(rows []lease.Row, certDir, upstreamRoot string, policy DropPolicy) ([]Service, error) {
	policy.Lab = false
	if len(rows) > maxServices {
		return nil, errors.New("too_many_services")
	}
	certDir = filepath.Clean(certDir)
	if err := absPath("cert_dir", certDir); err != nil {
		return nil, err
	}
	out := make([]Service, 0, len(rows))
	seenName := map[string]struct{}{}
	seenAddr := map[string]string{}
	for i := range rows {
		svc, err := materializeOne(rows[i], certDir, upstreamRoot)
		if err != nil {
			return nil, err
		}
		if err := DropRule(svc, policy); err != nil {
			return nil, err
		}
		if _, ok := seenName[svc.Name]; ok {
			return nil, errors.New("duplicate_name")
		}
		seenName[svc.Name] = struct{}{}
		key := svc.Proto + " " + svc.Addr
		if other, ok := seenAddr[key]; ok {
			return nil, fmt.Errorf("overlap: %s and %s", other, svc.Name)
		}
		seenAddr[key] = svc.Name
		out = append(out, svc)
	}
	return out, nil
}

func materializeOne(row lease.Row, certDir, upstreamRoot string) (Service, error) {
	if (row.UID != -1 && !lease.ValidID(row.UID)) || (row.GID != -1 && !lease.ValidID(row.GID)) || (row.UID < 0) != (row.GID < 0) {
		return Service{}, errors.New("bad_id")
	}
	// A signed row never asks for root (review 1 I10).
	if row.UID == 0 || row.GID == 0 {
		return Service{}, errors.New("root_refused")
	}
	if !nameOK(row.Name) {
		return Service{}, errors.New("bad_name")
	}
	if row.Proto != "tcp" && row.Proto != "udp" {
		return Service{}, errors.New("bad_proto")
	}
	addr, err := fleetAddr(row)
	if err != nil {
		return Service{}, err
	}
	nets, err := parseAllow(row.Allow)
	if err != nil {
		return Service{}, err
	}
	svc := Service{
		Name:          row.Name,
		Proto:         row.Proto,
		Bind:          row.Bind,
		Port:          row.Port,
		Addr:          addr,
		Backend:       row.Backend,
		Allow:         append([]string(nil), row.Allow...),
		Nets:          nets,
		Instances:     row.Instances,
		CPSN:          row.CPSN,
		CPSPause:      row.CPSPause,
		Idle:          row.Idle,
		Wait:          row.Wait,
		Stderr:        row.Stderr,
		UID:           row.UID,
		GID:           row.GID,
		TLS:           row.TLS,
		ProxyProtocol: row.ProxyProtocol,
	}
	if svc.Instances < 1 {
		svc.Instances = DefaultInstances
	}
	if err := allowRule(&svc); err != nil {
		return Service{}, err
	}
	if runtime.GOOS != "linux" && svc.UID >= 0 {
		return Service{}, errors.New("drop_unsupported")
	}
	switch svc.Backend {
	case "exec":
		if err := checkCommand(row.Command, true); err != nil {
			return Service{}, err
		}
		svc.Command = append([]string(nil), row.Command...)
	case "proxy":
		if err := ValidateUpstream(row.Upstream, upstreamRoot); err != nil {
			return Service{}, err
		}
		svc.Upstream = row.Upstream
	default:
		return Service{}, errors.New("bad_backend")
	}
	if svc.TLS {
		if err := loadFleetCerts(&svc, certDir, row); err != nil {
			return Service{}, err
		}
	}
	return svc, nil
}

func fleetAddr(row lease.Row) (string, error) {
	port := strconv.Itoa(row.Port)
	switch row.Bind {
	case "loopback":
		return net.JoinHostPort("127.0.0.1", port), nil
	case "public":
		ip, err := PrimaryIPv4()
		if err != nil {
			return "", err
		}
		if ip == nil || ip.To4() == nil || !ip.IsGlobalUnicast() || ip.IsLoopback() {
			return "", errors.New("no_public_addr")
		}
		return net.JoinHostPort(ip.To4().String(), port), nil
	default:
		return "", errors.New("bad_bind")
	}
}

func loadFleetCerts(svc *Service, certDir string, row lease.Row) error {
	certPath := filepath.Join(certDir, row.Name+".crt")
	keyPath := filepath.Join(certDir, row.Name+".key")
	certPEM, err := ReadTrusted(certPath, maxCert)
	if err != nil {
		return errors.New("bad_cert")
	}
	keyPEM, err := ReadSecret(keyPath, maxCert)
	if err != nil {
		return errors.New("bad_cert")
	}
	if !hashMatch(certPEM, row.CertSHA) || !hashMatch(keyPEM, row.KeySHA) {
		return errors.New("bad_cert")
	}
	var caPEM []byte
	caPath := ""
	if row.ClientCASHA != "" {
		caPath = filepath.Join(certDir, row.Name+".client.crt")
		caPEM, err = ReadTrusted(caPath, maxCert)
		if err != nil || !hashMatch(caPEM, row.ClientCASHA) {
			return errors.New("bad_cert")
		}
	}
	svc.CertFile = certPath
	svc.KeyFile = keyPath
	svc.ClientCAFile = caPath
	svc.CertPEM = certPEM
	svc.KeyPEM = keyPEM
	svc.ClientCAPEM = caPEM
	if _, err := tlsPair(certPEM, keyPEM, caPEM); err != nil {
		return err
	}
	return nil
}

func hashMatch(b []byte, want string) bool {
	sum := sha256.Sum256(b)
	return lease.HashEqual(hex.EncodeToString(sum[:]), want)
}

func tlsPair(certPEM, keyPEM, caPEM []byte) (struct{}, error) {
	if _, err := ServerTLS(Service{CertPEM: certPEM, KeyPEM: keyPEM, ClientCAPEM: caPEM, TLS: true}); err != nil {
		return struct{}{}, err
	}
	return struct{}{}, nil
}
