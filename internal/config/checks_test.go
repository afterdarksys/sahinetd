package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/afterdarksys/sinetd/internal/lease"
)

func genCert(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
}

func put(t *testing.T, p string, b []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(p, b, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func tok(err error) string {
	if err == nil {
		return ""
	}
	s, _, _ := strings.Cut(err.Error(), ":")
	return s
}

func sha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// Review 1 untested checks: underRoot refuses every path that leaves the
// upstream root, by ".." or by a sibling sharing a prefix.
func TestUnderRoot(t *testing.T) {
	for p, ok := range map[string]bool{
		"/srv/up/a.sock": true, "/srv/up/x/b.sock": true,
		"/srv/up": false, "/srv/up/../etc/passwd": false, "/etc/x.sock": false, "/srv/upx/a.sock": false, "/srv/up/..": false, "relative": false,
	} {
		if got := underRoot(p, "/srv/up") == nil; got != ok {
			t.Errorf("%s: %v, want %v", p, got, ok)
		}
	}
}

// Review 1 untested checks: a unix service cannot use wait, since the
// parent must accept to read the peer uid.
func TestUnixWaitRefused(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sinetd.toml")
	head := "version = \"sinetd/1\"\n\n[daemon]\nsource = \"local\"\nlab_exec_as_daemon = true\n\n"
	svc := rootUser("[[service]]\nname = \"u\"\nlisten = \"unix:" + filepath.Join(dir, "u.sock") + "\"\nbackend = \"exec\"\ncommand = [\"/bin/cat\"]\nwait = true\n")
	put(t, p, []byte(head+svc), 0o644)
	if _, err := Load(p); tok(err) != "bad_listen" {
		t.Fatalf("unix wait: %v", err)
	}
	put(t, p, []byte(head+strings.Replace(svc, "wait = true\n", "", 1)), 0o644)
	if _, err := Load(p); err != nil {
		t.Fatalf("unix nowait: %v", err)
	}
}

// Review 1 untested checks: a client CA turns on required, verified client
// certificates.
func TestClientCARequiresClientCert(t *testing.T) {
	certPEM, keyPEM := genCert(t)
	cfg, err := ServerTLS(Service{TLS: true, CertPEM: certPEM, KeyPEM: keyPEM, ClientCAPEM: certPEM})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ClientAuth != tls.RequireAndVerifyClientCert || cfg.ClientCAs == nil {
		t.Fatalf("client auth %v", cfg.ClientAuth)
	}
	cfg, err = ServerTLS(Service{TLS: true, CertPEM: certPEM, KeyPEM: keyPEM})
	if err != nil || cfg.ClientAuth != tls.NoClientCert {
		t.Fatalf("no CA: %v %v", cfg.ClientAuth, err)
	}
}

// Review 1 untested checks: a fleet row's certificate, key and client CA
// must match the signed hashes.
func TestFleetCertHashPins(t *testing.T) {
	dir := t.TempDir()
	certPEM, keyPEM := genCert(t)
	put(t, filepath.Join(dir, "web.crt"), certPEM, 0o644)
	put(t, filepath.Join(dir, "web.key"), keyPEM, 0o600)
	put(t, filepath.Join(dir, "web.client.crt"), certPEM, 0o644)
	good := lease.Row{Name: "web", CertSHA: sha(certPEM), KeySHA: sha(keyPEM), ClientCASHA: sha(certPEM)}
	var svc Service
	if err := loadFleetCerts(&svc, dir, good); err != nil {
		t.Fatalf("matching hashes: %v", err)
	}
	other := strings.Repeat("0", 64)
	for name, edit := range map[string]func(*lease.Row){
		"cert": func(r *lease.Row) { r.CertSHA = other },
		"key":  func(r *lease.Row) { r.KeySHA = other },
		"ca":   func(r *lease.Row) { r.ClientCASHA = other },
	} {
		r := good
		edit(&r)
		var svc Service
		if err := loadFleetCerts(&svc, dir, r); tok(err) != "bad_cert" {
			t.Errorf("%s hash: %v", name, err)
		}
	}
}
