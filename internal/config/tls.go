package config

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
)

// Threats: a listener certificate is loaded from bytes the caller already
// checked, or from a trusted file read at bind. The minimum version is TLS
// 1.3. Client certificates are required only when a client CA is set.
// Verification never skips the CA. This file does not dial.

// ServerTLS builds the listener config for one service.
func ServerTLS(svc Service) (*tls.Config, error) {
	cert, err := serviceCert(svc)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}
	caPEM, err := clientCAPEM(svc)
	if err != nil {
		return nil, err
	}
	if len(caPEM) == 0 {
		return cfg, nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("bad_cert")
	}
	cfg.ClientCAs = pool
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	return cfg, nil
}

func serviceCert(svc Service) (tls.Certificate, error) {
	certPEM, keyPEM := svc.CertPEM, svc.KeyPEM
	if len(certPEM) == 0 && len(keyPEM) == 0 {
		var err error
		certPEM, err = ReadTrusted(svc.CertFile, maxCert)
		if err != nil {
			return tls.Certificate{}, errors.New("bad_cert")
		}
		keyPEM, err = ReadTrusted(svc.KeyFile, maxCert)
		if err != nil {
			return tls.Certificate{}, errors.New("bad_cert")
		}
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, errors.New("bad_cert")
	}
	return cert, nil
}

func clientCAPEM(svc Service) ([]byte, error) {
	if len(svc.ClientCAPEM) > 0 {
		return svc.ClientCAPEM, nil
	}
	if svc.ClientCAFile == "" {
		return nil, nil
	}
	b, err := ReadTrusted(svc.ClientCAFile, maxCert)
	if err != nil {
		return nil, errors.New("bad_cert")
	}
	return b, nil
}
