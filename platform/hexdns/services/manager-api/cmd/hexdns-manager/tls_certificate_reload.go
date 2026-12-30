package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"sync/atomic"
)

// serverCertificateReloader keeps the last validated server certificate and
// swaps it only after the replacement cert/key pair loads successfully. The
// trust-plane operator replaces the files and sends SIGHUP; a bad replacement
// therefore cannot take down existing TLS handshakes.
type serverCertificateReloader struct {
	certFile string
	keyFile  string
	current  atomic.Pointer[tls.Certificate]
}

func newServerCertificateReloader(certFile, keyFile string) (*serverCertificateReloader, error) {
	reloader := &serverCertificateReloader{certFile: certFile, keyFile: keyFile}
	if err := reloader.Reload(); err != nil {
		return nil, err
	}
	return reloader, nil
}

func (r *serverCertificateReloader) Reload() error {
	cert, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return fmt.Errorf("load TLS certificate pair: %w", err)
	}
	r.current.Store(&cert)
	return nil
}

func (r *serverCertificateReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	cert := r.current.Load()
	if cert == nil {
		return nil, fmt.Errorf("TLS certificate is not loaded")
	}
	return cert, nil
}

// clientCAReloader keeps the last valid client trust pool and supplies it to
// new TLS handshakes through GetConfigForClient. The trust-plane operator can
// stage an overlap bundle and send SIGHUP; an unreadable or malformed
// replacement therefore cannot remove currently trusted clients.
type clientCAReloader struct {
	file    string
	base    *tls.Config
	current atomic.Pointer[x509.CertPool]
}

func newClientCAReloader(file string, base *tls.Config) (*clientCAReloader, error) {
	if file == "" || base == nil || base.ClientCAs == nil {
		return nil, nil
	}
	reloader := &clientCAReloader{file: file, base: base.Clone()}
	reloader.current.Store(base.ClientCAs)
	return reloader, nil
}

func (r *clientCAReloader) Reload() error {
	if r == nil {
		return nil
	}
	data, err := os.ReadFile(r.file)
	if err != nil {
		return fmt.Errorf("read TLS client CA file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return fmt.Errorf("parse TLS client CA file")
	}
	r.current.Store(pool)
	return nil
}

func (r *clientCAReloader) GetConfigForClient(*tls.ClientHelloInfo) (*tls.Config, error) {
	if r == nil {
		return nil, nil
	}
	config := r.base.Clone()
	config.GetConfigForClient = nil
	config.ClientCAs = r.current.Load()
	if config.ClientCAs == nil {
		return nil, fmt.Errorf("TLS client CA is not loaded")
	}
	return config, nil
}
