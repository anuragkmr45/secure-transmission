package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestServerCertificateReloaderSwapsOnlyValidPairs(t *testing.T) {
	directory := t.TempDir()
	certFile := filepath.Join(directory, "server.crt")
	keyFile := filepath.Join(directory, "server.key")
	writeServerCertificatePair(t, certFile, keyFile, 1)

	reloader, err := newServerCertificateReloader(certFile, keyFile)
	if err != nil {
		t.Fatalf("newServerCertificateReloader: %v", err)
	}
	first, err := reloader.GetCertificate(nil)
	if err != nil {
		t.Fatalf("initial certificate: %v", err)
	}
	if first.Leaf != nil {
		t.Fatalf("certificate leaf should remain lazily parsed")
	}
	firstParsed, err := x509.ParseCertificate(first.Certificate[0])
	if err != nil {
		t.Fatalf("parse initial certificate: %v", err)
	}

	writeServerCertificatePair(t, certFile, keyFile, 2)
	if err := reloader.Reload(); err != nil {
		t.Fatalf("reload replacement pair: %v", err)
	}
	second, err := reloader.GetCertificate(nil)
	if err != nil {
		t.Fatalf("replacement certificate: %v", err)
	}
	secondParsed, err := x509.ParseCertificate(second.Certificate[0])
	if err != nil {
		t.Fatalf("parse replacement certificate: %v", err)
	}
	if firstParsed.SerialNumber.Cmp(secondParsed.SerialNumber) == 0 {
		t.Fatalf("reload retained the old certificate serial %s", secondParsed.SerialNumber)
	}

	if err := os.WriteFile(keyFile, []byte("not a private key"), 0o600); err != nil {
		t.Fatalf("write invalid replacement key: %v", err)
	}
	if err := reloader.Reload(); err == nil {
		t.Fatal("invalid replacement pair unexpectedly loaded")
	}
	retained, err := reloader.GetCertificate(nil)
	if err != nil {
		t.Fatalf("retained certificate: %v", err)
	}
	retainedParsed, err := x509.ParseCertificate(retained.Certificate[0])
	if err != nil {
		t.Fatalf("parse retained certificate: %v", err)
	}
	if retainedParsed.SerialNumber.Cmp(secondParsed.SerialNumber) != 0 {
		t.Fatalf("failed reload replaced the last valid certificate")
	}
}

func writeServerCertificatePair(t *testing.T, certFile, keyFile string, serial int64) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: "hexdns-manager"},
		DNSNames:              []string{"localhost"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	privateKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatalf("write certificate: %v", err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKey}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
}
