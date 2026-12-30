//go:build interop

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Standard libraries only. Verify actual server state and authenticated peer
// reports rather than inferring hybrid negotiation from provider settings.
func TestHybridInterop(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	public := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	for _, profile := range []struct {
		name, group, version, refusal string
		required                      tls.CurveID
	}{
		{"x25519-hybrid", "X25519MLKEM768", "TLSv1.3", "", tls.X25519MLKEM768},
		{"p256-hybrid", "SecP256r1MLKEM768", "TLSv1.3", "", tls.SecP256r1MLKEM768},
		{"p384-hybrid", "SecP384r1MLKEM1024", "TLSv1.3", "", tls.SecP384r1MLKEM1024},
		{"classical-only", "X25519", "TLSv1.3", "no key exchanges", tls.X25519MLKEM768},
		{"old-protocol", "X25519", "TLSv1.2", "unsupported versions", tls.X25519MLKEM768},
	} {
		t.Run(profile.name, func(t *testing.T) {
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			deadline, _ := ctx.Deadline()
			if err := listener.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			server := &tls.Config{
				MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
				Certificates:     []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
				CurvePreferences: []tls.CurveID{profile.required},
			}
			type outcome struct {
				state tls.ConnectionState
				err   error
			}
			done := make(chan outcome, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					done <- outcome{err: err}
					return
				}
				defer conn.Close()
				if err := conn.SetDeadline(deadline); err != nil {
					done <- outcome{err: err}
					return
				}
				secure := tls.Server(conn, server)
				defer secure.Close()
				err = secure.HandshakeContext(ctx)
				done <- outcome{secure.ConnectionState(), err}
			}()
			_, port, _ := net.SplitHostPort(listener.Addr().String())
			cmd := exec.CommandContext(ctx, "node", "peer.mjs", port, profile.group, profile.version)
			cmd.Stdin = bytes.NewReader(public)
			body, peerErr := cmd.Output()
			var peer struct{ Result, Protocol, Suite, Library string }
			if json.Unmarshal(body, &peer) != nil {
				t.Fatal("no valid peer report")
			}
			if peerErr != nil || peer.Result == "unsupported" {
				listener.Close()
				<-done
				t.Fatalf("required peer profile unavailable: %s, OpenSSL %s", profile.group, peer.Library)
			}
			got := <-done
			if profile.refusal != "" {
				if got.err == nil || got.state.HandshakeComplete || peer.Result != "refused" || !strings.Contains(got.err.Error(), profile.refusal) {
					t.Fatalf("expected explicit refusal from both endpoints, peer=%s server=%v", peer.Result, got.err)
				}
				t.Logf("%s %s: refused", profile.version, profile.group)
				return
			}
			if got.err != nil {
				t.Fatal(got.err)
			}
			if !got.state.HandshakeComplete || got.state.Version != tls.VersionTLS13 || got.state.CurveID != profile.required ||
				peer.Result != "connected" || peer.Protocol != "TLSv1.3" || peer.Suite != tls.CipherSuiteName(got.state.CipherSuite) {
				t.Fatal("negotiated state differs from required profile")
			}
			t.Logf("%s ↔ OpenSSL %s: %s %s %s", runtime.Version(), peer.Library, peer.Protocol, peer.Suite, got.state.CurveID)
		})
	}
}
