package signing

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifyEmbeddedPublicKeyRejectsTamperedPayload(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey returned error: %v", err)
	}
	payload := map[string]any{"configVersion": "v1", "strictAirgap": true}
	canonical, err := CanonicalJSON(payload)
	if err != nil {
		t.Fatalf("CanonicalJSON returned error: %v", err)
	}
	sum := sha256.Sum256(canonical)
	metadata := Metadata{
		Algorithm:   "Ed25519",
		KeyID:       keyID(publicKey),
		Signature:   base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, canonical)),
		PayloadHash: hex.EncodeToString(sum[:]),
		SignedAt:    "2026-07-21T00:00:00Z",
		PublicKey:   base64.StdEncoding.EncodeToString(publicKey),
	}
	if err := Verify(payload, metadata, ""); err != nil {
		t.Fatalf("Verify returned error: %v", err)
	}
	wrongKeyID := metadata
	wrongKeyID.KeyID = "ed25519-0000000000000000"
	if err := Verify(payload, wrongKeyID, ""); err == nil {
		t.Fatal("Verify accepted an embedded public key with mismatched key id")
	}
	payload["configVersion"] = "v2"
	if err := Verify(payload, metadata, ""); err == nil {
		t.Fatal("expected tampered payload to fail verification")
	}
}

func TestVerifyConfiguredTrustKeyCannotBeOverriddenByEmbeddedKey(t *testing.T) {
	trustedPublicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate trusted key: %v", err)
	}
	attackerPublicKey, attackerPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate attacker key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(trustedPublicKey)
	if err != nil {
		t.Fatalf("marshal trusted key: %v", err)
	}
	trustedKeyFile := filepath.Join(t.TempDir(), "trusted.pem")
	if err := os.WriteFile(trustedKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write trusted key: %v", err)
	}

	payload := map[string]any{"configVersion": "v1", "strictAirgap": true}
	canonical, err := CanonicalJSON(payload)
	if err != nil {
		t.Fatalf("canonicalize payload: %v", err)
	}
	sum := sha256.Sum256(canonical)
	metadata := Metadata{
		Algorithm:   "Ed25519",
		KeyID:       keyID(attackerPublicKey),
		Signature:   base64.StdEncoding.EncodeToString(ed25519.Sign(attackerPrivateKey, canonical)),
		PayloadHash: hex.EncodeToString(sum[:]),
		SignedAt:    "2026-07-21T00:00:00Z",
		PublicKey:   base64.StdEncoding.EncodeToString(attackerPublicKey),
	}
	if err := Verify(payload, metadata, trustedKeyFile); err == nil {
		t.Fatal("configured trust key was overridden by the embedded payload key")
	}
}

func TestVerifyConfiguredTrustKeyAcceptsMatchingSignature(t *testing.T) {
	trustedPublicKey, trustedPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate trusted key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(trustedPublicKey)
	if err != nil {
		t.Fatalf("marshal trusted key: %v", err)
	}
	trustedKeyFile := filepath.Join(t.TempDir(), "trusted.pem")
	if err := os.WriteFile(trustedKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write trusted key: %v", err)
	}
	payload := map[string]any{"configVersion": "v-trusted", "nodeId": "node-1"}
	canonical, err := CanonicalJSON(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	sum := sha256.Sum256(canonical)
	metadata := Metadata{
		Algorithm:   "Ed25519",
		KeyID:       keyID(trustedPublicKey),
		Signature:   base64.StdEncoding.EncodeToString(ed25519.Sign(trustedPrivateKey, canonical)),
		PayloadHash: hex.EncodeToString(sum[:]),
		SignedAt:    "2026-07-21T00:00:00Z",
		PublicKey:   base64.StdEncoding.EncodeToString(trustedPublicKey),
	}
	if err := Verify(payload, metadata, trustedKeyFile); err != nil {
		t.Fatalf("configured trusted signature was rejected: %v", err)
	}
	wrongKeyID := metadata
	wrongKeyID.KeyID = "ed25519-0000000000000000"
	if err := Verify(payload, wrongKeyID, trustedKeyFile); err == nil {
		t.Fatal("configured trusted signature accepted a mismatched key id")
	}

	blankEmbeddedKey := metadata
	blankEmbeddedKey.PublicKey = "\n"
	if err := Verify(payload, blankEmbeddedKey, trustedKeyFile); err == nil {
		t.Fatal("configured trusted signature accepted a malformed embedded public key field")
	}
}

func TestVerifyConfiguredTrustBundleSelectsKeyByID(t *testing.T) {
	oldPublicKey, oldPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate old key: %v", err)
	}
	newPublicKey, newPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate new key: %v", err)
	}
	trustBundle := append(publicKeyPEM(t, oldPublicKey), publicKeyPEM(t, newPublicKey)...)
	trustedKeyFile := filepath.Join(t.TempDir(), "trusted-bundle.pem")
	if err := os.WriteFile(trustedKeyFile, trustBundle, 0o600); err != nil {
		t.Fatalf("write trust bundle: %v", err)
	}

	payload := map[string]any{"configVersion": "v-overlap", "nodeId": "node-1"}
	for _, test := range []struct {
		name       string
		publicKey  ed25519.PublicKey
		privateKey ed25519.PrivateKey
	}{
		{name: "old", publicKey: oldPublicKey, privateKey: oldPrivateKey},
		{name: "new", publicKey: newPublicKey, privateKey: newPrivateKey},
	} {
		t.Run(test.name, func(t *testing.T) {
			metadata := signTestMetadata(t, payload, test.publicKey, test.privateKey)
			if err := Verify(payload, metadata, trustedKeyFile); err != nil {
				t.Fatalf("Verify rejected %s overlap key: %v", test.name, err)
			}
		})
	}

	unknownPublicKey, unknownPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate unknown key: %v", err)
	}
	unknownMetadata := signTestMetadata(t, payload, unknownPublicKey, unknownPrivateKey)
	if err := Verify(payload, unknownMetadata, trustedKeyFile); err == nil {
		t.Fatal("Verify accepted a keyId absent from the configured trust bundle")
	}

	mismatchedEmbedded := signTestMetadata(t, payload, newPublicKey, newPrivateKey)
	mismatchedEmbedded.PublicKey = base64.StdEncoding.EncodeToString(oldPublicKey)
	if err := Verify(payload, mismatchedEmbedded, trustedKeyFile); err == nil {
		t.Fatal("Verify accepted a trust-bundle signature with a mismatched embedded key")
	}
}

func signTestMetadata(t *testing.T, payload map[string]any, publicKey ed25519.PublicKey, privateKey ed25519.PrivateKey) Metadata {
	t.Helper()
	canonical, err := CanonicalJSON(payload)
	if err != nil {
		t.Fatalf("canonicalize payload: %v", err)
	}
	sum := sha256.Sum256(canonical)
	return Metadata{
		Algorithm:   "Ed25519",
		KeyID:       keyID(publicKey),
		Signature:   base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, canonical)),
		PayloadHash: hex.EncodeToString(sum[:]),
		SignedAt:    "2026-07-21T00:00:00Z",
		PublicKey:   base64.StdEncoding.EncodeToString(publicKey),
	}
}

func publicKeyPEM(t *testing.T, publicKey ed25519.PublicKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func TestVerifyRejectsIncompleteOrNonCanonicalMetadata(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	payload := map[string]any{"configVersion": "v-metadata", "nodeId": "node-1"}
	canonical, err := CanonicalJSON(payload)
	if err != nil {
		t.Fatalf("canonicalize payload: %v", err)
	}
	sum := sha256.Sum256(canonical)
	validMetadata := Metadata{
		Algorithm:   "Ed25519",
		KeyID:       keyID(publicKey),
		Signature:   base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, canonical)),
		PayloadHash: hex.EncodeToString(sum[:]),
		SignedAt:    "2026-07-21T00:00:00Z",
		PublicKey:   base64.StdEncoding.EncodeToString(publicKey),
	}
	if err := Verify(payload, validMetadata, ""); err != nil {
		t.Fatalf("valid metadata was rejected: %v", err)
	}

	tests := []struct {
		name string
		edit func(*Metadata)
	}{
		{name: "non canonical algorithm", edit: func(metadata *Metadata) { metadata.Algorithm = "ed25519" }},
		{name: "missing key id", edit: func(metadata *Metadata) { metadata.KeyID = "" }},
		{name: "oversized key id", edit: func(metadata *Metadata) { metadata.KeyID = strings.Repeat("k", 129) }},
		{name: "control character key id", edit: func(metadata *Metadata) { metadata.KeyID = "trusted\nkey" }},
		{name: "invalid utf8 key id", edit: func(metadata *Metadata) { metadata.KeyID = "trusted-" + string([]byte{0xff}) }},
		{name: "replacement rune key id", edit: func(metadata *Metadata) { metadata.KeyID = "trusted-\ufffd" }},
		{name: "non canonical signature encoding", edit: func(metadata *Metadata) { metadata.Signature += "\n" }},
		{name: "non canonical embedded public key encoding", edit: func(metadata *Metadata) { metadata.PublicKey += "\r\n" }},
		{name: "missing payload hash", edit: func(metadata *Metadata) { metadata.PayloadHash = "" }},
		{name: "uppercase payload hash", edit: func(metadata *Metadata) { metadata.PayloadHash = strings.ToUpper(metadata.PayloadHash) }},
		{name: "missing signed at", edit: func(metadata *Metadata) { metadata.SignedAt = "" }},
		{name: "invalid signed at", edit: func(metadata *Metadata) { metadata.SignedAt = "2026-07-21 00:00:00" }},
		{name: "non canonical signed at", edit: func(metadata *Metadata) { metadata.SignedAt = "2026-07-21T00:00:00+00:00" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			metadata := validMetadata
			test.edit(&metadata)
			if err := Verify(payload, metadata, ""); err == nil {
				t.Fatal("Verify accepted incomplete or non-canonical signature metadata")
			}
		})
	}
}

func TestVerifyConfiguredTrustKeyRejectsUnsafeRuntimeReplacement(t *testing.T) {
	trustedPublicKey, trustedPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate trusted key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(trustedPublicKey)
	if err != nil {
		t.Fatalf("marshal trusted key: %v", err)
	}
	trustedKeyFile := filepath.Join(t.TempDir(), "trusted.pem")
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if err := os.WriteFile(trustedKeyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("write trusted key: %v", err)
	}
	canonical, err := CanonicalJSON(map[string]any{"configVersion": "v-runtime-key"})
	if err != nil {
		t.Fatalf("canonicalize payload: %v", err)
	}
	sum := sha256.Sum256(canonical)
	payload := map[string]any{"configVersion": "v-runtime-key"}
	metadata := Metadata{
		Algorithm:   "Ed25519",
		KeyID:       "trusted",
		Signature:   base64.StdEncoding.EncodeToString(ed25519.Sign(trustedPrivateKey, canonical)),
		PayloadHash: hex.EncodeToString(sum[:]),
		SignedAt:    "2026-07-21T00:00:00Z",
	}

	victimKeyFile := filepath.Join(t.TempDir(), "victim.pem")
	if err := os.WriteFile(victimKeyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("write victim key: %v", err)
	}
	if err := os.Remove(trustedKeyFile); err != nil {
		t.Fatalf("remove trusted key before symlink replacement: %v", err)
	}
	if err := os.Symlink(victimKeyFile, trustedKeyFile); err != nil {
		t.Fatalf("create runtime trust-key symlink: %v", err)
	}
	if err := Verify(payload, metadata, trustedKeyFile); err == nil {
		t.Fatal("Verify accepted a symlinked configured trust key")
	}

	if err := os.Remove(trustedKeyFile); err != nil {
		t.Fatalf("remove symlinked trust key: %v", err)
	}
	if err := os.WriteFile(trustedKeyFile, make([]byte, 16*1024+1), 0o600); err != nil {
		t.Fatalf("write oversized trust key: %v", err)
	}
	if err := Verify(payload, metadata, trustedKeyFile); err == nil {
		t.Fatal("Verify accepted an oversized configured trust key")
	}
}

func TestReadPublicKeyFileNoFollowRejectsSymlink(t *testing.T) {
	trustedPublicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate trusted key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(trustedPublicKey)
	if err != nil {
		t.Fatalf("marshal trusted key: %v", err)
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "trusted.pem")
	if err := os.WriteFile(target, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write trusted key: %v", err)
	}
	link := filepath.Join(dir, "trusted-link.pem")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("create trusted key symlink: %v", err)
	}
	if _, err := readPublicKeyFileNoFollow(link); err == nil {
		t.Fatal("readPublicKeyFileNoFollow followed a symlinked trust key")
	}
}

func TestVerifyConfiguredTrustKeyRejectsTrailingPEMMaterial(t *testing.T) {
	trustedPublicKey, trustedPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate trusted key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(trustedPublicKey)
	if err != nil {
		t.Fatalf("marshal trusted key: %v", err)
	}
	trustedKeyFile := filepath.Join(t.TempDir(), "trusted.pem")
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if err := os.WriteFile(trustedKeyFile, append(keyPEM, []byte("\nnot trusted key material\n")...), 0o600); err != nil {
		t.Fatalf("write trusted key with trailing material: %v", err)
	}
	payload := map[string]any{"configVersion": "v-trailing-key"}
	canonical, err := CanonicalJSON(payload)
	if err != nil {
		t.Fatalf("canonicalize payload: %v", err)
	}
	sum := sha256.Sum256(canonical)
	metadata := Metadata{
		Algorithm:   "Ed25519",
		KeyID:       "trusted",
		Signature:   base64.StdEncoding.EncodeToString(ed25519.Sign(trustedPrivateKey, canonical)),
		PayloadHash: hex.EncodeToString(sum[:]),
		SignedAt:    "2026-07-21T00:00:00Z",
	}
	if err := Verify(payload, metadata, trustedKeyFile); err == nil {
		t.Fatal("Verify accepted trailing material after the configured trust key")
	}
}

func TestVerifyConfiguredTrustKeyRejectsWritableTrustAnchor(t *testing.T) {
	trustedPublicKey, trustedPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate trusted key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(trustedPublicKey)
	if err != nil {
		t.Fatalf("marshal trusted key: %v", err)
	}
	trustedKeyFile := filepath.Join(t.TempDir(), "trusted.pem")
	if err := os.WriteFile(trustedKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write trusted key: %v", err)
	}
	if err := os.Chmod(trustedKeyFile, 0o622); err != nil {
		t.Fatalf("make trusted key group/world writable: %v", err)
	}

	payload := map[string]any{"configVersion": "v-writable-key"}
	canonical, err := CanonicalJSON(payload)
	if err != nil {
		t.Fatalf("canonicalize payload: %v", err)
	}
	sum := sha256.Sum256(canonical)
	metadata := Metadata{
		Algorithm:   "Ed25519",
		KeyID:       "trusted",
		Signature:   base64.StdEncoding.EncodeToString(ed25519.Sign(trustedPrivateKey, canonical)),
		PayloadHash: hex.EncodeToString(sum[:]),
		SignedAt:    "2026-07-21T00:00:00Z",
	}
	if err := Verify(payload, metadata, trustedKeyFile); err == nil {
		t.Fatal("Verify accepted a group/world-writable configured trust key")
	}
}

func TestVerifyConfiguredTrustKeyRejectsWrongOwnerTrustAnchor(t *testing.T) {
	trustedPublicKey, trustedPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate trusted key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(trustedPublicKey)
	if err != nil {
		t.Fatalf("marshal trusted key: %v", err)
	}
	trustedKeyFile := filepath.Join(t.TempDir(), "trusted.pem")
	if err := os.WriteFile(trustedKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write trusted key: %v", err)
	}
	chownToDifferentUID(t, trustedKeyFile)

	payload := map[string]any{"configVersion": "v-wrong-owner-key"}
	canonical, err := CanonicalJSON(payload)
	if err != nil {
		t.Fatalf("canonicalize payload: %v", err)
	}
	sum := sha256.Sum256(canonical)
	metadata := Metadata{
		Algorithm:   "Ed25519",
		KeyID:       "trusted",
		Signature:   base64.StdEncoding.EncodeToString(ed25519.Sign(trustedPrivateKey, canonical)),
		PayloadHash: hex.EncodeToString(sum[:]),
		SignedAt:    "2026-07-21T00:00:00Z",
	}
	if err := Verify(payload, metadata, trustedKeyFile); err == nil {
		t.Fatal("Verify accepted a configured trust key owned by another uid")
	}
}

func TestVerifyConfiguredTrustKeyRejectsWritableTrustAnchorParent(t *testing.T) {
	trustedPublicKey, trustedPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate trusted key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(trustedPublicKey)
	if err != nil {
		t.Fatalf("marshal trusted key: %v", err)
	}
	keyDir := filepath.Join(t.TempDir(), "keys")
	if err := os.Mkdir(keyDir, 0o700); err != nil {
		t.Fatalf("create key directory: %v", err)
	}
	trustedKeyFile := filepath.Join(keyDir, "trusted.pem")
	if err := os.WriteFile(trustedKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write trusted key: %v", err)
	}
	if err := os.Chmod(keyDir, 0o777); err != nil {
		t.Fatalf("make trusted key directory group/world writable: %v", err)
	}

	payload := map[string]any{"configVersion": "v-writable-key-dir"}
	canonical, err := CanonicalJSON(payload)
	if err != nil {
		t.Fatalf("canonicalize payload: %v", err)
	}
	sum := sha256.Sum256(canonical)
	metadata := Metadata{
		Algorithm:   "Ed25519",
		KeyID:       "trusted",
		Signature:   base64.StdEncoding.EncodeToString(ed25519.Sign(trustedPrivateKey, canonical)),
		PayloadHash: hex.EncodeToString(sum[:]),
		SignedAt:    "2026-07-21T00:00:00Z",
	}
	if err := Verify(payload, metadata, trustedKeyFile); err == nil {
		t.Fatal("Verify accepted a configured trust key below a group/world-writable directory")
	}
}

func chownToDifferentUID(t *testing.T, path string) {
	t.Helper()
	currentUID := os.Geteuid()
	if currentUID != 0 {
		t.Skip("requires root to validate wrong-owner rejection")
	}
	differentUID := 65534
	if currentUID == differentUID {
		differentUID = 65533
	}
	if err := os.Chown(path, differentUID, differentUID); err != nil {
		t.Fatalf("chown %s to uid %d: %v", path, differentUID, err)
	}
}

func TestVerifyConfiguredTrustKeyRejectsWritableTrustAnchorAncestor(t *testing.T) {
	trustedPublicKey, trustedPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate trusted key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(trustedPublicKey)
	if err != nil {
		t.Fatalf("marshal trusted key: %v", err)
	}
	root := t.TempDir()
	writableAncestor := filepath.Join(root, "replaceable")
	keyDir := filepath.Join(writableAncestor, "keys")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatalf("create protected key directory below writable ancestor: %v", err)
	}
	trustedKeyFile := filepath.Join(keyDir, "trusted.pem")
	if err := os.WriteFile(trustedKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write trusted key: %v", err)
	}
	if err := os.Chmod(writableAncestor, 0o777); err != nil {
		t.Fatalf("make trust key ancestor group/world writable: %v", err)
	}
	defer func() { _ = os.Chmod(writableAncestor, 0o700) }()

	payload := map[string]any{"configVersion": "v-writable-key-ancestor"}
	canonical, err := CanonicalJSON(payload)
	if err != nil {
		t.Fatalf("canonicalize payload: %v", err)
	}
	sum := sha256.Sum256(canonical)
	metadata := Metadata{
		Algorithm:   "Ed25519",
		KeyID:       "trusted",
		Signature:   base64.StdEncoding.EncodeToString(ed25519.Sign(trustedPrivateKey, canonical)),
		PayloadHash: hex.EncodeToString(sum[:]),
		SignedAt:    "2026-07-21T00:00:00Z",
	}
	if err := Verify(payload, metadata, trustedKeyFile); err == nil {
		t.Fatal("Verify accepted a configured trust key below a non-sticky group/world-writable ancestor")
	}
}

func TestVerifyConfiguredTrustKeyRejectsSymlinkedParentDirectory(t *testing.T) {
	trustedPublicKey, trustedPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate trusted key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(trustedPublicKey)
	if err != nil {
		t.Fatalf("marshal trusted key: %v", err)
	}
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatalf("create real key directory: %v", err)
	}
	symlinkDir := filepath.Join(root, "linked")
	if err := os.Symlink(realDir, symlinkDir); err != nil {
		t.Fatalf("create symlinked key directory: %v", err)
	}
	keyFile := filepath.Join(symlinkDir, "trusted.pem")
	if err := os.WriteFile(filepath.Join(realDir, "trusted.pem"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write trusted key: %v", err)
	}
	payload := map[string]any{"configVersion": "v-symlink-parent"}
	canonical, err := CanonicalJSON(payload)
	if err != nil {
		t.Fatalf("canonicalize payload: %v", err)
	}
	sum := sha256.Sum256(canonical)
	metadata := Metadata{
		Algorithm:   "Ed25519",
		KeyID:       "trusted",
		Signature:   base64.StdEncoding.EncodeToString(ed25519.Sign(trustedPrivateKey, canonical)),
		PayloadHash: hex.EncodeToString(sum[:]),
		SignedAt:    "2026-07-21T00:00:00Z",
	}
	if err := Verify(payload, metadata, keyFile); err == nil {
		t.Fatal("Verify accepted a configured trust key through a symlinked parent directory")
	}
}

func TestVerifyConfiguredTrustKeyRejectsNonCanonicalPath(t *testing.T) {
	trustedPublicKey, trustedPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate trusted key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(trustedPublicKey)
	if err != nil {
		t.Fatalf("marshal trusted key: %v", err)
	}
	root := t.TempDir()
	keyDir := filepath.Join(root, "keys")
	if err := os.Mkdir(keyDir, 0o700); err != nil {
		t.Fatalf("create key directory: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if err := os.WriteFile(filepath.Join(keyDir, "trusted.pem"), keyPEM, 0o600); err != nil {
		t.Fatalf("write trusted key: %v", err)
	}
	spacedKeyFile := filepath.Join(keyDir, "trusted-spaced.pem ")
	if err := os.WriteFile(spacedKeyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("write spaced trusted key: %v", err)
	}
	payload := map[string]any{"configVersion": "v-non-canonical-key-path"}
	canonical, err := CanonicalJSON(payload)
	if err != nil {
		t.Fatalf("canonicalize payload: %v", err)
	}
	sum := sha256.Sum256(canonical)
	metadata := Metadata{
		Algorithm:   "Ed25519",
		KeyID:       "trusted",
		Signature:   base64.StdEncoding.EncodeToString(ed25519.Sign(trustedPrivateKey, canonical)),
		PayloadHash: hex.EncodeToString(sum[:]),
		SignedAt:    "2026-07-21T00:00:00Z",
	}

	previousWorkingDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("get working directory: %v", err)
	}
	if err := os.Chdir(keyDir); err != nil {
		t.Fatalf("chdir to key directory: %v", err)
	}
	defer func() {
		if err := os.Chdir(previousWorkingDir); err != nil {
			t.Fatalf("restore working directory: %v", err)
		}
	}()

	uncleanKeyFile := keyDir + string(filepath.Separator) + ".." + string(filepath.Separator) + "keys" + string(filepath.Separator) + "trusted.pem"
	for _, test := range []struct {
		name string
		path string
	}{
		{name: "relative", path: "trusted.pem"},
		{name: "unclean", path: uncleanKeyFile},
		{name: "trailing-space", path: spacedKeyFile},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := Verify(payload, metadata, test.path); err == nil {
				t.Fatalf("Verify accepted %s configured trust-key path %q", test.name, test.path)
			}
		})
	}
}
