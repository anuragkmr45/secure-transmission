package secrets

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEncryptDecryptRoundTrip(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "key")
	key := strings.Repeat("a", 32)
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString([]byte(key))), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := New(Config{Mode: ModeFileKey, KeyFile: keyFile, KeyID: "test"})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	encrypted, err := m.Encrypt("tsig-secret-material")
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	if strings.Contains(encrypted, "tsig-secret-material") {
		t.Fatalf("ciphertext leaked plaintext: %s", encrypted)
	}
	plain, err := m.Decrypt(encrypted)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}
	if plain != "tsig-secret-material" {
		t.Fatalf("unexpected plaintext %q", plain)
	}
}

func TestEncryptDecryptBytesRoundTrip(t *testing.T) {
	m := mustManager(t, "c", "backup")
	plaintext := []byte{0x1f, 0x8b, 0x08, 0x00, 't', 'a', 'r'}
	encrypted, err := m.EncryptBytes(plaintext)
	if err != nil {
		t.Fatalf("EncryptBytes failed: %v", err)
	}
	if strings.Contains(string(encrypted), "tar") {
		t.Fatalf("encrypted bytes leaked plaintext marker: %s", encrypted)
	}
	decrypted, err := m.DecryptBytes(encrypted)
	if err != nil {
		t.Fatalf("DecryptBytes failed: %v", err)
	}
	if string(decrypted) != string(plaintext) {
		t.Fatalf("unexpected decrypted bytes %v", decrypted)
	}
}

func TestWrongKeyFails(t *testing.T) {
	first := mustManager(t, "a", "same")
	second := mustManager(t, "b", "same")
	encrypted, err := first.Encrypt("secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := second.Decrypt(encrypted); err == nil {
		t.Fatalf("expected wrong key failure")
	}
}

func TestWrongKeyIDFails(t *testing.T) {
	first := mustManager(t, "a", "one")
	second := mustManager(t, "a", "two")
	encrypted, err := first.Encrypt("secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := second.Decrypt(encrypted); err == nil {
		t.Fatalf("expected wrong key id failure")
	}
}

func TestDevAutoDisabledByDefault(t *testing.T) {
	_, err := New(Config{Mode: ModeDevAuto, KeyFile: filepath.Join(t.TempDir(), "key")})
	if err == nil {
		t.Fatalf("expected dev-auto to require explicit enablement")
	}
}

func TestCorruptedPayloadFails(t *testing.T) {
	m := mustManager(t, "a", "test")
	if _, err := m.Decrypt(`{"algorithm":"AES-256-GCM","keyId":"test","nonce":"bad","ciphertext":"bad"}`); err == nil {
		t.Fatalf("expected corrupt payload failure")
	}
}

func TestRedacted(t *testing.T) {
	if Redacted("secret") != "[REDACTED]" {
		t.Fatalf("expected redaction")
	}
	if Redacted("") != "" {
		t.Fatalf("empty value should stay empty")
	}
}

func mustManager(t *testing.T, marker string, keyID string) *Manager {
	t.Helper()
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "key")
	key := strings.Repeat(marker, 32)
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString([]byte(key))), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := New(Config{Mode: ModeFileKey, KeyFile: keyFile, KeyID: keyID})
	if err != nil {
		t.Fatal(err)
	}
	return m
}
