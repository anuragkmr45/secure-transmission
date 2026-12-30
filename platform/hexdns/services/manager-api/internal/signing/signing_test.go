package signing

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSignerCreatesKeysSignsAndVerifiesCanonicalPayload(t *testing.T) {
	dir := t.TempDir()
	signer, err := New(Config{
		Enabled:        true,
		PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile:  filepath.Join(dir, "desired-state.pub"),
		DevAutoCreate:  true,
	})
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}
	payload := map[string]any{
		"configVersion": "v1",
		"roles":         []string{"resolver", "edge"},
		"servicePorts":  map[string]any{"dnsdist": float64(5302), "unbound": float64(5301)},
	}
	metadata, err := signer.Sign(payload)
	if err != nil {
		t.Fatalf("Sign returned error: %v", err)
	}
	if metadata.Signature == "" || metadata.PayloadHash == "" || metadata.PublicKey == "" {
		t.Fatalf("expected complete metadata: %#v", metadata)
	}
	if err := Verify(payload, metadata, signer.publicKey); err != nil {
		t.Fatalf("Verify returned error: %v", err)
	}
	payload["configVersion"] = "v2"
	if err := Verify(payload, metadata, signer.publicKey); err == nil {
		t.Fatal("expected tampered payload verification to fail")
	}
}

func TestSignerUsesProvidedSignedAt(t *testing.T) {
	dir := t.TempDir()
	signer, err := New(Config{
		Enabled:        true,
		PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile:  filepath.Join(dir, "desired-state.pub"),
		DevAutoCreate:  true,
	})
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}
	signedAt := time.Date(2026, 7, 21, 12, 34, 56, 789000000, time.UTC)
	payload := map[string]any{"configVersion": "v1"}
	metadata, err := signer.SignAt(payload, signedAt)
	if err != nil {
		t.Fatalf("SignAt returned error: %v", err)
	}
	if metadata.SignedAt != signedAt.Format(time.RFC3339Nano) {
		t.Fatalf("signedAt = %q, want %q", metadata.SignedAt, signedAt.Format(time.RFC3339Nano))
	}
	if err := Verify(payload, metadata, signer.publicKey); err != nil {
		t.Fatalf("Verify returned error: %v", err)
	}
}

func TestVerifyRejectsNonCanonicalMetadata(t *testing.T) {
	dir := t.TempDir()
	signer, err := New(Config{
		Enabled:        true,
		PrivateKeyFile: filepath.Join(dir, "desired-state.key"),
		PublicKeyFile:  filepath.Join(dir, "desired-state.pub"),
		DevAutoCreate:  true,
	})
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}
	payload := map[string]any{"configVersion": "v1"}
	signedAt := time.Date(2026, 7, 21, 12, 34, 56, 0, time.UTC)
	metadata, err := signer.SignAt(payload, signedAt)
	if err != nil {
		t.Fatalf("SignAt returned error: %v", err)
	}

	rawSignature, err := base64.StdEncoding.DecodeString(metadata.Signature)
	if err != nil {
		t.Fatalf("decode generated signature: %v", err)
	}
	rawPublicKey, err := base64.StdEncoding.DecodeString(metadata.PublicKey)
	if err != nil {
		t.Fatalf("decode generated public key: %v", err)
	}

	tests := []struct {
		name string
		edit func(*Metadata)
	}{
		{name: "case-folded algorithm", edit: func(m *Metadata) { m.Algorithm = "ed25519" }},
		{name: "missing payload hash", edit: func(m *Metadata) { m.PayloadHash = "" }},
		{name: "uppercase payload hash", edit: func(m *Metadata) { m.PayloadHash = strings.ToUpper(m.PayloadHash) }},
		{name: "wrong key id", edit: func(m *Metadata) { m.KeyID = "ed25519-0000000000000000" }},
		{name: "noncanonical signedAt", edit: func(m *Metadata) { m.SignedAt = strings.Replace(m.SignedAt, "Z", "+00:00", 1) }},
		{name: "noncanonical signature base64", edit: func(m *Metadata) { m.Signature = base64.RawStdEncoding.EncodeToString(rawSignature) }},
		{name: "truncated signature", edit: func(m *Metadata) { m.Signature = base64.StdEncoding.EncodeToString(rawSignature[:len(rawSignature)-1]) }},
		{name: "mismatched embedded public key", edit: func(m *Metadata) {
			mismatched := append([]byte(nil), rawPublicKey...)
			mismatched[0] ^= 1
			m.PublicKey = base64.StdEncoding.EncodeToString(mismatched)
		}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			tampered := metadata
			test.edit(&tampered)
			if err := Verify(payload, tampered, signer.publicKey); err == nil {
				t.Fatalf("Verify accepted %s", test.name)
			}
		})
	}
}

func TestNewRejectsUnsafeSigningKeyFiles(t *testing.T) {
	tests := []struct {
		name string
		edit func(t *testing.T, privateFile string, publicFile string)
	}{
		{
			name: "group readable private key",
			edit: func(t *testing.T, privateFile string, _ string) {
				t.Helper()
				if err := os.Chmod(privateFile, 0o640); err != nil {
					t.Fatalf("chmod private key: %v", err)
				}
			},
		},
		{
			name: "group writable public key",
			edit: func(t *testing.T, _ string, publicFile string) {
				t.Helper()
				if err := os.Chmod(publicFile, 0o664); err != nil {
					t.Fatalf("chmod public key: %v", err)
				}
			},
		},
		{
			name: "trailing private key document",
			edit: func(t *testing.T, privateFile string, _ string) {
				t.Helper()
				appendFile(t, privateFile, "\n# trailing data\n")
			},
		},
		{
			name: "trailing public key document",
			edit: func(t *testing.T, _ string, publicFile string) {
				t.Helper()
				appendFile(t, publicFile, "\n# trailing data\n")
			},
		},
		{
			name: "symlink private key",
			edit: func(t *testing.T, privateFile string, _ string) {
				t.Helper()
				target := privateFile + ".target"
				data, err := os.ReadFile(privateFile)
				if err != nil {
					t.Fatalf("read private key: %v", err)
				}
				if err := os.WriteFile(target, data, 0o600); err != nil {
					t.Fatalf("write private key target: %v", err)
				}
				if err := os.Remove(privateFile); err != nil {
					t.Fatalf("remove private key: %v", err)
				}
				if err := os.Symlink(target, privateFile); err != nil {
					t.Fatalf("symlink private key: %v", err)
				}
			},
		},
		{
			name: "private key owned by another user",
			edit: func(t *testing.T, privateFile string, _ string) {
				t.Helper()
				chownToDifferentUID(t, privateFile)
			},
		},
		{
			name: "public key owned by another user",
			edit: func(t *testing.T, _ string, publicFile string) {
				t.Helper()
				chownToDifferentUID(t, publicFile)
			},
		},
		{
			name: "group writable signing key directory",
			edit: func(t *testing.T, privateFile string, _ string) {
				t.Helper()
				if err := os.Chmod(filepath.Dir(privateFile), 0o770); err != nil {
					t.Fatalf("chmod signing key directory: %v", err)
				}
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			privateFile, publicFile := createSigningKeyPair(t)
			test.edit(t, privateFile, publicFile)
			if _, err := New(Config{
				Enabled:        true,
				PrivateKeyFile: privateFile,
				PublicKeyFile:  publicFile,
			}); err == nil {
				t.Fatalf("New accepted %s", test.name)
			}
		})
	}
}

func TestNewRejectsSigningKeyBelowWritableAncestor(t *testing.T) {
	root := t.TempDir()
	writableAncestor := filepath.Join(root, "writable")
	keyDir := filepath.Join(writableAncestor, "keys")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatalf("create signing key directory: %v", err)
	}
	privateFile := filepath.Join(keyDir, "desired-state.key")
	publicFile := filepath.Join(keyDir, "desired-state.pub")
	if _, err := New(Config{
		Enabled:        true,
		PrivateKeyFile: privateFile,
		PublicKeyFile:  publicFile,
		DevAutoCreate:  true,
	}); err != nil {
		t.Fatalf("create signing keys: %v", err)
	}
	if err := os.Chmod(writableAncestor, 0o777); err != nil {
		t.Fatalf("make signing key ancestor writable: %v", err)
	}
	if _, err := New(Config{
		Enabled:        true,
		PrivateKeyFile: privateFile,
		PublicKeyFile:  publicFile,
	}); err == nil {
		t.Fatal("New accepted signing keys below a group/world-writable ancestor")
	}
}

func TestReadSigningKeyFileNoFollowRejectsSymlinks(t *testing.T) {
	privateFile, publicFile := createSigningKeyPair(t)
	tests := []struct {
		name      string
		source    string
		validInfo func(os.FileInfo) bool
	}{
		{name: "private", source: privateFile, validInfo: validPrivateKeyFileInfo},
		{name: "public", source: publicFile, validInfo: validPublicKeyFileInfo},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			link := filepath.Join(t.TempDir(), test.name+"-link.pem")
			if err := os.Symlink(test.source, link); err != nil {
				t.Fatalf("create signing key symlink: %v", err)
			}
			if _, err := readSigningKeyFileNoFollow(link, test.name+"-key", test.validInfo); err == nil {
				t.Fatalf("readSigningKeyFileNoFollow followed a symlinked %s key", test.name)
			}
		})
	}
}

func TestSignerSelectsActivePublicKeyFromOverlapBundle(t *testing.T) {
	oldPrivateFile, oldPublicFile := createSigningKeyPair(t)
	privateFile, publicFile := createSigningKeyPair(t)
	oldPublic := readFile(t, oldPublicFile)
	activePublic := readFile(t, publicFile)
	if err := os.WriteFile(publicFile, append(append([]byte(nil), oldPublic...), activePublic...), 0o644); err != nil {
		t.Fatalf("write signing public key overlap bundle: %v", err)
	}

	signer, err := New(Config{
		Enabled:        true,
		PrivateKeyFile: privateFile,
		PublicKeyFile:  publicFile,
	})
	if err != nil {
		t.Fatalf("New rejected signing public key overlap bundle: %v", err)
	}
	payload := map[string]any{"configVersion": "v1"}
	metadata, err := signer.Sign(payload)
	if err != nil {
		t.Fatalf("Sign returned error: %v", err)
	}
	if metadata.KeyID != keyID(signer.publicKey) {
		t.Fatalf("metadata key id = %q, want active key id %q", metadata.KeyID, keyID(signer.publicKey))
	}
	oldSigner, err := New(Config{
		Enabled:        true,
		PrivateKeyFile: oldPrivateFile,
		PublicKeyFile:  oldPublicFile,
	})
	if err != nil {
		t.Fatalf("New old signer returned error: %v", err)
	}
	if metadata.KeyID == keyID(oldSigner.publicKey) {
		t.Fatal("signer used overlap key instead of active private-key match")
	}
	if err := Verify(payload, metadata, signer.publicKey); err != nil {
		t.Fatalf("Verify returned error: %v", err)
	}
}

func TestSignerInfoReportsDisabledAndOverlapBundle(t *testing.T) {
	var nilSigner *Signer
	if info := nilSigner.Info(); info.Enabled || info.Status != "disabled" || info.TrustedPublicKeyCount != 0 || info.OverlapKeyCount != 0 || info.ActiveKeyID != "" {
		t.Fatalf("nil signer info = %#v, want disabled without key details", info)
	}

	disabled, err := New(Config{})
	if err != nil {
		t.Fatalf("New disabled signer returned error: %v", err)
	}
	if info := disabled.Info(); info.Enabled || info.Status != "disabled" || info.TrustedPublicKeyCount != 0 || info.OverlapKeyCount != 0 || info.ActiveKeyID != "" {
		t.Fatalf("disabled signer info = %#v, want disabled without key details", info)
	}

	_, oldPublicFile := createSigningKeyPair(t)
	privateFile, publicFile := createSigningKeyPair(t)
	oldPublic := readFile(t, oldPublicFile)
	activePublic := readFile(t, publicFile)
	if err := os.WriteFile(publicFile, append(append([]byte(nil), oldPublic...), activePublic...), 0o644); err != nil {
		t.Fatalf("write signing public key overlap bundle: %v", err)
	}
	signer, err := New(Config{
		Enabled:        true,
		PrivateKeyFile: privateFile,
		PublicKeyFile:  publicFile,
	})
	if err != nil {
		t.Fatalf("New rejected signing public key overlap bundle: %v", err)
	}

	info := signer.Info()
	if !info.Enabled || info.Status != "overlap_staged" || info.ActiveKeyID != keyID(signer.publicKey) || info.TrustedPublicKeyCount != 2 || info.OverlapKeyCount != 1 {
		t.Fatalf("overlap signer info = %#v", info)
	}
}

func TestNewRejectsPublicKeyOverlapBundleWithoutActiveKey(t *testing.T) {
	_, oldPublicFile := createSigningKeyPair(t)
	privateFile, publicFile := createSigningKeyPair(t)
	if err := os.WriteFile(publicFile, readFile(t, oldPublicFile), 0o644); err != nil {
		t.Fatalf("replace signing public key with overlap-only key: %v", err)
	}
	if _, err := New(Config{
		Enabled:        true,
		PrivateKeyFile: privateFile,
		PublicKeyFile:  publicFile,
	}); err == nil {
		t.Fatal("New accepted a public key bundle that does not include the active private key")
	}
}

func TestNewRejectsDuplicatePublicKeyOverlapBundleEntry(t *testing.T) {
	privateFile, publicFile := createSigningKeyPair(t)
	publicKey := readFile(t, publicFile)
	if err := os.WriteFile(publicFile, append(append([]byte(nil), publicKey...), publicKey...), 0o644); err != nil {
		t.Fatalf("write duplicated signing public key bundle: %v", err)
	}
	if _, err := New(Config{
		Enabled:        true,
		PrivateKeyFile: privateFile,
		PublicKeyFile:  publicFile,
	}); err == nil {
		t.Fatal("New accepted duplicate signing public key bundle entries")
	}
}

func TestDevAutoCreateRejectsUnsafePathsBeforeWriting(t *testing.T) {
	name := strings.NewReplacer("/", "_", " ", "_").Replace(t.Name())
	relativePrivate := "relative-" + name + ".key"
	relativePublic := "relative-" + name + ".pub"
	defer os.Remove(relativePrivate)
	defer os.Remove(relativePublic)

	if _, err := New(Config{
		Enabled:        true,
		PrivateKeyFile: relativePrivate,
		PublicKeyFile:  relativePublic,
		DevAutoCreate:  true,
	}); err == nil {
		t.Fatal("New accepted relative dev auto-create signing key paths")
	}
	if _, err := os.Stat(relativePrivate); !os.IsNotExist(err) {
		t.Fatalf("relative private key stat = %v, want not created", err)
	}
	if _, err := os.Stat(relativePublic); !os.IsNotExist(err) {
		t.Fatalf("relative public key stat = %v, want not created", err)
	}
}

func TestDevAutoCreateRejectsSymlinkParentBeforeWriting(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatalf("mkdir target: %v", err)
	}
	link := filepath.Join(dir, "signing-link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink signing parent: %v", err)
	}
	privateFile := filepath.Join(link, "desired-state.key")
	publicFile := filepath.Join(link, "desired-state.pub")
	if _, err := New(Config{
		Enabled:        true,
		PrivateKeyFile: privateFile,
		PublicKeyFile:  publicFile,
		DevAutoCreate:  true,
	}); err == nil {
		t.Fatal("New accepted symlinked dev auto-create signing key parent")
	}
	if _, err := os.Stat(filepath.Join(target, "desired-state.key")); !os.IsNotExist(err) {
		t.Fatalf("target private key stat = %v, want not created", err)
	}
	if _, err := os.Stat(filepath.Join(target, "desired-state.pub")); !os.IsNotExist(err) {
		t.Fatalf("target public key stat = %v, want not created", err)
	}
}

func TestDevAutoCreateRejectsPartialKeyPairWithoutOverwrite(t *testing.T) {
	tests := []struct {
		name       string
		removeFile func(privateFile string, publicFile string) string
	}{
		{
			name: "missing public key preserves private key",
			removeFile: func(privateFile string, publicFile string) string {
				_ = os.Remove(publicFile)
				return privateFile
			},
		},
		{
			name: "missing private key preserves public key",
			removeFile: func(privateFile string, publicFile string) string {
				_ = os.Remove(privateFile)
				return publicFile
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			privateFile, publicFile := createSigningKeyPair(t)
			preservedFile := test.removeFile(privateFile, publicFile)
			before, err := os.ReadFile(preservedFile)
			if err != nil {
				t.Fatalf("read preserved key before auto-create: %v", err)
			}
			if _, err := New(Config{
				Enabled:        true,
				PrivateKeyFile: privateFile,
				PublicKeyFile:  publicFile,
				DevAutoCreate:  true,
			}); err == nil {
				t.Fatal("New accepted partial dev signing key pair")
			}
			after, err := os.ReadFile(preservedFile)
			if err != nil {
				t.Fatalf("read preserved key after auto-create: %v", err)
			}
			if string(after) != string(before) {
				t.Fatal("dev auto-create overwrote existing signing key material")
			}
		})
	}
}

func createSigningKeyPair(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	privateFile := filepath.Join(dir, "desired-state.key")
	publicFile := filepath.Join(dir, "desired-state.pub")
	if _, err := New(Config{
		Enabled:        true,
		PrivateKeyFile: privateFile,
		PublicKeyFile:  publicFile,
		DevAutoCreate:  true,
	}); err != nil {
		t.Fatalf("create signing keys: %v", err)
	}
	return privateFile, publicFile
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

func appendFile(t *testing.T, path string, suffix string) {
	t.Helper()
	data := readFile(t, path)
	if err := os.WriteFile(path, append(data, []byte(suffix)...), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}
