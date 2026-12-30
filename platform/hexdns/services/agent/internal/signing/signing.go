package signing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

type Metadata struct {
	Algorithm   string `json:"algorithm"`
	KeyID       string `json:"keyId"`
	Signature   string `json:"signature"`
	PayloadHash string `json:"payloadHash"`
	SignedAt    string `json:"signedAt"`
	PublicKey   string `json:"publicKey,omitempty"`
}

const (
	maxPublicKeyFileBytes  = 16 * 1024
	maxSignatureKeyIDBytes = 128
	sha256HexPayloadBytes  = 64
)

func Verify(value any, metadata Metadata, publicKeyFile string) error {
	if metadata.Algorithm != "Ed25519" {
		return errors.New("unsupported desired-state signature algorithm")
	}
	if !validSignatureKeyID(metadata.KeyID) {
		return errors.New("desired-state signature key id is invalid")
	}
	if !validCanonicalSignedAt(metadata.SignedAt) {
		return errors.New("desired-state signature signedAt is invalid")
	}
	publicKey, err := publicKeyFromMetadataOrFile(metadata, publicKeyFile)
	if err != nil {
		return err
	}
	if metadata.KeyID != keyID(publicKey) {
		return errors.New("desired-state signature key id mismatch")
	}
	canonical, err := CanonicalJSON(value)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(canonical)
	if !validCanonicalPayloadHash(metadata.PayloadHash) || metadata.PayloadHash != hex.EncodeToString(sum[:]) {
		return errors.New("desired-state payload hash mismatch")
	}
	signature, err := decodeCanonicalBase64(metadata.Signature)
	if err != nil {
		return errors.New("invalid desired-state signature encoding")
	}
	if len(signature) != ed25519.SignatureSize {
		return errors.New("invalid desired-state signature length")
	}
	if !ed25519.Verify(publicKey, canonical, signature) {
		return errors.New("desired-state signature verification failed")
	}
	return nil
}

func validSignatureKeyID(value string) bool {
	trimmed := strings.TrimSpace(value)
	return trimmed == value &&
		value != "" &&
		utf8.ValidString(value) &&
		!strings.ContainsRune(value, utf8.RuneError) &&
		len(value) <= maxSignatureKeyIDBytes &&
		!strings.ContainsFunc(value, unicode.IsControl)
}

func validCanonicalPayloadHash(value string) bool {
	if len(value) != sha256HexPayloadBytes || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func validCanonicalSignedAt(value string) bool {
	signedAt, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || signedAt.IsZero() {
		return false
	}
	return signedAt.UTC().Format(time.RFC3339Nano) == value
}

func publicKeyFromMetadataOrFile(metadata Metadata, publicKeyFile string) (ed25519.PublicKey, error) {
	if strings.TrimSpace(publicKeyFile) != "" {
		trustedKeys, err := publicKeysFromFile(publicKeyFile)
		if err != nil {
			return nil, err
		}
		trustedKey, ok := trustedKeyByID(trustedKeys, metadata.KeyID)
		if !ok {
			return nil, errors.New("desired-state signature key id mismatch")
		}
		if metadata.PublicKey != "" {
			embeddedKey, err := embeddedPublicKey(metadata.PublicKey)
			if err != nil {
				return nil, err
			}
			if !trustedKey.Equal(embeddedKey) {
				return nil, errors.New("embedded desired-state public key does not match configured trust key")
			}
		}
		return trustedKey, nil
	}
	if metadata.PublicKey != "" {
		return embeddedPublicKey(metadata.PublicKey)
	}
	return nil, errors.New("desired-state signing public key is not configured")
}

func trustedKeyByID(keys []ed25519.PublicKey, keyIDValue string) (ed25519.PublicKey, bool) {
	for _, key := range keys {
		if keyID(key) == keyIDValue {
			return key, true
		}
	}
	return nil, false
}

func embeddedPublicKey(encoded string) (ed25519.PublicKey, error) {
	key, err := decodeCanonicalBase64(encoded)
	if err != nil {
		return nil, errors.New("invalid embedded desired-state public key")
	}
	if len(key) != ed25519.PublicKeySize {
		return nil, errors.New("invalid embedded desired-state public key length")
	}
	return ed25519.PublicKey(key), nil
}

func keyID(publicKey ed25519.PublicKey) string {
	sum := sha256.Sum256(publicKey)
	return "ed25519-" + hex.EncodeToString(sum[:8])
}

func decodeCanonicalBase64(value string) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil || base64.StdEncoding.EncodeToString(decoded) != value {
		return nil, errors.New("base64 value is not canonical")
	}
	return decoded, nil
}

func publicKeysFromFile(publicKeyFile string) ([]ed25519.PublicKey, error) {
	cleaned, err := validatePublicKeyFilePath(publicKeyFile)
	if err != nil {
		return nil, errors.New("invalid desired-state public key")
	}
	parent := filepath.Dir(cleaned)
	if err := validateDirectoryAncestors(parent); err != nil {
		return nil, errors.New("invalid desired-state public key")
	}
	if err := validatePublicKeyFileParent(parent); err != nil {
		return nil, errors.New("invalid desired-state public key")
	}
	info, err := os.Lstat(cleaned)
	if err != nil || !validPublicKeyFileInfo(info) {
		return nil, errors.New("invalid desired-state public key")
	}
	data, err := readPublicKeyFileNoFollow(cleaned)
	if err != nil {
		return nil, errors.New("invalid desired-state public key")
	}
	keys, err := parsePublicKeyBundle(data)
	if err != nil {
		return nil, err
	}
	return keys, nil
}

func parsePublicKeyBundle(data []byte) ([]ed25519.PublicKey, error) {
	remaining := bytes.TrimSpace(data)
	if len(remaining) == 0 {
		return nil, errors.New("invalid desired-state public key PEM")
	}
	keys := make([]ed25519.PublicKey, 0, 1)
	seen := make(map[string]struct{})
	for len(remaining) > 0 {
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "PUBLIC KEY" {
			return nil, errors.New("invalid desired-state public key PEM")
		}
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, errors.New("invalid desired-state public key")
		}
		edKey, ok := key.(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("desired-state public key must be Ed25519")
		}
		id := keyID(edKey)
		if _, exists := seen[id]; exists {
			return nil, errors.New("duplicate desired-state public key")
		}
		seen[id] = struct{}{}
		keys = append(keys, edKey)
		remaining = bytes.TrimSpace(rest)
	}
	return keys, nil
}

func readPublicKeyFileNoFollow(path string) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "desired-state-public-key")
	if file == nil {
		_ = syscall.Close(fd)
		return nil, errors.New("invalid desired-state public key")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !validPublicKeyFileInfo(info) {
		return nil, errors.New("invalid desired-state public key")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxPublicKeyFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) > maxPublicKeyFileBytes {
		return nil, errors.New("invalid desired-state public key")
	}
	return data, nil
}

func validatePublicKeyFilePath(path string) (string, error) {
	rawPath := path
	path = strings.TrimSpace(path)
	if path == "" || rawPath != path || !filepath.IsAbs(path) {
		return "", errors.New("invalid desired-state public key path")
	}
	cleaned := filepath.Clean(path)
	if cleaned != path || filepath.Base(cleaned) == "." || filepath.Dir(cleaned) == string(filepath.Separator) {
		return "", errors.New("invalid desired-state public key path")
	}
	return cleaned, nil
}

func validPublicKeyFileInfo(info os.FileInfo) bool {
	return info != nil &&
		info.Mode().IsRegular() &&
		info.Size() > 0 &&
		info.Size() <= maxPublicKeyFileBytes &&
		info.Mode().Perm()&0o022 == 0 &&
		ownedByCurrentUser(info)
}

func validatePublicKeyFileParent(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o022 != 0 {
		return errors.New("unsafe desired-state public key parent")
	}
	return nil
}

func validateDirectoryAncestors(path string) error {
	clean := filepath.Clean(path)
	for current := clean; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errors.New("path contains an unsafe directory component")
		}
		if info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0 {
			return errors.New("path contains a writable directory component")
		}
		parent := filepath.Dir(current)
		if parent == current {
			break
		}
	}
	return nil
}

func ownedByCurrentUser(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid())
}

func CanonicalJSON(value any) ([]byte, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var decoded any
	if err := json.Unmarshal(data, &decoded); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := writeCanonical(&buf, decoded); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonical(buf *bytes.Buffer, value any) error {
	switch v := value.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, key := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			keyJSON, _ := json.Marshal(key)
			buf.Write(keyJSON)
			buf.WriteByte(':')
			if err := writeCanonical(buf, v[key]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	case []any:
		buf.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	default:
		data, err := json.Marshal(v)
		if err != nil {
			return err
		}
		buf.Write(data)
	}
	return nil
}
