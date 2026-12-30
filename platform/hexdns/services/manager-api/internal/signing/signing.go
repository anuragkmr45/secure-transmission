package signing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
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
)

type Config struct {
	Enabled        bool
	PrivateKeyFile string
	PublicKeyFile  string
	DevAutoCreate  bool
}

type Signer struct {
	cfg                   Config
	privateKey            ed25519.PrivateKey
	publicKey             ed25519.PublicKey
	keyID                 string
	trustedPublicKeyCount int
}

type Info struct {
	Enabled               bool   `json:"enabled"`
	Status                string `json:"status"`
	ActiveKeyID           string `json:"activeKeyId,omitempty"`
	TrustedPublicKeyCount int    `json:"trustedPublicKeyCount"`
	OverlapKeyCount       int    `json:"overlapKeyCount"`
}

type Metadata struct {
	Algorithm   string `json:"algorithm"`
	KeyID       string `json:"keyId"`
	Signature   string `json:"signature"`
	PayloadHash string `json:"payloadHash"`
	SignedAt    string `json:"signedAt"`
	PublicKey   string `json:"publicKey,omitempty"`
}

const (
	maxSigningKeyFileBytes = 64 * 1024
	maxSignatureKeyIDBytes = 128
	sha256HexPayloadBytes  = 64
)

func New(cfg Config) (*Signer, error) {
	s := &Signer{cfg: cfg}
	if !cfg.Enabled {
		return s, nil
	}
	if cfg.PrivateKeyFile == "" || cfg.PublicKeyFile == "" {
		return nil, errors.New("desired-state signing key files are required when signing is enabled")
	}
	if cfg.DevAutoCreate {
		if err := ensureDevKeys(cfg.PrivateKeyFile, cfg.PublicKeyFile); err != nil {
			return nil, err
		}
	}
	privateKey, err := loadPrivateKey(cfg.PrivateKeyFile)
	if err != nil {
		return nil, err
	}
	publicKeys, err := loadPublicKeys(cfg.PublicKeyFile)
	if err != nil {
		return nil, err
	}
	publicKey, ok := matchingPublicKey(privateKey, publicKeys)
	if !ok {
		return nil, errors.New("desired-state signing public key does not match private key")
	}
	s.privateKey = privateKey
	s.publicKey = publicKey
	s.keyID = keyID(publicKey)
	s.trustedPublicKeyCount = len(publicKeys)
	return s, nil
}

func (s *Signer) Enabled() bool {
	return s != nil && s.cfg.Enabled
}

func (s *Signer) Info() Info {
	if !s.Enabled() {
		return Info{Enabled: false, Status: "disabled"}
	}
	info := Info{
		Enabled:               true,
		Status:                "active",
		ActiveKeyID:           s.keyID,
		TrustedPublicKeyCount: s.trustedPublicKeyCount,
	}
	if info.TrustedPublicKeyCount > 1 {
		info.Status = "overlap_staged"
		info.OverlapKeyCount = info.TrustedPublicKeyCount - 1
	}
	return info
}

func (s *Signer) Sign(value any) (Metadata, error) {
	return s.SignAt(value, time.Now().UTC())
}

func (s *Signer) SignAt(value any, signedAt time.Time) (Metadata, error) {
	if !s.Enabled() {
		return Metadata{}, errors.New("desired-state signing is disabled")
	}
	if signedAt.IsZero() {
		return Metadata{}, errors.New("desired-state signedAt is required")
	}
	canonical, err := CanonicalJSON(value)
	if err != nil {
		return Metadata{}, err
	}
	return s.SignBytesAt(canonical, signedAt)
}

// SignBytesAt signs an already canonicalized, domain-separated payload. It is
// used by contracts whose signature input is not a standalone JSON value.
func (s *Signer) SignBytesAt(canonical []byte, signedAt time.Time) (Metadata, error) {
	if !s.Enabled() {
		return Metadata{}, errors.New("desired-state signing is disabled")
	}
	if signedAt.IsZero() {
		return Metadata{}, errors.New("desired-state signedAt is required")
	}
	sum := sha256.Sum256(canonical)
	signature := ed25519.Sign(s.privateKey, canonical)
	return Metadata{
		Algorithm:   "Ed25519",
		KeyID:       s.keyID,
		Signature:   base64.StdEncoding.EncodeToString(signature),
		PayloadHash: hex.EncodeToString(sum[:]),
		SignedAt:    signedAt.UTC().Format(time.RFC3339Nano),
		PublicKey:   base64.StdEncoding.EncodeToString(s.publicKey),
	}, nil
}

func Verify(value any, metadata Metadata, publicKey ed25519.PublicKey) error {
	if metadata.Algorithm != "Ed25519" {
		return errors.New("unsupported desired-state signature algorithm")
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return errors.New("invalid desired-state public key length")
	}
	if !validSignatureKeyID(metadata.KeyID) || metadata.KeyID != keyID(publicKey) {
		return errors.New("desired-state signature key id mismatch")
	}
	if !validCanonicalSignedAt(metadata.SignedAt) {
		return errors.New("desired-state signature signedAt is invalid")
	}
	canonical, err := CanonicalJSON(value)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(canonical)
	if !validCanonicalPayloadHash(metadata.PayloadHash) || metadata.PayloadHash != hex.EncodeToString(sum[:]) {
		return errors.New("desired-state payload hash mismatch")
	}
	rawSignature, err := decodeCanonicalBase64(metadata.Signature)
	if err != nil {
		return errors.New("invalid desired-state signature encoding")
	}
	if len(rawSignature) != ed25519.SignatureSize {
		return errors.New("invalid desired-state signature length")
	}
	if metadata.PublicKey != "" {
		embeddedKey, err := decodeCanonicalBase64(metadata.PublicKey)
		if err != nil {
			return errors.New("invalid embedded desired-state public key")
		}
		if len(embeddedKey) != ed25519.PublicKeySize {
			return errors.New("invalid embedded desired-state public key length")
		}
		if !bytes.Equal(publicKey, embeddedKey) {
			return errors.New("embedded desired-state public key does not match trusted key")
		}
	}
	if !ed25519.Verify(publicKey, canonical, rawSignature) {
		return errors.New("desired-state signature verification failed")
	}
	return nil
}

func validSignatureKeyID(value string) bool {
	return value != "" &&
		strings.TrimSpace(value) == value &&
		len(value) <= maxSignatureKeyIDBytes &&
		!strings.ContainsAny(value, "\x00\r\n\t")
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

func decodeCanonicalBase64(value string) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil || base64.StdEncoding.EncodeToString(decoded) != value {
		return nil, errors.New("base64 value is not canonical")
	}
	return decoded, nil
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

func ensureDevKeys(privateFile string, publicFile string) error {
	cleanPrivateFile, err := validateSigningKeyPath(privateFile)
	if err != nil {
		return errors.New("invalid signing private key path")
	}
	cleanPublicFile, err := validateSigningKeyPath(publicFile)
	if err != nil {
		return errors.New("invalid signing public key path")
	}
	privateFile = cleanPrivateFile
	publicFile = cleanPublicFile
	privateExists, err := regularFileExists(privateFile)
	if err != nil {
		return err
	}
	publicExists, err := regularFileExists(publicFile)
	if err != nil {
		return err
	}
	if privateExists && publicExists {
		return nil
	}
	if privateExists != publicExists {
		return errors.New("desired-state dev signing auto-create requires both key files to be absent or both to exist")
	}
	if err := ensureDevKeyParent(privateFile); err != nil {
		return err
	}
	if err := ensureDevKeyParent(publicFile); err != nil {
		return err
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return err
	}
	publicDER, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return err
	}
	if err := os.WriteFile(privateFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}), 0o600); err != nil {
		return err
	}
	return os.WriteFile(publicFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}), 0o644)
}

func regularFileExists(path string) (bool, error) {
	info, err := os.Lstat(path)
	if err == nil {
		if !info.Mode().IsRegular() {
			return false, errors.New("signing key path is not a regular file")
		}
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, err
}

func loadPrivateKey(path string) (ed25519.PrivateKey, error) {
	cleaned, err := validateSigningKeyPath(path)
	if err != nil {
		return nil, errors.New("invalid signing private key path")
	}
	if err := validateDirectoryAncestors(filepath.Dir(cleaned)); err != nil {
		return nil, errors.New("invalid signing private key path")
	}
	if err := validateSigningKeyParent(filepath.Dir(cleaned)); err != nil {
		return nil, errors.New("invalid signing private key parent")
	}
	info, err := os.Lstat(cleaned)
	if err != nil || !validPrivateKeyFileInfo(info) {
		return nil, errors.New("invalid signing private key file")
	}
	data, err := readSigningKeyFileNoFollow(cleaned, "desired-state-signing-private-key", validPrivateKeyFileInfo)
	if err != nil {
		return nil, errors.New("invalid signing private key file")
	}
	block, rest := pem.Decode(bytes.TrimSpace(data))
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("invalid signing private key PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("invalid signing private key")
	}
	edKey, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("signing private key must be Ed25519")
	}
	return edKey, nil
}

func loadPublicKeys(path string) ([]ed25519.PublicKey, error) {
	cleaned, err := validateSigningKeyPath(path)
	if err != nil {
		return nil, errors.New("invalid signing public key path")
	}
	if err := validateDirectoryAncestors(filepath.Dir(cleaned)); err != nil {
		return nil, errors.New("invalid signing public key path")
	}
	if err := validateSigningKeyParent(filepath.Dir(cleaned)); err != nil {
		return nil, errors.New("invalid signing public key parent")
	}
	info, err := os.Lstat(cleaned)
	if err != nil || !validPublicKeyFileInfo(info) {
		return nil, errors.New("invalid signing public key file")
	}
	data, err := readSigningKeyFileNoFollow(cleaned, "desired-state-signing-public-key", validPublicKeyFileInfo)
	if err != nil {
		return nil, errors.New("invalid signing public key file")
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
		return nil, errors.New("invalid signing public key PEM")
	}
	keys := make([]ed25519.PublicKey, 0, 1)
	seen := make(map[string]struct{})
	for len(remaining) > 0 {
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "PUBLIC KEY" {
			return nil, errors.New("invalid signing public key PEM")
		}
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, errors.New("invalid signing public key")
		}
		edKey, ok := key.(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("signing public key must be Ed25519")
		}
		id := keyID(edKey)
		if _, exists := seen[id]; exists {
			return nil, errors.New("duplicate signing public key")
		}
		seen[id] = struct{}{}
		keys = append(keys, edKey)
		remaining = bytes.TrimSpace(rest)
	}
	return keys, nil
}

func matchingPublicKey(privateKey ed25519.PrivateKey, publicKeys []ed25519.PublicKey) (ed25519.PublicKey, bool) {
	if len(publicKeys) == 0 {
		return nil, false
	}
	activePublicKey := privateKey.Public().(ed25519.PublicKey)
	for _, publicKey := range publicKeys {
		if bytes.Equal(activePublicKey, publicKey) {
			return publicKey, true
		}
	}
	return nil, false
}

func keyID(publicKey ed25519.PublicKey) string {
	sum := sha256.Sum256(publicKey)
	return "ed25519-" + hex.EncodeToString(sum[:8])
}

func validateSigningKeyPath(path string) (string, error) {
	rawPath := path
	path = strings.TrimSpace(path)
	if path == "" || rawPath != path || !filepath.IsAbs(path) {
		return "", errors.New("invalid signing key path")
	}
	cleaned := filepath.Clean(path)
	if cleaned != path || filepath.Base(cleaned) == "." || filepath.Dir(cleaned) == string(filepath.Separator) {
		return "", errors.New("invalid signing key path")
	}
	return cleaned, nil
}

func validPrivateKeyFileInfo(info os.FileInfo) bool {
	return info != nil &&
		info.Mode().IsRegular() &&
		info.Size() > 0 &&
		info.Size() <= maxSigningKeyFileBytes &&
		info.Mode().Perm()&0o077 == 0 &&
		ownedByCurrentUser(info)
}

func validPublicKeyFileInfo(info os.FileInfo) bool {
	return info != nil &&
		info.Mode().IsRegular() &&
		info.Size() > 0 &&
		info.Size() <= maxSigningKeyFileBytes &&
		info.Mode().Perm()&0o022 == 0 &&
		ownedByCurrentUser(info)
}

func readSigningKeyFileNoFollow(path string, fileName string, validInfo func(os.FileInfo) bool) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), fileName)
	if file == nil {
		_ = syscall.Close(fd)
		return nil, errors.New("invalid signing key file")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !validInfo(info) {
		return nil, errors.New("invalid signing key file")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxSigningKeyFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) > maxSigningKeyFileBytes {
		return nil, errors.New("invalid signing key file")
	}
	return data, nil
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

func validateSigningKeyParent(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o022 != 0 {
		return errors.New("unsafe signing key parent")
	}
	return nil
}

func ensureDevKeyParent(path string) error {
	parent := filepath.Dir(path)
	existing := parent
	for {
		info, err := os.Lstat(existing)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				return errors.New("unsafe signing key parent")
			}
			if err := validateDirectoryAncestors(existing); err != nil {
				return err
			}
			break
		}
		if !os.IsNotExist(err) {
			return err
		}
		next := filepath.Dir(existing)
		if next == existing {
			return err
		}
		existing = next
	}
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return err
	}
	if err := validateDirectoryAncestors(parent); err != nil {
		return err
	}
	return validateSigningKeyParent(parent)
}
