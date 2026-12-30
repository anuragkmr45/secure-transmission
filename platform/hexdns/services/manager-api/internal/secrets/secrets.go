package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	ModeDisabled = "disabled"
	ModeFileKey  = "file-key"
	ModeDevAuto  = "dev-auto"

	StatusDisabled    = "disabled"
	StatusEncrypted   = "encrypted"
	StatusUnencrypted = "unencrypted"
)

var (
	ErrDisabled = errors.New("secrets encryption disabled")
	ErrNoKey    = errors.New("secrets key unavailable")
)

type Config struct {
	Mode          string
	KeyFile       string
	KeyID         string
	DevAutoCreate bool
}

type Manager struct {
	enabled bool
	key     []byte
	keyID   string
	mode    string
}

type Payload struct {
	Algorithm  string `json:"algorithm"`
	KeyID      string `json:"keyId"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

func New(cfg Config) (*Manager, error) {
	mode := strings.TrimSpace(cfg.Mode)
	if mode == "" {
		mode = ModeDisabled
	}
	keyID := strings.TrimSpace(cfg.KeyID)
	if keyID == "" {
		keyID = "default"
	}
	m := &Manager{mode: mode, keyID: keyID}
	switch mode {
	case ModeDisabled:
		return m, nil
	case ModeFileKey:
		key, err := loadKeyFile(cfg.KeyFile)
		if err != nil {
			return nil, err
		}
		m.enabled = true
		m.key = key
		return m, nil
	case ModeDevAuto:
		if !cfg.DevAutoCreate {
			return nil, fmt.Errorf("dev-auto secrets key creation requires HEXDNS_SECRETS_DEV_AUTO_CREATE=true")
		}
		key, err := loadOrCreateKeyFile(cfg.KeyFile)
		if err != nil {
			return nil, err
		}
		m.enabled = true
		m.key = key
		return m, nil
	default:
		return nil, fmt.Errorf("unsupported secrets encryption mode %q", mode)
	}
}

func (m *Manager) Enabled() bool {
	return m != nil && m.enabled
}

func (m *Manager) Mode() string {
	if m == nil || m.mode == "" {
		return ModeDisabled
	}
	return m.mode
}

func (m *Manager) KeyID() string {
	if m == nil || m.keyID == "" {
		return "default"
	}
	return m.keyID
}

func (m *Manager) Encrypt(plaintext string) (string, error) {
	encrypted, err := m.EncryptBytes([]byte(plaintext))
	if err != nil {
		return "", err
	}
	return string(encrypted), nil
}

func (m *Manager) EncryptBytes(plaintext []byte) ([]byte, error) {
	if !m.Enabled() {
		return nil, ErrDisabled
	}
	block, err := aes.NewCipher(m.key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nil, nonce, plaintext, []byte(m.KeyID()))
	payload := Payload{
		Algorithm:  "AES-256-GCM",
		KeyID:      m.KeyID(),
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return data, nil
}

func (m *Manager) Decrypt(encoded string) (string, error) {
	plaintext, err := m.DecryptBytes([]byte(encoded))
	if err != nil {
		return "", err
	}
	return string(plaintext), nil
}

func (m *Manager) DecryptBytes(encoded []byte) ([]byte, error) {
	if !m.Enabled() {
		return nil, ErrDisabled
	}
	var payload Payload
	if err := json.Unmarshal(encoded, &payload); err != nil {
		return nil, err
	}
	if payload.Algorithm != "AES-256-GCM" {
		return nil, fmt.Errorf("unsupported encrypted payload algorithm")
	}
	if payload.KeyID != m.KeyID() {
		return nil, ErrNoKey
	}
	nonce, err := base64.StdEncoding.DecodeString(payload.Nonce)
	if err != nil {
		return nil, err
	}
	ciphertext, err := base64.StdEncoding.DecodeString(payload.Ciphertext)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(m.key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, []byte(payload.KeyID))
	if err != nil {
		return nil, err
	}
	return plaintext, nil
}

func Redacted(value string) string {
	if strings.TrimSpace(value) == "" {
		return ""
	}
	return "[REDACTED]"
}

func IsEncryptedPayload(value string) bool {
	var payload Payload
	if err := json.Unmarshal([]byte(value), &payload); err != nil {
		return false
	}
	return payload.Algorithm == "AES-256-GCM" && payload.Nonce != "" && payload.Ciphertext != ""
}

func loadKeyFile(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("HEXDNS_SECRETS_KEY_FILE is required for file-key mode")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseKey(data)
}

func loadOrCreateKeyFile(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("HEXDNS_SECRETS_KEY_FILE is required for dev-auto mode")
	}
	if data, err := os.ReadFile(path); err == nil {
		return parseKey(data)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

func parseKey(data []byte) ([]byte, error) {
	trimmed := strings.TrimSpace(string(data))
	key, err := base64.StdEncoding.DecodeString(trimmed)
	if err == nil && len(key) == 32 {
		return key, nil
	}
	if len(trimmed) == 32 {
		return []byte(trimmed), nil
	}
	return nil, fmt.Errorf("secrets key must decode to 32 bytes")
}
