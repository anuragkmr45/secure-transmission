package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

const (
	TOTPPeriodSeconds = 30
	TOTPDigits        = 6
)

func GenerateTOTPSecret() (string, error) {
	secret := make([]byte, 20)
	if _, err := rand.Read(secret); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret), nil
}

func ValidateTOTPSecret(secret string) error {
	_, err := decodeTOTPSecret(secret)
	return err
}

func TOTPCodeAt(secret string, at time.Time) (string, error) {
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return "", err
	}
	counter := uint64(at.UTC().Unix() / TOTPPeriodSeconds)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	bin := (uint32(sum[offset])&0x7f)<<24 |
		(uint32(sum[offset+1])&0xff)<<16 |
		(uint32(sum[offset+2])&0xff)<<8 |
		(uint32(sum[offset+3]) & 0xff)
	code := bin % uint32(math.Pow10(TOTPDigits))
	return fmt.Sprintf("%0*d", TOTPDigits, code), nil
}

func VerifyTOTP(secret string, code string, at time.Time) bool {
	code = strings.TrimSpace(code)
	if len(code) != TOTPDigits {
		return false
	}
	for _, r := range code {
		if r < '0' || r > '9' {
			return false
		}
	}
	for skew := -1; skew <= 1; skew++ {
		candidate, err := TOTPCodeAt(secret, at.Add(time.Duration(skew)*TOTPPeriodSeconds*time.Second))
		if err != nil {
			return false
		}
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(code)) == 1 {
			return true
		}
	}
	return false
}

func TOTPURI(issuer string, account string, secret string) string {
	issuer = strings.TrimSpace(issuer)
	if issuer == "" {
		issuer = "HexDNS"
	}
	account = strings.TrimSpace(account)
	label := urlEncodeTOTPLabel(issuer + ":" + account)
	return "otpauth://totp/" + label +
		"?secret=" + secret +
		"&issuer=" + urlEncodeTOTPLabel(issuer) +
		"&algorithm=SHA1&digits=" + strconv.Itoa(TOTPDigits) +
		"&period=" + strconv.Itoa(TOTPPeriodSeconds)
}

func decodeTOTPSecret(secret string) ([]byte, error) {
	normalized := strings.ToUpper(strings.TrimSpace(secret))
	if normalized == "" || normalized != secret {
		return nil, fmt.Errorf("TOTP secret must be non-empty and unpadded")
	}
	if strings.Contains(normalized, "=") {
		return nil, fmt.Errorf("TOTP secret must use unpadded base32")
	}
	decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(normalized)
	if err != nil {
		return nil, fmt.Errorf("TOTP secret must be unpadded base32")
	}
	if len(decoded) < 20 {
		return nil, fmt.Errorf("TOTP secret must contain at least 160 bits")
	}
	return decoded, nil
}

func urlEncodeTOTPLabel(value string) string {
	replacer := strings.NewReplacer(" ", "%20", ":", "%3A", "@", "%40", "/", "%2F")
	return replacer.Replace(value)
}
