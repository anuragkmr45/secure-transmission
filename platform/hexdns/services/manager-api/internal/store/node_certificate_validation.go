package store

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

func validCanonicalNodeCertificateFingerprint(fingerprint string) bool {
	if len(fingerprint) != sha256.Size*2 || strings.TrimSpace(fingerprint) != fingerprint || strings.ToUpper(fingerprint) != fingerprint {
		return false
	}
	_, err := hex.DecodeString(fingerprint)
	return err == nil
}
