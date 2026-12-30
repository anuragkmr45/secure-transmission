package store

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/signing"
	"hexdns.local/manager-api/internal/validation"
)

const MaxNodeDesiredStateZoneDeliveryFences = 64

const maxNodeDesiredStateZoneDeliveryFenceWindow = 24 * time.Hour

func normalizeNodeDesiredStateZoneDeliveryFenceRequests(requests []NodeDesiredStateZoneDeliveryFenceRequest, notBefore time.Time, expiresAt time.Time) ([]NodeDesiredStateZoneDeliveryFenceRequest, error) {
	if len(requests) == 0 || len(requests) > MaxNodeDesiredStateZoneDeliveryFences || notBefore.IsZero() ||
		!expiresAt.After(notBefore) || expiresAt.Sub(notBefore) > maxNodeDesiredStateZoneDeliveryFenceWindow {
		return nil, ErrConflict
	}
	normalized := append([]NodeDesiredStateZoneDeliveryFenceRequest(nil), requests...)
	sort.Slice(normalized, func(i, j int) bool { return normalized[i].ZoneID < normalized[j].ZoneID })
	previousZoneID := ""
	seenZoneNames := make(map[string]struct{}, len(normalized))
	for _, request := range normalized {
		zoneID := strings.TrimSpace(request.ZoneID)
		zoneName, err := validation.NormalizeZoneName(request.ZoneName)
		if err != nil || zoneID == "" || len(zoneID) > 128 || zoneID != request.ZoneID ||
			zoneName.Name != request.ZoneName || request.ZoneGeneration <= 0 || !validDesiredZoneHash(request.DesiredZoneHash) ||
			(previousZoneID != "" && zoneID == previousZoneID) {
			return nil, ErrConflict
		}
		if _, exists := seenZoneNames[zoneName.Name]; exists {
			return nil, ErrConflict
		}
		seenZoneNames[zoneName.Name] = struct{}{}
		previousZoneID = zoneID
	}
	return normalized, nil
}

func validateNodeDesiredStateZoneDeliveryFencesForStorage(input NodeDesiredStateSet) error {
	if len(input.ZoneDeliveryFences) == 0 {
		if len(input.ZoneEpochs) > 0 || len(input.RecoveryEpochs) > 0 || len(input.FencingTokens) > 0 {
			return ErrConflict
		}
		return nil
	}
	if len(input.ZoneEpochs) != len(input.ZoneDeliveryFences) {
		return ErrConflict
	}
	if len(input.RecoveryEpochs) != len(input.ZoneDeliveryFences) {
		return ErrConflict
	}
	if len(input.FencingTokens) != len(input.ZoneDeliveryFences) {
		return ErrConflict
	}
	if !nodeHasRole(input.Roles, models.NodeRoleAuthPrimary) {
		return zoneDeliveryFenceError(ErrZoneDeliveryFenceNodeRole)
	}
	issuedAt, err := parseCanonicalNodeDesiredStateFenceTime(input.IssuedAt)
	if err != nil {
		return ErrConflict
	}
	expiresAt, err := parseCanonicalNodeDesiredStateFenceTime(input.ExpiresAt)
	if err != nil {
		return ErrConflict
	}
	requests := make([]NodeDesiredStateZoneDeliveryFenceRequest, 0, len(input.ZoneDeliveryFences))
	internalZones := make(map[string]struct{}, len(input.InternalZones))
	for _, zoneName := range input.InternalZones {
		internalZones[zoneName] = struct{}{}
	}
	for index, fence := range input.ZoneDeliveryFences {
		if fence.ZoneEpoch <= 0 || fence.RecoveryEpoch <= 0 || fence.FencingToken <= 0 ||
			fence.NotBefore != input.IssuedAt || fence.ExpiresAt != input.ExpiresAt {
			return ErrConflict
		}
		epoch := input.ZoneEpochs[index]
		if epoch.ZoneID != fence.ZoneID || epoch.ZoneName != fence.ZoneName ||
			epoch.ZoneGeneration != fence.ZoneGeneration || epoch.ZoneEpoch != fence.ZoneEpoch {
			return ErrConflict
		}
		recovery := input.RecoveryEpochs[index]
		if recovery.ZoneID != fence.ZoneID || recovery.ZoneName != fence.ZoneName ||
			recovery.ZoneGeneration != fence.ZoneGeneration || recovery.RecoveryEpoch != fence.RecoveryEpoch {
			return ErrConflict
		}
		token := input.FencingTokens[index]
		if token.ZoneID != fence.ZoneID || token.ZoneName != fence.ZoneName ||
			token.ZoneGeneration != fence.ZoneGeneration || token.FencingToken != fence.FencingToken {
			return ErrConflict
		}
		if _, ok := internalZones[fence.ZoneName]; !ok {
			return ErrConflict
		}
		requests = append(requests, NodeDesiredStateZoneDeliveryFenceRequest{
			ZoneID: fence.ZoneID, ZoneName: fence.ZoneName,
			ZoneGeneration: fence.ZoneGeneration, DesiredZoneHash: fence.DesiredZoneHash,
		})
	}
	normalized, err := normalizeNodeDesiredStateZoneDeliveryFenceRequests(requests, issuedAt, expiresAt)
	if err != nil {
		return err
	}
	for index := range normalized {
		if normalized[index].ZoneID != requests[index].ZoneID {
			return ErrConflict
		}
	}
	return nil
}

func validateNodeDesiredStateEnvelopeForStorage(input NodeDesiredStateSet) error {
	signedEnvelope := strings.TrimSpace(input.SigningKeyID) != "" || strings.TrimSpace(input.PayloadHash) != "" || input.Signature != nil
	if signedEnvelope {
		if input.IssuedAt == "" || input.NotBefore == "" || input.ExpiresAt == "" ||
			strings.TrimSpace(input.SigningKeyID) == "" || strings.TrimSpace(input.PayloadHash) == "" || input.Signature == nil {
			return ErrConflict
		}
		if input.SigningKeyID != input.Signature.KeyID ||
			input.PayloadHash != input.Signature.PayloadHash ||
			input.Signature.SignedAt != input.IssuedAt {
			return ErrConflict
		}
		if !validNodeDesiredStateSignatureForStorage(*input.Signature) {
			return ErrConflict
		}
	}
	if input.IssuedAt == "" && input.ExpiresAt == "" {
		return nil
	}
	if input.IssuedAt == "" || input.ExpiresAt == "" {
		return nil
	}
	issuedAt, err := parseCanonicalNodeDesiredStateFenceTime(input.IssuedAt)
	if err != nil {
		return ErrConflict
	}
	expiresAt, err := parseCanonicalNodeDesiredStateFenceTime(input.ExpiresAt)
	if err != nil {
		return ErrConflict
	}
	if !expiresAt.After(issuedAt) || expiresAt.Sub(issuedAt) > maxNodeDesiredStateZoneDeliveryFenceWindow {
		return ErrConflict
	}
	return nil
}

func validNodeDesiredStateSignatureForStorage(signature models.DesiredStateSignature) bool {
	if signature.Algorithm != "Ed25519" ||
		!validNodeDesiredStateSignatureKeyID(signature.KeyID) ||
		!validDesiredZoneHash(signature.PayloadHash) {
		return false
	}
	rawSignature, ok := decodeCanonicalNodeDesiredStateBase64(signature.Signature)
	if !ok || len(rawSignature) != ed25519.SignatureSize {
		return false
	}
	if signature.PublicKey == "" {
		return true
	}
	publicKey, ok := decodeCanonicalNodeDesiredStateBase64(signature.PublicKey)
	if !ok || len(publicKey) != ed25519.PublicKeySize {
		return false
	}
	sum := sha256.Sum256(publicKey)
	return signature.KeyID == "ed25519-"+hex.EncodeToString(sum[:8])
}

func validNodeDesiredStateSignatureKeyID(value string) bool {
	return value != "" &&
		strings.TrimSpace(value) == value &&
		len(value) <= 128 &&
		!strings.ContainsAny(value, "\x00\r\n\t")
}

func decodeCanonicalNodeDesiredStateBase64(value string) ([]byte, bool) {
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil || base64.StdEncoding.EncodeToString(decoded) != value {
		return nil, false
	}
	return decoded, true
}

func validateNodeDesiredStateSignedPayloadForStorage(nodeID string, input NodeDesiredStateSet) error {
	if input.Signature == nil || input.Signature.PublicKey == "" {
		return nil
	}
	publicKey, ok := decodeCanonicalNodeDesiredStateBase64(input.Signature.PublicKey)
	if !ok || len(publicKey) != ed25519.PublicKeySize {
		return ErrConflict
	}
	draft := nodeDesiredStateSetDeliveryModel(nodeID, input)
	draft.PayloadHash = ""
	draft.Signature = nil
	if err := signing.Verify(draft, signing.Metadata{
		Algorithm:   input.Signature.Algorithm,
		KeyID:       input.Signature.KeyID,
		Signature:   input.Signature.Signature,
		PayloadHash: input.Signature.PayloadHash,
		SignedAt:    input.Signature.SignedAt,
		PublicKey:   input.Signature.PublicKey,
	}, ed25519.PublicKey(publicKey)); err != nil {
		return ErrConflict
	}
	return nil
}

func normalizeNodeDesiredStateZoneEpochsFromFences(fences []models.DesiredStateZoneDeliveryFence) []models.DesiredStateZoneEpoch {
	if len(fences) == 0 {
		return nil
	}
	epochs := make([]models.DesiredStateZoneEpoch, len(fences))
	for index, fence := range fences {
		epochs[index] = models.DesiredStateZoneEpoch{
			ZoneID:         fence.ZoneID,
			ZoneName:       fence.ZoneName,
			ZoneGeneration: fence.ZoneGeneration,
			ZoneEpoch:      fence.ZoneEpoch,
		}
	}
	return epochs
}

func normalizeNodeDesiredStateRecoveryEpochsFromFences(fences []models.DesiredStateZoneDeliveryFence) []models.DesiredStateRecoveryEpoch {
	if len(fences) == 0 {
		return nil
	}
	epochs := make([]models.DesiredStateRecoveryEpoch, len(fences))
	for index, fence := range fences {
		epochs[index] = models.DesiredStateRecoveryEpoch{
			ZoneID:         fence.ZoneID,
			ZoneName:       fence.ZoneName,
			ZoneGeneration: fence.ZoneGeneration,
			RecoveryEpoch:  fence.RecoveryEpoch,
		}
	}
	return epochs
}

func normalizeNodeDesiredStateFencingTokensFromFences(fences []models.DesiredStateZoneDeliveryFence) []models.DesiredStateFencingToken {
	if len(fences) == 0 {
		return nil
	}
	tokens := make([]models.DesiredStateFencingToken, len(fences))
	for index, fence := range fences {
		tokens[index] = models.DesiredStateFencingToken{
			ZoneID:         fence.ZoneID,
			ZoneName:       fence.ZoneName,
			ZoneGeneration: fence.ZoneGeneration,
			FencingToken:   fence.FencingToken,
		}
	}
	return tokens
}

func parseCanonicalNodeDesiredStateFenceTime(value string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || parsed.UTC().Format(time.RFC3339Nano) != value {
		return time.Time{}, ErrConflict
	}
	return parsed.UTC(), nil
}

func validDesiredZoneHash(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func nodeHasRole(roles []models.NodeRole, expected models.NodeRole) bool {
	for _, role := range roles {
		if role == expected {
			return true
		}
	}
	return false
}

func zoneDeliveryFenceError(contract error) error {
	return errors.Join(ErrConflict, contract)
}

func desiredStateZoneDeliveryFence(request NodeDesiredStateZoneDeliveryFenceRequest, sequence seedZoneDeliveryFenceSequence, notBefore time.Time, expiresAt time.Time) models.DesiredStateZoneDeliveryFence {
	return models.DesiredStateZoneDeliveryFence{
		ZoneID: request.ZoneID, ZoneName: request.ZoneName,
		ZoneGeneration: request.ZoneGeneration, DesiredZoneHash: request.DesiredZoneHash,
		ZoneEpoch: sequence.ZoneEpoch, RecoveryEpoch: sequence.RecoveryEpoch,
		FencingToken: sequence.LastFencingToken,
		NotBefore:    notBefore.UTC().Format(time.RFC3339Nano), ExpiresAt: expiresAt.UTC().Format(time.RFC3339Nano),
	}
}
