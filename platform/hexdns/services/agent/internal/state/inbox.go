package state

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	InboxStatusReceived  = "received"
	InboxStatusApplying  = "applying"
	InboxStatusCompleted = "completed"
	InboxStatusRejected  = "rejected"

	MaxDeliveryInboxEntries = 1024
	MaxDeliveryResultBytes  = 256 * 1024

	DeliveryInboxCompactionTarget = MaxDeliveryInboxEntries * 3 / 4
)

var (
	ErrDeliveryInvalid          = errors.New("delivery identity is invalid")
	ErrDeliveryIdentityConflict = errors.New("delivery identity conflicts with retained content")
	ErrDeliveryStaleGeneration  = errors.New("delivery generation is stale")
	ErrDeliveryInProgress       = errors.New("another delivery remains unresolved")
	ErrDeliveryInboxFull        = errors.New("delivery inbox is full")
	ErrDeliveryNotFound         = errors.New("delivery is not retained")
	ErrDeliveryTransition       = errors.New("delivery transition is invalid")
	ErrDeliveryResultTooLarge   = errors.New("delivery result exceeds the retained size limit")
	ErrDeliveryInvalidZoneFence = errors.New("delivery zone fence is invalid")
	ErrDeliveryStaleZoneFence   = errors.New("delivery zone fence is stale")
)

type DeliveryInboxEntry struct {
	DeliveryID     string `json:"deliveryId"`
	Generation     int64  `json:"generation,omitempty"`
	ConfigVersion  string `json:"configVersion"`
	PayloadHash    string `json:"payloadHash"`
	Status         string `json:"status"`
	ResultJSON     string `json:"result,omitempty"`
	ReceivedAt     string `json:"receivedAt"`
	UpdatedAt      string `json:"updatedAt"`
	AcknowledgedAt string `json:"acknowledgedAt,omitempty"`
}

const MaxZoneDeliveryFencesPerEnvelope = 64

const maxZoneDeliveryFenceWindow = 24 * time.Hour
const deliveryPayloadHashPrefix = "sha256:"

type ZoneDeliveryFence struct {
	ZoneID          string `json:"zoneId"`
	ZoneName        string `json:"zoneName"`
	ZoneGeneration  int64  `json:"zoneGeneration"`
	DesiredZoneHash string `json:"desiredZoneHash"`
	ZoneEpoch       int64  `json:"zoneEpoch"`
	RecoveryEpoch   int64  `json:"recoveryEpoch"`
	FencingToken    int64  `json:"fencingToken"`
	NotBefore       string `json:"notBefore"`
	ExpiresAt       string `json:"expiresAt"`
}

type ZoneDeliveryFenceHighWater struct {
	ZoneID          string `json:"zoneId"`
	ZoneName        string `json:"zoneName"`
	ZoneGeneration  int64  `json:"zoneGeneration"`
	DesiredZoneHash string `json:"desiredZoneHash"`
	ZoneEpoch       int64  `json:"zoneEpoch"`
	RecoveryEpoch   int64  `json:"recoveryEpoch"`
	FencingToken    int64  `json:"fencingToken"`
	NotBefore       string `json:"notBefore,omitempty"`
	ExpiresAt       string `json:"expiresAt,omitempty"`
	DeliveryID      string `json:"deliveryId"`
	UpdatedAt       string `json:"updatedAt"`
}

func Clone(st State) State {
	st.DeliveryInbox = append([]DeliveryInboxEntry(nil), st.DeliveryInbox...)
	if st.ZoneDeliveryFenceHighWater != nil {
		cloned := make(map[string]ZoneDeliveryFenceHighWater, len(st.ZoneDeliveryFenceHighWater))
		for zoneID, highWater := range st.ZoneDeliveryFenceHighWater {
			cloned[zoneID] = highWater
		}
		st.ZoneDeliveryFenceHighWater = cloned
	}
	return st
}

func ReceiveDeliveryWithZoneFences(st *State, deliveryID string, generation int64, configVersion string, payloadHash string, receivedAt string, fences []ZoneDeliveryFence) (bool, error) {
	if st == nil {
		return false, fmt.Errorf("%w: state is nil", ErrDeliveryInvalid)
	}
	if err := ValidateZoneDeliveryFences(fences); err != nil {
		return false, err
	}
	if err := validateZoneDeliveryFenceReceiptWindow(fences, receivedAt); err != nil {
		return false, err
	}
	next := Clone(*st)
	duplicate, err := ReceiveDelivery(&next, deliveryID, generation, configVersion, payloadHash, receivedAt)
	if err != nil {
		return false, err
	}
	if duplicate {
		if err := validateDuplicateZoneFenceReplay(next, deliveryID, fences); err != nil {
			return false, err
		}
		return true, nil
	}
	if len(fences) > 0 && next.ZoneDeliveryFenceHighWater == nil {
		next.ZoneDeliveryFenceHighWater = make(map[string]ZoneDeliveryFenceHighWater, len(fences))
	}
	for _, fence := range fences {
		for existingZoneID, existing := range next.ZoneDeliveryFenceHighWater {
			if existingZoneID != fence.ZoneID && existing.ZoneName == fence.ZoneName {
				return false, fmt.Errorf("%w: zone %s changed identity from %s", ErrDeliveryStaleZoneFence, fence.ZoneID, existingZoneID)
			}
		}
		current, exists := next.ZoneDeliveryFenceHighWater[fence.ZoneID]
		if exists {
			if fence.ZoneName != current.ZoneName || fence.ZoneGeneration < current.ZoneGeneration ||
				fence.ZoneEpoch < current.ZoneEpoch || fence.RecoveryEpoch < current.RecoveryEpoch ||
				fence.FencingToken <= current.FencingToken ||
				fence.ZoneGeneration == current.ZoneGeneration ||
				!deliveryTimestampAfter(receivedAt, current.UpdatedAt) ||
				(fence.ZoneEpoch == current.ZoneEpoch && fence.RecoveryEpoch == current.RecoveryEpoch &&
					fence.DesiredZoneHash == current.DesiredZoneHash) {
				return false, fmt.Errorf("%w: zone %s did not advance monotonically", ErrDeliveryStaleZoneFence, fence.ZoneID)
			}
		}
		next.ZoneDeliveryFenceHighWater[fence.ZoneID] = ZoneDeliveryFenceHighWater{
			ZoneID: fence.ZoneID, ZoneName: fence.ZoneName,
			ZoneGeneration: fence.ZoneGeneration, DesiredZoneHash: fence.DesiredZoneHash,
			ZoneEpoch: fence.ZoneEpoch, RecoveryEpoch: fence.RecoveryEpoch,
			FencingToken: fence.FencingToken, NotBefore: fence.NotBefore, ExpiresAt: fence.ExpiresAt,
			DeliveryID: deliveryID, UpdatedAt: receivedAt,
		}
	}
	*st = next
	return false, nil
}

func validateDuplicateZoneFenceReplay(st State, deliveryID string, fences []ZoneDeliveryFence) error {
	retained := make(map[string]ZoneDeliveryFenceHighWater)
	for zoneID, highWater := range st.ZoneDeliveryFenceHighWater {
		if highWater.DeliveryID == deliveryID {
			retained[zoneID] = highWater
		}
	}
	if len(retained) == 0 {
		if len(fences) == 0 {
			return nil
		}
		return fmt.Errorf("%w: duplicate delivery %s added zone fences", ErrDeliveryStaleZoneFence, deliveryID)
	}
	if len(fences) != len(retained) {
		return fmt.Errorf("%w: duplicate delivery %s changed zone fence set", ErrDeliveryStaleZoneFence, deliveryID)
	}
	entry, ok := retainedDeliveryInboxEntry(st, deliveryID)
	if !ok {
		return fmt.Errorf("%w: duplicate delivery %s has no retained inbox entry", ErrDeliveryInvalid, deliveryID)
	}
	for _, fence := range fences {
		highWater, ok := retained[fence.ZoneID]
		if !ok || !zoneDeliveryFenceMatchesHighWater(fence, highWater) {
			return fmt.Errorf("%w: duplicate delivery %s changed zone fence %s", ErrDeliveryStaleZoneFence, deliveryID, fence.ZoneID)
		}
		if !zoneDeliveryFenceWindowCoversReceipt(fence, entry.ReceivedAt) {
			return fmt.Errorf("%w: duplicate delivery %s zone fence %s window does not cover retained receipt", ErrDeliveryStaleZoneFence, deliveryID, fence.ZoneID)
		}
	}
	return nil
}

func retainedDeliveryInboxEntry(st State, deliveryID string) (DeliveryInboxEntry, bool) {
	for _, entry := range st.DeliveryInbox {
		if entry.DeliveryID == deliveryID {
			return entry, true
		}
	}
	return DeliveryInboxEntry{}, false
}

func zoneDeliveryFenceMatchesHighWater(fence ZoneDeliveryFence, highWater ZoneDeliveryFenceHighWater) bool {
	return fence.ZoneID == highWater.ZoneID &&
		fence.ZoneName == highWater.ZoneName &&
		fence.ZoneGeneration == highWater.ZoneGeneration &&
		fence.DesiredZoneHash == highWater.DesiredZoneHash &&
		fence.ZoneEpoch == highWater.ZoneEpoch &&
		fence.RecoveryEpoch == highWater.RecoveryEpoch &&
		fence.FencingToken == highWater.FencingToken &&
		zoneDeliveryFenceWindowMatchesHighWater(fence, highWater)
}

func zoneDeliveryFenceWindowMatchesHighWater(fence ZoneDeliveryFence, highWater ZoneDeliveryFenceHighWater) bool {
	if !zoneDeliveryFenceHighWaterHasWindow(highWater) {
		return true
	}
	return fence.NotBefore == highWater.NotBefore && fence.ExpiresAt == highWater.ExpiresAt
}

func zoneDeliveryFenceHighWaterHasWindow(highWater ZoneDeliveryFenceHighWater) bool {
	return highWater.NotBefore != "" || highWater.ExpiresAt != ""
}

func zoneDeliveryFenceWindowCoversReceipt(fence ZoneDeliveryFence, receivedAt string) bool {
	return zoneDeliveryFenceWindowCoversTimestamp(fence.NotBefore, fence.ExpiresAt, receivedAt)
}

func zoneDeliveryFenceWindowCoversTimestamp(notBeforeValue string, expiresAtValue string, timestampValue string) bool {
	timestamp, err := time.Parse(time.RFC3339Nano, timestampValue)
	if err != nil {
		return false
	}
	notBefore, err := time.Parse(time.RFC3339Nano, notBeforeValue)
	if err != nil {
		return false
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, expiresAtValue)
	if err != nil {
		return false
	}
	return !timestamp.Before(notBefore) && timestamp.Before(expiresAt)
}

func ValidateZoneDeliveryFences(fences []ZoneDeliveryFence) error {
	if len(fences) > MaxZoneDeliveryFencesPerEnvelope {
		return fmt.Errorf("%w: too many zone fences", ErrDeliveryInvalidZoneFence)
	}
	previousZoneID := ""
	seenZoneNames := make(map[string]struct{}, len(fences))
	for _, fence := range fences {
		if !validZoneDeliveryFenceIdentity(fence.ZoneID) || !validCanonicalZoneName(fence.ZoneName) ||
			fence.ZoneGeneration <= 0 || !validLowerSHA256(fence.DesiredZoneHash) ||
			fence.ZoneEpoch <= 0 || fence.RecoveryEpoch <= 0 || fence.FencingToken <= 0 ||
			!validZoneDeliveryFenceWindow(fence.NotBefore, fence.ExpiresAt) {
			return ErrDeliveryInvalidZoneFence
		}
		if previousZoneID != "" && fence.ZoneID <= previousZoneID {
			return fmt.Errorf("%w: zone identities must be unique and sorted", ErrDeliveryInvalidZoneFence)
		}
		if _, exists := seenZoneNames[fence.ZoneName]; exists {
			return fmt.Errorf("%w: zone names must be unique", ErrDeliveryInvalidZoneFence)
		}
		seenZoneNames[fence.ZoneName] = struct{}{}
		previousZoneID = fence.ZoneID
	}
	return nil
}

func validateZoneDeliveryFenceReceiptWindow(fences []ZoneDeliveryFence, receivedAt string) error {
	if len(fences) == 0 {
		return nil
	}
	if !validDeliveryTimestamp(receivedAt) {
		return ErrDeliveryInvalid
	}
	receivedAtTime, err := time.Parse(time.RFC3339Nano, receivedAt)
	if err != nil {
		return ErrDeliveryInvalid
	}
	for _, fence := range fences {
		notBefore, _ := time.Parse(time.RFC3339Nano, fence.NotBefore)
		expiresAt, _ := time.Parse(time.RFC3339Nano, fence.ExpiresAt)
		if receivedAtTime.Before(notBefore) || !receivedAtTime.Before(expiresAt) {
			return fmt.Errorf("%w: zone %s receipt is outside its valid window", ErrDeliveryStaleZoneFence, fence.ZoneID)
		}
	}
	return nil
}

func ValidateZoneDeliveryFenceHighWater(st State) error {
	seenZoneNames := make(map[string]struct{}, len(st.ZoneDeliveryFenceHighWater))
	for zoneID, highWater := range st.ZoneDeliveryFenceHighWater {
		if zoneID != highWater.ZoneID || !validZoneDeliveryFenceIdentity(zoneID) ||
			!validCanonicalZoneName(highWater.ZoneName) || highWater.ZoneGeneration <= 0 ||
			!validLowerSHA256(highWater.DesiredZoneHash) || highWater.ZoneEpoch <= 0 ||
			highWater.RecoveryEpoch <= 0 || highWater.FencingToken <= 0 ||
			!validZoneDeliveryFenceHighWaterWindow(highWater) || !boundedIdentity(highWater.DeliveryID, 128) ||
			!validPrunedTimestamp(highWater.UpdatedAt) {
			return ErrDeliveryInvalidZoneFence
		}
		if _, exists := seenZoneNames[highWater.ZoneName]; exists {
			return ErrDeliveryInvalidZoneFence
		}
		seenZoneNames[highWater.ZoneName] = struct{}{}
	}
	return nil
}

func validZoneDeliveryFenceHighWaterWindow(highWater ZoneDeliveryFenceHighWater) bool {
	if highWater.NotBefore == "" && highWater.ExpiresAt == "" {
		return true
	}
	return highWater.NotBefore != "" && highWater.ExpiresAt != "" &&
		validZoneDeliveryFenceWindow(highWater.NotBefore, highWater.ExpiresAt) &&
		zoneDeliveryFenceWindowCoversTimestamp(highWater.NotBefore, highWater.ExpiresAt, highWater.UpdatedAt)
}

func validZoneDeliveryFenceIdentity(value string) bool {
	return boundedIdentity(value, 128)
}

func validCanonicalZoneName(value string) bool {
	if value == "." || value == "" || value != strings.TrimSpace(value) || value != strings.ToLower(value) ||
		len(value) > 254 || !strings.HasSuffix(value, ".") {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(value, "."), ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return false
			}
		}
	}
	return true
}

func validLowerSHA256(value string) bool {
	if len(value) != sha256.Size*2 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func validDeliveryPayloadHash(value string) bool {
	if !strings.HasPrefix(value, deliveryPayloadHashPrefix) {
		return false
	}
	return validLowerSHA256(strings.TrimPrefix(value, deliveryPayloadHashPrefix))
}

func validZoneDeliveryFenceWindow(notBefore string, expiresAt string) bool {
	if !validDeliveryTimestamp(notBefore) || !validDeliveryTimestamp(expiresAt) {
		return false
	}
	notBeforeTime, err := time.Parse(time.RFC3339Nano, notBefore)
	if err != nil {
		return false
	}
	expiresAtTime, err := time.Parse(time.RFC3339Nano, expiresAt)
	return err == nil && expiresAtTime.After(notBeforeTime) && expiresAtTime.Sub(notBeforeTime) <= maxZoneDeliveryFenceWindow
}

func ReceiveDelivery(st *State, deliveryID string, generation int64, configVersion string, payloadHash string, receivedAt string) (bool, error) {
	if st == nil {
		return false, fmt.Errorf("%w: state is nil", ErrDeliveryInvalid)
	}
	if generation < 0 || !boundedIdentity(deliveryID, 128) || !boundedIdentity(configVersion, 256) || !validDeliveryPayloadHash(payloadHash) || !validDeliveryTimestamp(receivedAt) {
		return false, ErrDeliveryInvalid
	}
	if err := ValidateDeliveryInbox(*st); err != nil {
		return false, err
	}
	for i := range st.DeliveryInbox {
		entry := st.DeliveryInbox[i]
		if entry.DeliveryID != deliveryID {
			continue
		}
		if entry.Generation != generation || entry.ConfigVersion != configVersion || entry.PayloadHash != payloadHash {
			return false, ErrDeliveryIdentityConflict
		}
		return true, nil
	}
	for _, entry := range st.DeliveryInbox {
		if generation > 0 && entry.Generation == generation {
			return false, ErrDeliveryIdentityConflict
		}
	}
	if generation == 0 && st.HighestSeenGeneration > 0 {
		return false, ErrDeliveryStaleGeneration
	}
	if generation > 0 {
		switch {
		case generation < st.HighestSeenGeneration:
			return false, ErrDeliveryStaleGeneration
		case generation == st.HighestSeenGeneration:
			return false, ErrDeliveryIdentityConflict
		}
	}
	for _, entry := range st.DeliveryInbox {
		if entry.Status == InboxStatusReceived || entry.Status == InboxStatusApplying {
			return false, fmt.Errorf("%w: retained delivery is %s", ErrDeliveryInProgress, entry.Status)
		}
	}
	if len(st.DeliveryInbox) >= MaxDeliveryInboxEntries {
		compacted, err := compactAcknowledgedDeliveryInbox(st, receivedAt)
		if err != nil {
			return false, err
		}
		if !compacted || len(st.DeliveryInbox) >= MaxDeliveryInboxEntries {
			return false, ErrDeliveryInboxFull
		}
	}
	st.DeliveryInbox = append(st.DeliveryInbox, DeliveryInboxEntry{
		DeliveryID:    deliveryID,
		Generation:    generation,
		ConfigVersion: configVersion,
		PayloadHash:   payloadHash,
		Status:        InboxStatusReceived,
		ReceivedAt:    receivedAt,
		UpdatedAt:     receivedAt,
	})
	if generation > st.HighestSeenGeneration {
		st.HighestSeenGeneration = generation
	}
	return false, nil
}

func ValidateDeliveryInbox(st State) error {
	if err := ValidateZoneDeliveryFenceHighWater(st); err != nil {
		return err
	}
	seen := make(map[string]struct{}, len(st.DeliveryInbox))
	retained := make(map[string]DeliveryInboxEntry, len(st.DeliveryInbox))
	seenGenerations := make(map[int64]struct{}, len(st.DeliveryInbox))
	if st.HighestSeenGeneration < 0 {
		return fmt.Errorf("%w: generation high-water is negative", ErrDeliveryInvalid)
	}
	if st.DeliveryInboxPrunedEntries < 0 {
		return fmt.Errorf("%w: pruned delivery count is negative", ErrDeliveryInvalid)
	}
	if st.DeliveryInboxPrunedEntries == 0 {
		if st.DeliveryInboxPrunedDigest != "" || st.DeliveryInboxLastPrunedAt != "" {
			return fmt.Errorf("%w: empty prune history has retained summary", ErrDeliveryInvalid)
		}
	} else if !validPrunedDigest(st.DeliveryInboxPrunedDigest) || !validPrunedTimestamp(st.DeliveryInboxLastPrunedAt) {
		return fmt.Errorf("%w: pruned delivery summary is incomplete", ErrDeliveryInvalid)
	}
	if len(st.DeliveryInbox) > MaxDeliveryInboxEntries {
		return ErrDeliveryInboxFull
	}
	for _, entry := range st.DeliveryInbox {
		if entry.Generation < 0 || !boundedIdentity(entry.DeliveryID, 128) || !boundedIdentity(entry.ConfigVersion, 256) || !validDeliveryPayloadHash(entry.PayloadHash) || !validDeliveryTimestamp(entry.ReceivedAt) || !validDeliveryTimestamp(entry.UpdatedAt) {
			return fmt.Errorf("%w: malformed retained delivery", ErrDeliveryInvalid)
		}
		if deliveryTimestampBefore(entry.UpdatedAt, entry.ReceivedAt) {
			return fmt.Errorf("%w: retained delivery update precedes receipt", ErrDeliveryTransition)
		}
		if entry.AcknowledgedAt != "" && !validDeliveryTimestamp(entry.AcknowledgedAt) {
			return fmt.Errorf("%w: malformed retained acknowledgement", ErrDeliveryInvalid)
		}
		if entry.AcknowledgedAt != "" && deliveryTimestampBefore(entry.AcknowledgedAt, entry.UpdatedAt) {
			return fmt.Errorf("%w: retained delivery acknowledgement precedes terminal update", ErrDeliveryTransition)
		}
		if _, ok := seen[entry.DeliveryID]; ok {
			return fmt.Errorf("%w: duplicate retained delivery", ErrDeliveryIdentityConflict)
		}
		seen[entry.DeliveryID] = struct{}{}
		retained[entry.DeliveryID] = entry
		if entry.Generation > 0 {
			if entry.Generation > st.HighestSeenGeneration {
				return fmt.Errorf("%w: retained generation exceeds high-water", ErrDeliveryInvalid)
			}
			if _, ok := seenGenerations[entry.Generation]; ok {
				return fmt.Errorf("%w: duplicate retained generation", ErrDeliveryIdentityConflict)
			}
			seenGenerations[entry.Generation] = struct{}{}
		}
		switch entry.Status {
		case InboxStatusReceived, InboxStatusApplying:
			if entry.ResultJSON != "" || entry.AcknowledgedAt != "" {
				return fmt.Errorf("%w: non-terminal delivery contains terminal evidence", ErrDeliveryTransition)
			}
		case InboxStatusCompleted, InboxStatusRejected:
			if strings.TrimSpace(entry.ResultJSON) == "" {
				return fmt.Errorf("%w: terminal delivery has no result", ErrDeliveryTransition)
			}
			if len(entry.ResultJSON) > MaxDeliveryResultBytes {
				return ErrDeliveryResultTooLarge
			}
			if entry.AcknowledgedAt != "" {
				hasClaimToken, err := deliveryResultContainsClaimToken(entry.ResultJSON)
				if err != nil {
					return err
				}
				if hasClaimToken {
					return fmt.Errorf("%w: acknowledged terminal result retains claim material", ErrDeliveryTransition)
				}
			}
		default:
			return fmt.Errorf("%w: unknown retained status %q", ErrDeliveryTransition, entry.Status)
		}
	}
	if err := validateZoneDeliveryFenceHighWaterRetainedReceipts(st.ZoneDeliveryFenceHighWater, retained); err != nil {
		return err
	}
	return nil
}

func validateZoneDeliveryFenceHighWaterRetainedReceipts(highWaterRows map[string]ZoneDeliveryFenceHighWater, retained map[string]DeliveryInboxEntry) error {
	for _, highWater := range highWaterRows {
		entry, ok := retained[highWater.DeliveryID]
		if !ok {
			continue
		}
		if highWater.UpdatedAt != entry.ReceivedAt {
			return ErrDeliveryInvalidZoneFence
		}
	}
	return nil
}

func compactAcknowledgedDeliveryInbox(st *State, prunedAt string) (bool, error) {
	if st == nil || !validPrunedTimestamp(prunedAt) {
		return false, ErrDeliveryInvalid
	}
	if len(st.DeliveryInbox) < MaxDeliveryInboxEntries {
		return false, nil
	}
	minimumRemoval := len(st.DeliveryInbox) - MaxDeliveryInboxEntries + 1
	targetRemoval := len(st.DeliveryInbox) - DeliveryInboxCompactionTarget
	remove := make(map[int]struct{}, targetRemoval)
	removed := make([]DeliveryInboxEntry, 0, targetRemoval)
	for index, entry := range st.DeliveryInbox {
		if len(removed) >= targetRemoval {
			break
		}
		if (entry.Status != InboxStatusCompleted && entry.Status != InboxStatusRejected) || entry.AcknowledgedAt == "" {
			continue
		}
		remove[index] = struct{}{}
		removed = append(removed, entry)
	}
	if len(removed) < minimumRemoval {
		return false, nil
	}
	if st.DeliveryInboxPrunedEntries > math.MaxInt64-int64(len(removed)) {
		return false, fmt.Errorf("%w: pruned delivery count overflow", ErrDeliveryInvalid)
	}
	hash := sha256.New()
	_, _ = hash.Write([]byte("hexdns-agent-delivery-inbox-prune-v1\n"))
	_, _ = hash.Write([]byte(st.DeliveryInboxPrunedDigest))
	for _, entry := range removed {
		encoded, err := json.Marshal(entry)
		if err != nil {
			return false, fmt.Errorf("%w: encode acknowledged delivery for prune summary", ErrDeliveryInvalid)
		}
		_, _ = hash.Write([]byte{0})
		_, _ = hash.Write(encoded)
	}
	retained := make([]DeliveryInboxEntry, 0, len(st.DeliveryInbox)-len(removed))
	for index, entry := range st.DeliveryInbox {
		if _, ok := remove[index]; ok {
			continue
		}
		retained = append(retained, entry)
	}
	st.DeliveryInbox = retained
	st.DeliveryInboxPrunedEntries += int64(len(removed))
	st.DeliveryInboxPrunedDigest = fmt.Sprintf("sha256:%x", hash.Sum(nil))
	st.DeliveryInboxLastPrunedAt = prunedAt
	return true, nil
}

func validPrunedDigest(value string) bool {
	if !strings.HasPrefix(value, "sha256:") || len(value) != len("sha256:")+sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(value, "sha256:"))
	return err == nil
}

func validPrunedTimestamp(value string) bool {
	return validDeliveryTimestamp(value)
}

func validDeliveryTimestamp(value string) bool {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	return err == nil && !parsed.IsZero() && parsed.UTC().Format(time.RFC3339Nano) == value && value == strings.TrimSpace(value)
}

func deliveryTimestampBefore(value string, boundary string) bool {
	valueTime, valueErr := time.Parse(time.RFC3339Nano, value)
	boundaryTime, boundaryErr := time.Parse(time.RFC3339Nano, boundary)
	return valueErr == nil && boundaryErr == nil && valueTime.Before(boundaryTime)
}

func deliveryTimestampAfter(value string, boundary string) bool {
	valueTime, valueErr := time.Parse(time.RFC3339Nano, value)
	boundaryTime, boundaryErr := time.Parse(time.RFC3339Nano, boundary)
	return valueErr == nil && boundaryErr == nil && valueTime.After(boundaryTime)
}

func MarkDeliveryApplying(st *State, deliveryID string, updatedAt string) error {
	if st == nil || !validDeliveryTimestamp(updatedAt) {
		return ErrDeliveryInvalid
	}
	if err := ValidateDeliveryInbox(*st); err != nil {
		return err
	}
	entry, err := deliveryEntry(st, deliveryID)
	if err != nil {
		return err
	}
	switch entry.Status {
	case InboxStatusReceived:
		if deliveryTimestampBefore(updatedAt, entry.UpdatedAt) {
			return fmt.Errorf("%w: applying update precedes retained delivery update", ErrDeliveryTransition)
		}
		entry.Status = InboxStatusApplying
		entry.UpdatedAt = updatedAt
		return nil
	case InboxStatusApplying:
		return nil
	default:
		return fmt.Errorf("%w: cannot mark %s delivery as applying", ErrDeliveryTransition, entry.Status)
	}
}

func RecordDeliveryResult(st *State, deliveryID string, status string, resultJSON string, updatedAt string) error {
	if status != InboxStatusCompleted && status != InboxStatusRejected {
		return fmt.Errorf("%w: unsupported terminal status %q", ErrDeliveryTransition, status)
	}
	if strings.TrimSpace(resultJSON) == "" || !validDeliveryTimestamp(updatedAt) {
		return fmt.Errorf("%w: terminal result and update time are required", ErrDeliveryTransition)
	}
	if len(resultJSON) > MaxDeliveryResultBytes {
		return ErrDeliveryResultTooLarge
	}
	if st == nil {
		return ErrDeliveryInvalid
	}
	if err := ValidateDeliveryInbox(*st); err != nil {
		return err
	}
	entry, err := deliveryEntry(st, deliveryID)
	if err != nil {
		return err
	}
	if entry.Status == InboxStatusCompleted || entry.Status == InboxStatusRejected {
		if entry.Status == status && entry.ResultJSON == resultJSON {
			return nil
		}
		return fmt.Errorf("%w: terminal result differs from retained evidence", ErrDeliveryIdentityConflict)
	}
	if entry.Status != InboxStatusReceived && entry.Status != InboxStatusApplying {
		return fmt.Errorf("%w: cannot finish delivery in status %q", ErrDeliveryTransition, entry.Status)
	}
	if deliveryTimestampBefore(updatedAt, entry.UpdatedAt) {
		return fmt.Errorf("%w: terminal update precedes retained delivery update", ErrDeliveryTransition)
	}
	entry.Status = status
	entry.ResultJSON = resultJSON
	entry.UpdatedAt = updatedAt
	return nil
}

func AcknowledgeDelivery(st *State, deliveryID string, acknowledgedAt string) error {
	if !validDeliveryTimestamp(acknowledgedAt) {
		return fmt.Errorf("%w: acknowledgement time is required", ErrDeliveryTransition)
	}
	if st == nil {
		return ErrDeliveryInvalid
	}
	if err := ValidateDeliveryInbox(*st); err != nil {
		return err
	}
	entry, err := deliveryEntry(st, deliveryID)
	if err != nil {
		return err
	}
	if entry.Status != InboxStatusCompleted && entry.Status != InboxStatusRejected {
		return fmt.Errorf("%w: cannot acknowledge delivery in status %q", ErrDeliveryTransition, entry.Status)
	}
	if entry.ResultJSON == "" {
		return fmt.Errorf("%w: terminal delivery has no retained result", ErrDeliveryTransition)
	}
	if deliveryTimestampBefore(acknowledgedAt, entry.UpdatedAt) {
		return fmt.Errorf("%w: acknowledgement precedes terminal update", ErrDeliveryTransition)
	}
	sanitizedResult, err := removeAcknowledgedClaimToken(entry.ResultJSON)
	if err != nil {
		return err
	}
	entry.ResultJSON = sanitizedResult
	if entry.AcknowledgedAt == "" {
		entry.AcknowledgedAt = acknowledgedAt
		entry.UpdatedAt = acknowledgedAt
	}
	return nil
}

func removeAcknowledgedClaimToken(resultJSON string) (string, error) {
	result, hasClaimToken, err := decodeDeliveryResultObject(resultJSON)
	if err != nil {
		return "", err
	}
	if !hasClaimToken {
		return resultJSON, nil
	}
	sanitized, err := json.Marshal(result)
	if err != nil {
		return "", fmt.Errorf("%w: sanitize acknowledged terminal result", ErrDeliveryTransition)
	}
	return string(sanitized), nil
}

func deliveryResultContainsClaimToken(resultJSON string) (bool, error) {
	_, hasClaimToken, err := decodeDeliveryResultObject(resultJSON)
	return hasClaimToken, err
}

func decodeDeliveryResultObject(resultJSON string) (map[string]json.RawMessage, bool, error) {
	decoder := json.NewDecoder(strings.NewReader(resultJSON))
	decoder.UseNumber()
	token, err := decoder.Token()
	if err != nil {
		return nil, false, fmt.Errorf("%w: terminal result is not a JSON object", ErrDeliveryTransition)
	}
	delimiter, ok := token.(json.Delim)
	if !ok || delimiter != '{' {
		return nil, false, fmt.Errorf("%w: terminal result is not a JSON object", ErrDeliveryTransition)
	}
	result := map[string]json.RawMessage{}
	seenKeys := map[string]struct{}{}
	var hasClaimToken bool
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return nil, false, fmt.Errorf("%w: terminal result is not a JSON object", ErrDeliveryTransition)
		}
		key, ok := keyToken.(string)
		if !ok {
			return nil, false, fmt.Errorf("%w: terminal result is not a JSON object", ErrDeliveryTransition)
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, false, fmt.Errorf("%w: terminal result is not a JSON object", ErrDeliveryTransition)
		}
		canonicalKey := strings.ToLower(key)
		if _, exists := seenKeys[canonicalKey]; exists {
			return nil, false, fmt.Errorf("%w: terminal result contains duplicate evidence field", ErrDeliveryTransition)
		}
		seenKeys[canonicalKey] = struct{}{}
		if strings.EqualFold(key, "deliveryClaimToken") {
			if hasClaimToken {
				return nil, false, fmt.Errorf("%w: terminal result has ambiguous claim material", ErrDeliveryTransition)
			}
			hasClaimToken = true
			continue
		}
		result[key] = value
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') {
		return nil, false, fmt.Errorf("%w: terminal result is not a JSON object", ErrDeliveryTransition)
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, false, fmt.Errorf("%w: terminal result contains trailing data", ErrDeliveryTransition)
	}
	return result, hasClaimToken, nil
}

func FindDelivery(st State, deliveryID string) (DeliveryInboxEntry, bool) {
	for _, entry := range st.DeliveryInbox {
		if entry.DeliveryID == deliveryID {
			return entry, true
		}
	}
	return DeliveryInboxEntry{}, false
}

func deliveryEntry(st *State, deliveryID string) (*DeliveryInboxEntry, error) {
	if st == nil || !boundedIdentity(deliveryID, 128) {
		return nil, ErrDeliveryInvalid
	}
	for i := range st.DeliveryInbox {
		if st.DeliveryInbox[i].DeliveryID == deliveryID {
			return &st.DeliveryInbox[i], nil
		}
	}
	return nil, ErrDeliveryNotFound
}

func boundedIdentity(value string, max int) bool {
	return value != "" && utf8.ValidString(value) && !strings.ContainsRune(value, utf8.RuneError) && value == strings.TrimSpace(value) && len(value) <= max && !strings.ContainsFunc(value, unicode.IsControl)
}
