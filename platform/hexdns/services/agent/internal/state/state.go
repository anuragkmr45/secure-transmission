package state

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	ApplyPhaseApplying = "applying"

	AttemptStatusSucceeded = "succeeded"
	AttemptStatusFailed    = "failed"
	AttemptStatusDryRun    = "dry_run"
	AttemptStatusRecovered = "recovered"

	ReconcileStatusNoDesiredState                    = "no_desired_state"
	ReconcileStatusManagerUnavailable                = "manager_unavailable"
	ReconcileStatusVerificationFailed                = "verification_failed"
	ReconcileStatusDeliveryRejected                  = "delivery_rejected"
	ReconcileStatusDeliveryAlreadyTerminal           = "delivery_already_terminal"
	ReconcileStatusDiskStateFailed                   = "disk_state_failed"
	ReconcileStatusNoopEmpty                         = "noop_empty"
	ReconcileStatusNoopActive                        = "noop_active"
	ReconcileStatusSkipProcessed                     = "skip_processed"
	ReconcileStatusRecoverComplete                   = "recover_complete"
	ReconcileStatusBlockUncertain                    = "block_uncertain"
	ReconcileStatusNoopActivationObservationFailed   = "noop_activation_observation_failed"
	ReconcileStatusRecoveryActivationObservationFail = "recovery_activation_observation_failed"
	ReconcileStatusRenderFailed                      = "render_failed"
	ReconcileStatusValidationFailed                  = "validation_failed"
	ReconcileStatusProcessing                        = "processing"
	ReconcileStatusApplying                          = ApplyPhaseApplying
	ReconcileStatusSucceeded                         = "succeeded"
	ReconcileStatusDryRun                            = "dry_run"
	ReconcileStatusFailed                            = "failed"

	MaxStateFileBytes = int64(MaxDeliveryInboxEntries*MaxDeliveryResultBytes + 4*1024*1024)
)

type State struct {
	NodeID                         string                                `json:"nodeId"`
	NodeCredential                 string                                `json:"nodeCredential"`
	CredentialPrefix               string                                `json:"credentialPrefix"`
	CredentialExpiresAt            string                                `json:"credentialExpiresAt,omitempty"`
	ActiveConfigVersion            string                                `json:"activeConfigVersion"`
	LastKnownGoodVersion           string                                `json:"lastKnownGoodVersion"`
	CertFingerprint                string                                `json:"certFingerprint,omitempty"`
	CertExpiresAt                  string                                `json:"certExpiresAt,omitempty"`
	PendingConfigVersion           string                                `json:"pendingConfigVersion,omitempty"`
	PendingApplyPhase              string                                `json:"pendingApplyPhase,omitempty"`
	LastAttemptedConfigVersion     string                                `json:"lastAttemptedConfigVersion,omitempty"`
	LastAttemptStatus              string                                `json:"lastAttemptStatus,omitempty"`
	PendingApplyResultJSON         string                                `json:"pendingApplyResult,omitempty"`
	PendingResolverCacheResultJSON string                                `json:"pendingResolverCacheResult,omitempty"`
	HighestSeenGeneration          int64                                 `json:"highestSeenGeneration,omitempty"`
	DeliveryInboxPrunedEntries     int64                                 `json:"deliveryInboxPrunedEntries,omitempty"`
	DeliveryInboxPrunedDigest      string                                `json:"deliveryInboxPrunedDigest,omitempty"`
	DeliveryInboxLastPrunedAt      string                                `json:"deliveryInboxLastPrunedAt,omitempty"`
	DeliveryInbox                  []DeliveryInboxEntry                  `json:"deliveryInbox,omitempty"`
	ZoneDeliveryFenceHighWater     map[string]ZoneDeliveryFenceHighWater `json:"zoneDeliveryFenceHighWater,omitempty"`
	LastReconcileAt                string                                `json:"lastReconcileAt,omitempty"`
	LastReconcileStatus            string                                `json:"lastReconcileStatus,omitempty"`
}

func Path(stateDir string) string {
	return filepath.Join(stateDir, "state.json")
}

func Load(stateDir string) (State, error) {
	if err := validateStateDir(stateDir); err != nil {
		return State{}, err
	}
	path := Path(stateDir)
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return State{}, nil
	}
	if err != nil {
		return State{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return State{}, fmt.Errorf("state path must be a regular non-symlink file")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return State{}, fmt.Errorf("state path must not be group/world accessible")
	}
	if !ownedByCurrentUser(info) {
		return State{}, fmt.Errorf("state path must be owned by the agent user")
	}
	if info.Size() > MaxStateFileBytes {
		return State{}, fmt.Errorf("state file exceeds retained size limit")
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return State{}, nil
	}
	if err != nil {
		return State{}, err
	}
	if int64(len(data)) > MaxStateFileBytes {
		return State{}, fmt.Errorf("state file exceeds retained size limit")
	}
	if err := rejectDuplicateStateFields(data); err != nil {
		return State{}, err
	}
	var st State
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&st); err != nil {
		return State{}, err
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			err = fmt.Errorf("state file contains trailing data")
		}
		return State{}, err
	}
	if err := ValidateReconcileMetadata(st); err != nil {
		return State{}, err
	}
	if err := ValidateDeliveryInbox(st); err != nil {
		return State{}, err
	}
	return st, nil
}

func rejectDuplicateStateFields(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := rejectDuplicateStateValue(decoder); err != nil {
		return fmt.Errorf("state file contains duplicate or invalid JSON fields: %w", err)
	}
	return nil
}

func rejectDuplicateStateValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]struct{}{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return fmt.Errorf("state object key is invalid")
			}
			canonicalKey := strings.ToLower(key)
			if _, exists := seen[canonicalKey]; exists {
				return fmt.Errorf("duplicate field %q", key)
			}
			seen[canonicalKey] = struct{}{}
			if err := rejectDuplicateStateValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return fmt.Errorf("state object is invalid")
		}
	case '[':
		for decoder.More() {
			if err := rejectDuplicateStateValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return fmt.Errorf("state array is invalid")
		}
	default:
		return fmt.Errorf("state JSON is invalid")
	}
	return nil
}

func Save(stateDir string, st State) error {
	if err := ValidateReconcileMetadata(st); err != nil {
		return err
	}
	if err := ValidateDeliveryInbox(st); err != nil {
		return err
	}
	if err := validateStateDir(stateDir); err != nil {
		return err
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	if err := validateStateDir(stateDir); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(stateDir, ".state-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary state: %w", err)
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("set temporary state permissions: %w", err)
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write temporary state: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync temporary state: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close temporary state: %w", err)
	}
	if err := os.Rename(temporaryPath, Path(stateDir)); err != nil {
		return fmt.Errorf("replace state: %w", err)
	}
	directory, err := os.Open(stateDir)
	if err != nil {
		return fmt.Errorf("open state directory for sync: %w", err)
	}
	defer directory.Close()
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("sync state directory: %w", err)
	}
	return nil
}

func ValidateReconcileMetadata(st State) error {
	if len(st.PendingResolverCacheResultJSON) > MaxDeliveryResultBytes {
		return fmt.Errorf("pending resolver cache result exceeds size limit")
	}
	if st.PendingApplyPhase != "" {
		if st.PendingApplyPhase != ApplyPhaseApplying {
			return fmt.Errorf("pending apply phase is invalid")
		}
		if st.PendingConfigVersion == "" {
			return fmt.Errorf("pending apply phase requires a pending config version")
		}
	}
	if st.PendingConfigVersion != "" && st.PendingApplyPhase == "" {
		return fmt.Errorf("pending config version requires a pending apply phase")
	}
	if st.LastAttemptStatus != "" && !validAttemptStatus(st.LastAttemptStatus) {
		return fmt.Errorf("last attempt status is invalid")
	}
	if st.LastAttemptStatus != "" && st.LastAttemptedConfigVersion == "" {
		return fmt.Errorf("last attempt status requires a last attempted config version")
	}
	if (st.CertFingerprint == "") != (st.CertExpiresAt == "") {
		return fmt.Errorf("certificate fingerprint and expiry must be recorded together")
	}
	if st.CertFingerprint != "" && !validCertificateFingerprint(st.CertFingerprint) {
		return fmt.Errorf("certificate fingerprint is invalid")
	}
	if st.CertExpiresAt != "" && !validStateTimestamp(st.CertExpiresAt) {
		return fmt.Errorf("certificate expiry timestamp is invalid")
	}
	if st.CredentialExpiresAt != "" && !validStateTimestamp(st.CredentialExpiresAt) {
		return fmt.Errorf("credential expiry timestamp is invalid")
	}
	if (st.LastReconcileStatus == "") != (st.LastReconcileAt == "") {
		return fmt.Errorf("last reconcile status and timestamp must be recorded together")
	}
	if st.LastReconcileStatus != "" && !validReconcileStatus(st.LastReconcileStatus) {
		return fmt.Errorf("last reconcile status is invalid")
	}
	if st.LastReconcileAt != "" && !validStateTimestamp(st.LastReconcileAt) {
		return fmt.Errorf("last reconcile timestamp is invalid")
	}
	return nil
}

func validAttemptStatus(status string) bool {
	return status == AttemptStatusSucceeded ||
		status == AttemptStatusFailed ||
		status == AttemptStatusDryRun ||
		status == AttemptStatusRecovered
}

func validCertificateFingerprint(value string) bool {
	if len(value) != 64 || value != strings.ToUpper(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func validReconcileStatus(status string) bool {
	switch status {
	case ReconcileStatusNoDesiredState,
		ReconcileStatusManagerUnavailable,
		ReconcileStatusVerificationFailed,
		ReconcileStatusDeliveryRejected,
		ReconcileStatusDeliveryAlreadyTerminal,
		ReconcileStatusDiskStateFailed,
		ReconcileStatusNoopEmpty,
		ReconcileStatusNoopActive,
		ReconcileStatusSkipProcessed,
		ReconcileStatusRecoverComplete,
		ReconcileStatusBlockUncertain,
		ReconcileStatusNoopActivationObservationFailed,
		ReconcileStatusRecoveryActivationObservationFail,
		ReconcileStatusRenderFailed,
		ReconcileStatusValidationFailed,
		ReconcileStatusProcessing,
		ReconcileStatusApplying,
		ReconcileStatusSucceeded,
		ReconcileStatusDryRun,
		ReconcileStatusFailed:
		return true
	default:
		return false
	}
}

func validStateTimestamp(value string) bool {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	return err == nil && !parsed.IsZero() && parsed.UTC().Format(time.RFC3339Nano) == value
}

func validateStateDir(stateDir string) error {
	raw := stateDir
	stateDir = strings.TrimSpace(stateDir)
	if stateDir == "" || raw != stateDir || !filepath.IsAbs(stateDir) {
		return fmt.Errorf("state directory must be an absolute trimmed path")
	}
	clean := filepath.Clean(stateDir)
	if clean != stateDir || filepath.Base(clean) == "." {
		return fmt.Errorf("state directory must be a canonical path")
	}
	if clean == string(filepath.Separator) {
		return fmt.Errorf("state directory must not be filesystem root")
	}
	for current := clean; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("inspect state directory: %w", err)
		}
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("state directory must not contain symlink path components")
			}
			if !info.IsDir() {
				return fmt.Errorf("state directory must be a regular non-symlink directory")
			}
			if current == clean && info.Mode().Perm()&0o022 != 0 {
				return fmt.Errorf("state directory must not be group/world writable")
			}
			if current == clean && !ownedByCurrentUser(info) {
				return fmt.Errorf("state directory must be owned by the agent user")
			}
			if current != clean && info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0 {
				return fmt.Errorf("state directory ancestors must not be group/world writable unless sticky")
			}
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
