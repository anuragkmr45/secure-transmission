package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"

	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/secrets"
)

const (
	ManifestVersion        = "hexdns.backup/v1"
	SupportManifestVersion = "hexdns.support/v1"
	OfflineManifestVersion = "hexdns.offline/v1"

	// MaxManifestArtifactSizeBytes is a conservative read/restore metadata ceiling
	// for a single retained manifest artifact entry.
	MaxManifestArtifactSizeBytes int64 = 1 << 50

	restoreZoneDesiredStatesPath  = "manager/zone-desired-states.json"
	restoreNodeDesiredStatesPath  = "manager/node-desired-states.json"
	restoreAgentJournalPolicyPath = "metadata/agent-journal-backup-policy.json"
	restorePostRestorePolicyPath  = "metadata/post-restore-reconciliation-policy.json"
	restoreSigningKeyMetadataPath = "metadata/signing-key-metadata.json"
	restoreAuditEventsPath        = "manager/audit-events.json"
	restoreTSIGKeysPath           = "manager/tsig-keys.json"
	restoreDNSSECStatusPath       = "manager/dnssec-status.json"
	restoreDNSSECKeysPath         = "manager/dnssec-keys.json"
	restoreDNSSECTrustAnchorsPath = "manager/dnssec-trust-anchors.json"
)

var restoreRecoveryMetadataArtifactPaths = []string{
	restoreZoneDesiredStatesPath,
	restoreNodeDesiredStatesPath,
	restoreAuditEventsPath,
	restoreTSIGKeysPath,
	restoreDNSSECStatusPath,
	restoreDNSSECKeysPath,
	restoreDNSSECTrustAnchorsPath,
	restoreSigningKeyMetadataPath,
	restoreAgentJournalPolicyPath,
	restorePostRestorePolicyPath,
}

type restoreRequiredArtifactKind struct {
	path string
	kind string
}

var restoreReplaySafetyArtifactKinds = []restoreRequiredArtifactKind{
	{path: restoreZoneDesiredStatesPath, kind: "restore-safety-state"},
	{path: restoreNodeDesiredStatesPath, kind: "restore-safety-state"},
}

var restoreRecoveryMetadataArtifactKinds = []restoreRequiredArtifactKind{
	{path: restoreAuditEventsPath, kind: "audit-state"},
	{path: restoreTSIGKeysPath, kind: "tsig-state"},
	{path: restoreDNSSECStatusPath, kind: "dnssec-state"},
	{path: restoreDNSSECKeysPath, kind: "dnssec-state"},
	{path: restoreDNSSECTrustAnchorsPath, kind: "dnssec-state"},
	{path: restoreSigningKeyMetadataPath, kind: "signing-key-metadata"},
	{path: restoreAgentJournalPolicyPath, kind: "agent-journal-policy"},
	{path: restorePostRestorePolicyPath, kind: "post-restore-reconciliation-policy"},
}

var requiredAgentJournalArtifacts = []string{
	"durable inbox",
	"local journal",
	"durable fence state",
	"last-known-good state",
	"enrolled node identity",
}

var requiredPostRestoreControls = []string{
	"assign recovery epoch",
	"reconcile Manager database with PowerDNS state",
	"verify independent authoritative observations",
	"reject stale writers",
	"advance forward recovery generation",
}

var destructiveRestoreBlockers = []string{
	"physical-database-restore",
	"postgresql-wal-pitr",
	"isolated-restore-target",
	"destructive-database-replacement",
	"controlled-service-restart",
}

var requiredDestructiveRestoreProofs = []string{
	"successful-restore-rehearsal",
	"verified-pre-restore-backup",
	"assigned-recovery-epoch",
	"post-restore-manager-powerdns-reconciliation",
	"independent-authoritative-observation",
	"stale-writer-rejection",
	"forward-recovery-generation",
}

func DestructiveRestoreBlockers() []string {
	return cloneStringSlice(destructiveRestoreBlockers)
}

func RequiredDestructiveRestoreProofs() []string {
	return cloneStringSlice(requiredDestructiveRestoreProofs)
}

func RequiredPostRestoreControls() []string {
	return cloneStringSlice(requiredPostRestoreControls)
}

func cloneStringSlice(values []string) []string {
	out := make([]string, len(values))
	copy(out, values)
	return out
}

type Entry struct {
	Name string
	Body []byte
	Kind string
}

type ArchiveResult struct {
	ArchivePath    string
	ManifestPath   string
	SizeBytes      int64
	ChecksumSHA256 string
	Artifacts      []models.BackupArtifact
}

type RestoreSafetyZoneSnapshot struct {
	ZoneID          string `json:"zoneId"`
	ZoneName        string `json:"zoneName"`
	ZoneGeneration  int64  `json:"zoneGeneration"`
	DesiredZoneHash string `json:"desiredZoneHash"`
	Managed         bool   `json:"managed"`
}

type RestoreSafetyNodeSnapshot struct {
	NodeID             string                                 `json:"nodeId"`
	Generation         int64                                  `json:"generation"`
	ZoneDeliveryFences []models.DesiredStateZoneDeliveryFence `json:"zoneDeliveryFences,omitempty"`
}

func WriteArchive(dir string, baseName string, entries []Entry, manifest any) (ArchiveResult, error) {
	if strings.TrimSpace(dir) == "" {
		return ArchiveResult{}, errors.New("archive directory is required")
	}
	baseName = cleanArchiveBaseName(baseName)
	if baseName == "" {
		return ArchiveResult{}, errors.New("invalid archive base name")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return ArchiveResult{}, err
	}
	seenNames := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		name := cleanArchiveName(entry.Name)
		if name == "" {
			return ArchiveResult{}, fmt.Errorf("invalid archive entry name %q", entry.Name)
		}
		if _, exists := seenNames[name]; exists {
			return ArchiveResult{}, fmt.Errorf("duplicate archive entry name %q", name)
		}
		seenNames[name] = struct{}{}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	archivePath := filepath.Join(dir, baseName+".tar.gz")
	archiveFile, err := os.OpenFile(archivePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return ArchiveResult{}, err
	}
	gzipWriter := gzip.NewWriter(archiveFile)
	tarWriter := tar.NewWriter(gzipWriter)
	artifacts := make([]models.BackupArtifact, 0, len(entries))
	for _, entry := range entries {
		name := cleanArchiveName(entry.Name)
		if name == "" {
			_ = archiveFile.Close()
			return ArchiveResult{}, fmt.Errorf("invalid archive entry name %q", entry.Name)
		}
		if err := tarWriter.WriteHeader(&tar.Header{
			Name:    name,
			Mode:    0o600,
			Size:    int64(len(entry.Body)),
			ModTime: time.Now().UTC(),
		}); err != nil {
			_ = archiveFile.Close()
			return ArchiveResult{}, err
		}
		if _, err := tarWriter.Write(entry.Body); err != nil {
			_ = archiveFile.Close()
			return ArchiveResult{}, err
		}
		sum := sha256.Sum256(entry.Body)
		artifacts = append(artifacts, models.BackupArtifact{
			Name:           name,
			Path:           name,
			Kind:           entry.Kind,
			SizeBytes:      int64(len(entry.Body)),
			ChecksumSHA256: hex.EncodeToString(sum[:]),
		})
	}
	if err := tarWriter.Close(); err != nil {
		_ = archiveFile.Close()
		return ArchiveResult{}, err
	}
	if err := gzipWriter.Close(); err != nil {
		_ = archiveFile.Close()
		return ArchiveResult{}, err
	}
	if err := archiveFile.Close(); err != nil {
		return ArchiveResult{}, err
	}
	checksum, size, err := FileChecksum(archivePath)
	if err != nil {
		return ArchiveResult{}, err
	}
	manifestPath := filepath.Join(dir, baseName+".manifest.json")
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return ArchiveResult{}, err
	}
	if err := os.WriteFile(manifestPath, manifestBytes, 0o600); err != nil {
		return ArchiveResult{}, err
	}
	return ArchiveResult{
		ArchivePath:    archivePath,
		ManifestPath:   manifestPath,
		SizeBytes:      size,
		ChecksumSHA256: checksum,
		Artifacts:      artifacts,
	}, nil
}

func FileChecksum(path string) (string, int64, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer file.Close()
	hash := sha256.New()
	size, err := io.Copy(hash, file)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(hash.Sum(nil)), size, nil
}

func VerifyArchive(path string, expectedChecksum string) models.BackupVerificationResult {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	checksum, _, err := FileChecksum(path)
	if err != nil {
		return models.BackupVerificationResult{Status: "failed", ChecksumValid: false, ManifestValid: false, Warnings: []string{err.Error()}, VerifiedAt: now}
	}
	valid := strings.EqualFold(checksum, expectedChecksum)
	status := "verified"
	if !valid {
		status = "failed"
	}
	return models.BackupVerificationResult{
		Status:        status,
		ChecksumValid: valid,
		ManifestValid: expectedChecksum != "",
		VerifiedAt:    now,
	}
}

func RehearseRestoreArchive(archivePath string, expectedChecksum string, manifest models.BackupManifest, decryptionManagers ...*secrets.Manager) models.RestoreResult {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	result := models.RestoreResult{
		Status:        "succeeded",
		Message:       "restore rehearsal verified backup archive checksum and manifest artifacts; database replacement remains blocked",
		Rehearsal:     true,
		ArtifactCount: len(manifest.Artifacts),
		CompletedAt:   now,
	}
	addWarning := func(format string, args ...any) {
		result.Warnings = append(result.Warnings, fmt.Sprintf(format, args...))
	}
	fail := func(message string) models.RestoreResult {
		result.Status = "failed"
		result.Message = message
		return result
	}
	if strings.TrimSpace(archivePath) == "" {
		return fail("backup archive path is missing")
	}
	if manifest.ManifestVersion != ManifestVersion {
		return fail("backup manifest version is unsupported")
	}
	if identityWarnings := restoreManifestIdentityWarnings(manifest); len(identityWarnings) > 0 {
		result.Warnings = append(result.Warnings, identityWarnings...)
		return fail("backup manifest identity is invalid; database replacement remains blocked")
	}
	encryptedArchive := strings.EqualFold(manifest.EncryptionStatus, "encrypted")
	checksum, _, err := FileChecksum(archivePath)
	if err != nil {
		addWarning("%s", err.Error())
		return fail("backup archive checksum verification failed")
	}
	if expectedChecksum == "" {
		addWarning("backup job checksum is missing")
		return fail("backup archive checksum verification failed")
	}
	if expectedChecksum != strings.TrimSpace(expectedChecksum) || !validSHA256Hex(expectedChecksum) {
		addWarning("backup job archive checksum is invalid")
		return fail("backup archive checksum verification failed")
	}
	result.ArchiveChecksumValid = strings.EqualFold(checksum, expectedChecksum)
	if !result.ArchiveChecksumValid {
		addWarning("archive checksum mismatch: got %s", checksum)
		return fail("backup archive checksum verification failed")
	}
	if manifest.ArchiveChecksumSHA256 != "" {
		if manifest.ArchiveChecksumSHA256 != strings.TrimSpace(manifest.ArchiveChecksumSHA256) || !validSHA256Hex(manifest.ArchiveChecksumSHA256) {
			addWarning("manifest archive checksum is invalid")
			return fail("backup manifest checksum metadata is invalid")
		}
		if !strings.EqualFold(checksum, manifest.ArchiveChecksumSHA256) {
			addWarning("manifest archive checksum mismatch: got %s", checksum)
			return fail("backup manifest checksum metadata does not match archive")
		}
	}
	archiveReader, closeReader, err := restoreArchiveReader(archivePath, encryptedArchive, firstDecryptionManager(decryptionManagers...))
	if err != nil {
		addWarning("%s", err.Error())
		return fail("backup archive could not be prepared for artifact verification")
	}
	defer closeReader()
	if encryptedArchive {
		result.Message = "encrypted restore rehearsal verified encrypted backup archive checksum, decrypted archive, and manifest artifacts; database replacement remains blocked"
	}
	expected := make(map[string]models.BackupArtifact, len(manifest.Artifacts))
	for _, artifact := range manifest.Artifacts {
		rawName := firstNonEmpty(artifact.Path, artifact.Name)
		name := cleanArchiveName(rawName)
		if name == "" || name != rawName {
			addWarning("manifest artifact has unsafe path %q", rawName)
			return fail("backup manifest artifact metadata is invalid")
		}
		if artifact.Path != "" && artifact.Name != "" && artifact.Path != artifact.Name {
			addWarning("manifest artifact %q has name/path mismatch", name)
			return fail("backup manifest artifact metadata is invalid")
		}
		if _, exists := expected[name]; exists {
			addWarning("manifest artifact %q is duplicated", name)
			return fail("backup manifest artifact metadata is invalid")
		}
		if artifact.ChecksumSHA256 == "" {
			addWarning("manifest artifact %q has no checksum", name)
			return fail("backup manifest artifact metadata is invalid")
		}
		if artifact.ChecksumSHA256 != strings.TrimSpace(artifact.ChecksumSHA256) || !validSHA256Hex(artifact.ChecksumSHA256) {
			addWarning("manifest artifact %q has invalid checksum", name)
			return fail("backup manifest artifact metadata is invalid")
		}
		if !validManifestArtifactSize(artifact.SizeBytes) {
			addWarning("manifest artifact %q has invalid size", name)
			return fail("backup manifest artifact metadata is invalid")
		}
		if artifact.Kind != "" && !validRestoreManifestText(artifact.Kind, 128) {
			addWarning("manifest artifact %q has invalid kind", name)
			return fail("backup manifest artifact metadata is invalid")
		}
		if warning := restoreManifestArtifactIdentityWarning(name, artifact); warning != "" {
			addWarning("%s", warning)
			return fail("backup manifest artifact metadata is invalid")
		}
		expected[name] = artifact
	}
	gzipReader, err := gzip.NewReader(archiveReader)
	if err != nil {
		addWarning("%s", err.Error())
		return fail("backup archive is not a readable tar.gz")
	}
	defer gzipReader.Close()
	tarReader := tar.NewReader(gzipReader)
	seen := make(map[string]struct{}, len(expected))
	replaySafety := &models.RestoreReplaySafetyPreflight{Status: "blocked"}
	recoveryMetadata := &models.RestoreRecoveryMetadataPreflight{
		Status:                                "blocked",
		RequiredRecoveryMetadataArtifactCount: len(restoreRecoveryMetadataArtifactKinds),
	}
	var recoveryMetadataWarnings []string
	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			addWarning("%s", err.Error())
			return fail("backup archive tar stream is invalid")
		}
		name := cleanArchiveName(header.Name)
		if name == "" || name != header.Name {
			addWarning("archive entry has unsafe path %q", header.Name)
			return fail("backup archive contains unsafe artifact path")
		}
		if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA {
			addWarning("archive entry %q is not a regular file", name)
			return fail("backup archive contains unsupported artifact type")
		}
		artifact, ok := expected[name]
		if !ok {
			addWarning("archive contains unexpected artifact %q", name)
			return fail("backup archive does not match manifest")
		}
		if _, exists := seen[name]; exists {
			addWarning("archive contains duplicate artifact %q", name)
			return fail("backup archive does not match manifest")
		}
		hash := sha256.New()
		var artifactBody bytes.Buffer
		writer := io.Writer(hash)
		if restoreReplaySafetyArtifact(name) || restoreRecoveryMetadataArtifact(name) {
			writer = io.MultiWriter(hash, &artifactBody)
		}
		size, err := io.Copy(writer, tarReader)
		if err != nil {
			addWarning("%s", err.Error())
			return fail("backup archive artifact could not be read")
		}
		if artifact.SizeBytes >= 0 && size != artifact.SizeBytes {
			addWarning("artifact %q size mismatch: got %d want %d", name, size, artifact.SizeBytes)
			return fail("backup archive artifact does not match manifest")
		}
		actualChecksum := hex.EncodeToString(hash.Sum(nil))
		if !strings.EqualFold(actualChecksum, artifact.ChecksumSHA256) {
			addWarning("artifact %q checksum mismatch", name)
			return fail("backup archive artifact does not match manifest")
		}
		if restoreReplaySafetyArtifact(name) {
			inspectRestoreReplaySafetyArtifact(replaySafety, name, artifactBody.Bytes())
		}
		if restoreRecoveryMetadataArtifact(name) {
			markRestoreRecoveryMetadataArtifactPresent(recoveryMetadata, name)
			warnings := inspectRestoreRecoveryMetadataArtifact(name, artifactBody.Bytes())
			if len(warnings) == 0 {
				markRestoreRecoveryMetadataArtifactVerified(recoveryMetadata, name)
			} else {
				recoveryMetadata.Warnings = append(recoveryMetadata.Warnings, warnings...)
			}
			recoveryMetadataWarnings = append(recoveryMetadataWarnings, warnings...)
		}
		seen[name] = struct{}{}
		result.VerifiedArtifacts++
	}
	for name := range expected {
		if _, ok := seen[name]; !ok {
			addWarning("manifest artifact %q is missing from archive", name)
			return fail("backup archive is missing manifest artifacts")
		}
	}
	if encryptedArchive {
		result.DecryptedArchiveValid = true
	}
	finalizeRestoreReplaySafetyPreflight(replaySafety)
	finalizeRestoreRecoveryMetadataPreflight(recoveryMetadata)
	result.ReplaySafetyPreflight = replaySafety
	result.RecoveryMetadataPreflight = recoveryMetadata
	for _, warning := range replaySafety.Warnings {
		addWarning("restore replay-safety preflight: %s", warning)
	}
	for _, warning := range recoveryMetadataWarnings {
		addWarning("restore recovery metadata preflight: %s", warning)
	}
	if restoreReplaySafetyPreflightHasInvalidPresentArtifact(replaySafety) {
		return fail("restore rehearsal blocked replay-safety metadata; database replacement remains blocked")
	}
	if len(recoveryMetadataWarnings) > 0 {
		return fail("restore rehearsal blocked recovery metadata; database replacement remains blocked")
	}
	return result
}

func markRestoreRecoveryMetadataArtifactPresent(preflight *models.RestoreRecoveryMetadataPreflight, name string) {
	switch name {
	case restoreAuditEventsPath:
		preflight.AuditArtifactPresent = true
	case restoreTSIGKeysPath:
		preflight.TSIGKeysArtifactPresent = true
	case restoreDNSSECStatusPath:
		preflight.DNSSECStatusArtifactPresent = true
	case restoreDNSSECKeysPath:
		preflight.DNSSECKeysArtifactPresent = true
	case restoreDNSSECTrustAnchorsPath:
		preflight.DNSSECTrustAnchorsArtifactPresent = true
	case restoreSigningKeyMetadataPath:
		preflight.SigningKeyMetadataArtifactPresent = true
	case restoreAgentJournalPolicyPath:
		preflight.AgentJournalPolicyArtifactPresent = true
	case restorePostRestorePolicyPath:
		preflight.PostRestoreReconciliationPolicyPresent = true
	}
}

func markRestoreRecoveryMetadataArtifactVerified(preflight *models.RestoreRecoveryMetadataPreflight, name string) {
	preflight.VerifiedRecoveryMetadataArtifactCount++
	if name == restorePostRestorePolicyPath {
		preflight.RequiredPostRestoreControlsVerified = true
		preflight.DestructiveRestoreBlockersVerified = true
		preflight.RequiredDestructiveRestoreProofsVerified = true
	}
}

func finalizeRestoreRecoveryMetadataPreflight(preflight *models.RestoreRecoveryMetadataPreflight) {
	missing := []string{}
	if !preflight.AuditArtifactPresent {
		missing = append(missing, restoreAuditEventsPath)
	}
	if !preflight.TSIGKeysArtifactPresent {
		missing = append(missing, restoreTSIGKeysPath)
	}
	if !preflight.DNSSECStatusArtifactPresent {
		missing = append(missing, restoreDNSSECStatusPath)
	}
	if !preflight.DNSSECKeysArtifactPresent {
		missing = append(missing, restoreDNSSECKeysPath)
	}
	if !preflight.DNSSECTrustAnchorsArtifactPresent {
		missing = append(missing, restoreDNSSECTrustAnchorsPath)
	}
	if !preflight.SigningKeyMetadataArtifactPresent {
		missing = append(missing, restoreSigningKeyMetadataPath)
	}
	if !preflight.AgentJournalPolicyArtifactPresent {
		missing = append(missing, restoreAgentJournalPolicyPath)
	}
	if !preflight.PostRestoreReconciliationPolicyPresent {
		missing = append(missing, restorePostRestorePolicyPath)
	}
	for _, name := range missing {
		preflight.Warnings = append(preflight.Warnings, name+" is missing")
	}
	preflight.RequiredMetadataPresent = len(missing) == 0 &&
		preflight.VerifiedRecoveryMetadataArtifactCount == preflight.RequiredRecoveryMetadataArtifactCount &&
		preflight.RequiredPostRestoreControlsVerified &&
		preflight.DestructiveRestoreBlockersVerified &&
		preflight.RequiredDestructiveRestoreProofsVerified &&
		len(preflight.Warnings) == 0
	if preflight.RequiredMetadataPresent {
		preflight.Status = "passed"
	} else {
		preflight.Status = "blocked"
	}
}

func restoreReplaySafetyPreflightHasInvalidPresentArtifact(preflight *models.RestoreReplaySafetyPreflight) bool {
	if preflight == nil {
		return false
	}
	for _, warning := range preflight.Warnings {
		if strings.Contains(warning, "not valid JSON") {
			return true
		}
	}
	hasHighWaterMetadata := preflight.ZoneDesiredStateGenerationCount > 0 ||
		preflight.NodeDesiredStateGenerationCount > 0 ||
		preflight.ZoneDeliveryFenceCount > 0 ||
		preflight.MaxZoneGeneration > 0 ||
		preflight.MaxNodeDesiredGeneration > 0 ||
		preflight.MaxZoneEpoch > 0 ||
		preflight.MaxRecoveryEpoch > 0 ||
		preflight.MaxFencingToken > 0
	return hasHighWaterMetadata && !preflight.RequiredMetadataPresent
}

func restoreReplaySafetyArtifact(name string) bool {
	return name == restoreZoneDesiredStatesPath || name == restoreNodeDesiredStatesPath
}

func restoreRecoveryMetadataArtifact(name string) bool {
	switch name {
	case restoreAuditEventsPath,
		restoreTSIGKeysPath,
		restoreDNSSECStatusPath,
		restoreDNSSECKeysPath,
		restoreDNSSECTrustAnchorsPath,
		restoreSigningKeyMetadataPath,
		restoreAgentJournalPolicyPath,
		restorePostRestorePolicyPath:
		return true
	default:
		return false
	}
}

func inspectRestoreRecoveryMetadataArtifact(name string, body []byte) []string {
	if duplicateKey := duplicateJSONKeyPath(body); duplicateKey != "" {
		return []string{fmt.Sprintf("%s contains duplicate JSON key %s", name, duplicateKey)}
	}
	var decoded any
	if err := json.Unmarshal(body, &decoded); err != nil {
		return []string{name + " is not valid JSON: " + err.Error()}
	}
	if warning := restoreRecoveryMetadataShapeWarning(name, decoded); warning != "" {
		return []string{warning}
	}
	if name == restoreTSIGKeysPath {
		return inspectRestoreTSIGMetadata(decoded)
	}
	if name == restoreAuditEventsPath {
		return inspectRestoreAuditMetadata(decoded)
	}
	if name == restoreSigningKeyMetadataPath {
		return inspectRestoreSigningKeyMetadata(decoded)
	}
	if name == restoreDNSSECStatusPath || name == restoreDNSSECKeysPath || name == restoreDNSSECTrustAnchorsPath {
		return inspectRestoreDNSSECPublicMetadata(name, decoded)
	}
	if restoreObjectArrayMetadataArtifact(name) {
		return inspectRestoreObjectArrayMetadata(name, decoded)
	}
	if name == restorePostRestorePolicyPath {
		return inspectRestorePostRestorePolicy(decoded)
	}
	if name != restoreAgentJournalPolicyPath {
		return nil
	}
	policy, ok := decoded.(map[string]any)
	if !ok {
		return []string{restoreAgentJournalPolicyPath + " must be a JSON object"}
	}
	warnings := []string{}
	if value, ok := policy["managerBackupContainsAgentJournal"].(bool); !ok || value {
		warnings = append(warnings, restoreAgentJournalPolicyPath+" must state managerBackupContainsAgentJournal=false")
	}
	if strings.TrimSpace(stringFromJSON(policy["policy"])) == "" {
		warnings = append(warnings, restoreAgentJournalPolicyPath+" must describe the node-local Agent journal backup policy")
	}
	required, ok := stringSliceFromJSON(policy["requiredNodeLocalArtifacts"])
	if !ok {
		warnings = append(warnings, restoreAgentJournalPolicyPath+" must list requiredNodeLocalArtifacts")
		return warnings
	}
	warnings = append(warnings, restorePolicyListTextWarnings(restoreAgentJournalPolicyPath, "requiredNodeLocalArtifacts", required)...)
	warnings = append(warnings, restorePolicyExactListWarnings(restoreAgentJournalPolicyPath, "requiredNodeLocalArtifacts", required, requiredAgentJournalArtifacts)...)
	return warnings
}

func inspectRestorePostRestorePolicy(decoded any) []string {
	policy, ok := decoded.(map[string]any)
	if !ok {
		return []string{restorePostRestorePolicyPath + " must be a JSON object"}
	}
	warnings := []string{}
	for _, required := range []string{
		"databaseReplacementBlocked",
		"recoveryEpochAssignmentRequired",
		"postRestoreReconciliationRequired",
		"authoritativeObservationRequired",
		"staleWriterRejectionRequired",
		"forwardRecoveryGenerationRequired",
	} {
		if value, ok := policy[required].(bool); !ok || !value {
			warnings = append(warnings, restorePostRestorePolicyPath+" must state "+required+"=true")
		}
	}
	if strings.TrimSpace(stringFromJSON(policy["policy"])) == "" {
		warnings = append(warnings, restorePostRestorePolicyPath+" must describe the post-restore reconciliation policy")
	}
	controls, ok := stringSliceFromJSON(policy["requiredPostRestoreControls"])
	if !ok {
		warnings = append(warnings, restorePostRestorePolicyPath+" must list requiredPostRestoreControls")
		return warnings
	}
	warnings = append(warnings, restorePolicyListTextWarnings(restorePostRestorePolicyPath, "requiredPostRestoreControls", controls)...)
	warnings = append(warnings, restorePolicyExactListWarnings(restorePostRestorePolicyPath, "requiredPostRestoreControls", controls, requiredPostRestoreControls)...)
	blockers, ok := stringSliceFromJSON(policy["destructiveRestoreBlockers"])
	if !ok {
		warnings = append(warnings, restorePostRestorePolicyPath+" must list destructiveRestoreBlockers")
	} else {
		warnings = append(warnings, restorePolicyListTextWarnings(restorePostRestorePolicyPath, "destructiveRestoreBlockers", blockers)...)
		warnings = append(warnings, restorePolicyExactListWarnings(restorePostRestorePolicyPath, "destructiveRestoreBlockers", blockers, destructiveRestoreBlockers)...)
	}
	proofs, ok := stringSliceFromJSON(policy["requiredDestructiveRestoreProofs"])
	if !ok {
		warnings = append(warnings, restorePostRestorePolicyPath+" must list requiredDestructiveRestoreProofs")
	} else {
		warnings = append(warnings, restorePolicyListTextWarnings(restorePostRestorePolicyPath, "requiredDestructiveRestoreProofs", proofs)...)
		warnings = append(warnings, restorePolicyExactListWarnings(restorePostRestorePolicyPath, "requiredDestructiveRestoreProofs", proofs, requiredDestructiveRestoreProofs)...)
	}
	return warnings
}

func inspectRestoreTSIGMetadata(decoded any) []string {
	keys, ok := decoded.([]any)
	if !ok {
		return []string{restoreTSIGKeysPath + " must be a JSON array"}
	}
	warnings := []string{}
	for index, item := range keys {
		key, ok := item.(map[string]any)
		if !ok {
			warnings = append(warnings, fmt.Sprintf("%s entry %d must be a JSON object", restoreTSIGKeysPath, index))
			continue
		}
		if value, exists := key["secret"]; exists && !redactedJSONValue(value) {
			warnings = append(warnings, fmt.Sprintf("%s entry %d contains unredacted secret", restoreTSIGKeysPath, index))
		}
		if value, exists := key["secretPreview"]; exists && !redactedJSONValue(value) {
			warnings = append(warnings, fmt.Sprintf("%s entry %d contains unredacted secretPreview", restoreTSIGKeysPath, index))
		}
		if value, exists := key["secretRedacted"]; exists && !redactedJSONValue(value) && value != true {
			warnings = append(warnings, fmt.Sprintf("%s entry %d contains invalid secretRedacted marker", restoreTSIGKeysPath, index))
		}
	}
	return warnings
}

func inspectRestoreAuditMetadata(decoded any) []string {
	warnings := inspectRestoreObjectArrayMetadata(restoreAuditEventsPath, decoded)
	items, ok := decoded.([]any)
	if !ok {
		return warnings
	}
	for index, item := range items {
		entry, ok := item.(map[string]any)
		if !ok {
			continue
		}
		warnings = append(warnings, inspectRestoreAuditPublicValue(index, "", entry)...)
	}
	return warnings
}

func inspectRestoreAuditPublicValue(index int, path string, value any) []string {
	warnings := []string{}
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			childPath := key
			if path != "" {
				childPath = path + "." + key
			}
			if auditSensitiveMetadataField(key) {
				if !redactedJSONValue(child) {
					warnings = append(warnings, fmt.Sprintf("%s entry %d contains unredacted audit metadata field %s", restoreAuditEventsPath, index, childPath))
				}
				continue
			}
			warnings = append(warnings, inspectRestoreAuditPublicValue(index, childPath, child)...)
		}
	case []any:
		for childIndex, child := range typed {
			childPath := fmt.Sprintf("%s[%d]", path, childIndex)
			warnings = append(warnings, inspectRestoreAuditPublicValue(index, childPath, child)...)
		}
	case string:
		if looksSensitive(typed) {
			if path == "" {
				path = "<value>"
			}
			warnings = append(warnings, fmt.Sprintf("%s entry %d contains sensitive audit metadata value at %s", restoreAuditEventsPath, index, path))
		}
	}
	return warnings
}

func auditSensitiveMetadataField(key string) bool {
	normalized := strings.NewReplacer("_", "", "-", "", ".", "").Replace(strings.ToLower(strings.TrimSpace(key)))
	switch normalized {
	case "password", "secret", "secretpreview", "token", "apitoken", "apikey", "credential", "credentials",
		"privatekey", "privatekeyfile", "privatekeypath", "nodecredential":
		return true
	default:
		return strings.Contains(normalized, "password") ||
			strings.Contains(normalized, "secret") ||
			strings.Contains(normalized, "token") ||
			strings.Contains(normalized, "apikey") ||
			strings.Contains(normalized, "credential") ||
			strings.Contains(normalized, "private")
	}
}

func restoreObjectArrayMetadataArtifact(name string) bool {
	switch name {
	case restoreAuditEventsPath,
		restoreDNSSECStatusPath,
		restoreDNSSECKeysPath,
		restoreDNSSECTrustAnchorsPath:
		return true
	default:
		return false
	}
}

func inspectRestoreObjectArrayMetadata(name string, decoded any) []string {
	items, ok := decoded.([]any)
	if !ok {
		return []string{name + " must be a JSON array"}
	}
	warnings := []string{}
	for index, item := range items {
		if _, ok := item.(map[string]any); !ok {
			warnings = append(warnings, fmt.Sprintf("%s entry %d must be a JSON object", name, index))
		}
	}
	return warnings
}

func inspectRestoreDNSSECPublicMetadata(name string, decoded any) []string {
	warnings := inspectRestoreObjectArrayMetadata(name, decoded)
	items, ok := decoded.([]any)
	if !ok {
		return warnings
	}
	for index, item := range items {
		entry, ok := item.(map[string]any)
		if !ok {
			continue
		}
		for _, warning := range inspectRestoreDNSSECPublicValue(name, index, "", entry) {
			warnings = append(warnings, warning)
		}
	}
	return warnings
}

func inspectRestoreDNSSECPublicValue(name string, index int, path string, value any) []string {
	warnings := []string{}
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			childPath := key
			if path != "" {
				childPath = path + "." + key
			}
			if dnssecPrivateMetadataField(key) {
				warnings = append(warnings, fmt.Sprintf("%s entry %d contains private DNSSEC metadata field %s", name, index, childPath))
				continue
			}
			warnings = append(warnings, inspectRestoreDNSSECPublicValue(name, index, childPath, child)...)
		}
	case []any:
		for childIndex, child := range typed {
			childPath := fmt.Sprintf("%s[%d]", path, childIndex)
			warnings = append(warnings, inspectRestoreDNSSECPublicValue(name, index, childPath, child)...)
		}
	case string:
		if looksSensitive(typed) {
			if path == "" {
				path = "<value>"
			}
			warnings = append(warnings, fmt.Sprintf("%s entry %d contains private DNSSEC metadata value at %s", name, index, path))
		}
	}
	return warnings
}

func dnssecPrivateMetadataField(key string) bool {
	normalized := strings.NewReplacer("_", "", "-", "", ".", "").Replace(strings.ToLower(strings.TrimSpace(key)))
	switch normalized {
	case "privatekey", "privatekeyid", "privatekeyfile", "privatekeypath", "privatematerial",
		"keymaterial", "keyfile", "keypath", "secret", "secretkey", "password", "pin":
		return true
	default:
		return strings.Contains(normalized, "private") ||
			strings.Contains(normalized, "secret") ||
			strings.Contains(normalized, "credential")
	}
}

func inspectRestoreSigningKeyMetadata(decoded any) []string {
	metadata, ok := decoded.(map[string]any)
	if !ok {
		return []string{restoreSigningKeyMetadataPath + " must be a JSON object"}
	}
	warnings := []string{}
	warnings = append(warnings, inspectRestoreSigningPublicMetadata("", metadata)...)
	enabled, ok := metadata["enabled"].(bool)
	if !ok {
		warnings = append(warnings, restoreSigningKeyMetadataPath+" must include boolean enabled")
	}
	if strings.TrimSpace(stringFromJSON(metadata["status"])) == "" {
		warnings = append(warnings, restoreSigningKeyMetadataPath+" must include non-empty status")
	}
	if !nonNegativeJSONNumber(metadata["trustedPublicKeyCount"]) {
		warnings = append(warnings, restoreSigningKeyMetadataPath+" must include non-negative trustedPublicKeyCount")
	}
	if !nonNegativeJSONNumber(metadata["overlapKeyCount"]) {
		warnings = append(warnings, restoreSigningKeyMetadataPath+" must include non-negative overlapKeyCount")
	}
	status := strings.TrimSpace(stringFromJSON(metadata["status"]))
	trustedCount, trustedOK := nonNegativeJSONInteger(metadata["trustedPublicKeyCount"])
	overlapCount, overlapOK := nonNegativeJSONInteger(metadata["overlapKeyCount"])
	if enabled && strings.TrimSpace(stringFromJSON(metadata["activeKeyId"])) == "" {
		warnings = append(warnings, restoreSigningKeyMetadataPath+" enabled metadata must include activeKeyId")
	}
	if !ok {
		return warnings
	}
	if enabled {
		if status != "active" && status != "overlap_staged" {
			warnings = append(warnings, restoreSigningKeyMetadataPath+" enabled metadata status must be active or overlap_staged")
		}
		if trustedOK && trustedCount == 0 {
			warnings = append(warnings, restoreSigningKeyMetadataPath+" enabled metadata must include at least one trusted public key")
		}
		if trustedOK && overlapOK && overlapCount >= trustedCount {
			warnings = append(warnings, restoreSigningKeyMetadataPath+" overlapKeyCount must be lower than trustedPublicKeyCount")
		}
		if status == "active" && overlapOK && overlapCount != 0 {
			warnings = append(warnings, restoreSigningKeyMetadataPath+" active metadata must have zero overlapKeyCount")
		}
		if status == "overlap_staged" && overlapOK && overlapCount == 0 {
			warnings = append(warnings, restoreSigningKeyMetadataPath+" overlap_staged metadata must include overlap keys")
		}
		return warnings
	}
	if status != "disabled" {
		warnings = append(warnings, restoreSigningKeyMetadataPath+" disabled metadata status must be disabled")
	}
	if trustedOK && trustedCount != 0 {
		warnings = append(warnings, restoreSigningKeyMetadataPath+" disabled metadata must have zero trustedPublicKeyCount")
	}
	if overlapOK && overlapCount != 0 {
		warnings = append(warnings, restoreSigningKeyMetadataPath+" disabled metadata must have zero overlapKeyCount")
	}
	if strings.TrimSpace(stringFromJSON(metadata["activeKeyId"])) != "" {
		warnings = append(warnings, restoreSigningKeyMetadataPath+" disabled metadata must not include activeKeyId")
	}
	return warnings
}

func inspectRestoreSigningPublicMetadata(path string, value any) []string {
	warnings := []string{}
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			childPath := key
			if path != "" {
				childPath = path + "." + key
			}
			if signingLocalPrivateMetadataField(key) {
				warnings = append(warnings, fmt.Sprintf("%s contains local/private signing metadata field %s", restoreSigningKeyMetadataPath, childPath))
				continue
			}
			warnings = append(warnings, inspectRestoreSigningPublicMetadata(childPath, child)...)
		}
	case []any:
		for childIndex, child := range typed {
			childPath := fmt.Sprintf("%s[%d]", path, childIndex)
			warnings = append(warnings, inspectRestoreSigningPublicMetadata(childPath, child)...)
		}
	case string:
		if looksSensitive(typed) {
			if path == "" {
				path = "<value>"
			}
			warnings = append(warnings, fmt.Sprintf("%s contains private signing metadata value at %s", restoreSigningKeyMetadataPath, path))
		}
	}
	return warnings
}

func signingLocalPrivateMetadataField(key string) bool {
	normalized := strings.NewReplacer("_", "", "-", "", ".", "").Replace(strings.ToLower(strings.TrimSpace(key)))
	switch normalized {
	case "privatekey", "privatekeyid", "privatekeyfile", "privatekeypath", "privatematerial",
		"keymaterial", "keyfile", "keypath", "secret", "secretkey", "password", "passphrase",
		"seed", "credential", "credentials":
		return true
	default:
		return strings.Contains(normalized, "private") ||
			strings.Contains(normalized, "secret") ||
			strings.Contains(normalized, "credential")
	}
}

func restoreRecoveryMetadataShapeWarning(name string, decoded any) string {
	switch name {
	case restoreAuditEventsPath,
		restoreTSIGKeysPath,
		restoreDNSSECStatusPath,
		restoreDNSSECKeysPath,
		restoreDNSSECTrustAnchorsPath:
		if _, ok := decoded.([]any); !ok {
			return name + " must be a JSON array"
		}
	case restoreSigningKeyMetadataPath, restoreAgentJournalPolicyPath, restorePostRestorePolicyPath:
		if _, ok := decoded.(map[string]any); !ok {
			return name + " must be a JSON object"
		}
	}
	return ""
}

func nonNegativeJSONNumber(value any) bool {
	_, ok := nonNegativeJSONInteger(value)
	return ok
}

func nonNegativeJSONInteger(value any) (int64, bool) {
	number, ok := value.(float64)
	if !ok || number < 0 || number != float64(int64(number)) {
		return 0, false
	}
	return int64(number), true
}

func redactedJSONValue(value any) bool {
	text, ok := value.(string)
	return ok && text == "[REDACTED]"
}

func stringFromJSON(value any) string {
	if text, ok := value.(string); ok {
		return text
	}
	return ""
}

func stringSliceFromJSON(value any) ([]string, bool) {
	items, ok := value.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		text, ok := item.(string)
		if !ok || strings.TrimSpace(text) == "" {
			return nil, false
		}
		out = append(out, text)
	}
	return out, true
}

func restorePolicyListTextWarnings(path, field string, values []string) []string {
	warnings := []string{}
	for index, value := range values {
		if !validRestoreManifestText(value, 160) {
			warnings = append(warnings, fmt.Sprintf("%s %s entry %d is not canonical restore policy text", path, field, index))
		}
	}
	return warnings
}

func restorePolicyExactListWarnings(path, field string, got []string, want []string) []string {
	warnings := []string{}
	if len(got) != len(want) {
		warnings = append(warnings, fmt.Sprintf("%s %s must contain exactly %d entries", path, field, len(want)))
	}
	for index := 0; index < len(got) && index < len(want); index++ {
		if got[index] != want[index] {
			warnings = append(warnings, fmt.Sprintf("%s %s entry %d must be %s", path, field, index, want[index]))
		}
	}
	gotCounts := map[string]int{}
	for _, value := range got {
		gotCounts[value]++
	}
	wantCounts := map[string]int{}
	for _, value := range want {
		wantCounts[value]++
	}
	for _, value := range want {
		if gotCounts[value] != wantCounts[value] {
			warnings = append(warnings, fmt.Sprintf("%s %s is missing %s", path, field, value))
		}
	}
	for _, value := range got {
		if wantCounts[value] != gotCounts[value] {
			warnings = append(warnings, fmt.Sprintf("%s %s contains unexpected %s", path, field, value))
		}
	}
	return warnings
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func inspectRestoreReplaySafetyArtifact(preflight *models.RestoreReplaySafetyPreflight, name string, body []byte) {
	if duplicateKey := duplicateJSONKeyPath(body); duplicateKey != "" {
		preflight.Warnings = append(preflight.Warnings, fmt.Sprintf("%s contains duplicate JSON key %s", name, duplicateKey))
		return
	}
	switch name {
	case restoreZoneDesiredStatesPath:
		preflight.ZoneDesiredStateArtifactPresent = true
		var states []RestoreSafetyZoneSnapshot
		if err := json.Unmarshal(body, &states); err != nil {
			preflight.Warnings = append(preflight.Warnings, "zone desired-state artifact is not valid JSON")
			return
		}
		preflight.ZoneDesiredStateCount = len(states)
		for _, state := range states {
			if state.ZoneGeneration > preflight.MaxZoneGeneration {
				preflight.MaxZoneGeneration = state.ZoneGeneration
			}
			if state.ZoneGeneration > 0 && strings.TrimSpace(state.DesiredZoneHash) != "" {
				preflight.ZoneDesiredStateGenerationCount++
			}
		}
	case restoreNodeDesiredStatesPath:
		preflight.NodeDesiredStateArtifactPresent = true
		var states []RestoreSafetyNodeSnapshot
		if err := json.Unmarshal(body, &states); err != nil {
			preflight.Warnings = append(preflight.Warnings, "node desired-state artifact is not valid JSON: "+err.Error())
			return
		}
		preflight.NodeDesiredStateCount = len(states)
		for _, state := range states {
			if state.Generation > preflight.MaxNodeDesiredGeneration {
				preflight.MaxNodeDesiredGeneration = state.Generation
			}
			if state.Generation > 0 {
				preflight.NodeDesiredStateGenerationCount++
			}
			for _, fence := range state.ZoneDeliveryFences {
				preflight.ZoneDeliveryFenceCount++
				if fence.ZoneEpoch > preflight.MaxZoneEpoch {
					preflight.MaxZoneEpoch = fence.ZoneEpoch
				}
				if fence.RecoveryEpoch > preflight.MaxRecoveryEpoch {
					preflight.MaxRecoveryEpoch = fence.RecoveryEpoch
				}
				if fence.FencingToken > preflight.MaxFencingToken {
					preflight.MaxFencingToken = fence.FencingToken
				}
			}
		}
	}
}

func duplicateJSONKeyPath(body []byte) string {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	path, err := duplicateJSONKeyPathInValue(decoder, "")
	if err != nil {
		return ""
	}
	if path != "" {
		return path
	}
	if _, err := decoder.Token(); err != io.EOF {
		return ""
	}
	return path
}

func duplicateJSONKeyPathInValue(decoder *json.Decoder, currentPath string) (string, error) {
	token, err := decoder.Token()
	if err != nil {
		return "", err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return "", nil
	}
	switch delim {
	case '{':
		seen := map[string]struct{}{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return "", err
			}
			key, ok := keyToken.(string)
			if !ok {
				return "", fmt.Errorf("object key is not a string")
			}
			childPath := key
			if currentPath != "" {
				childPath = currentPath + "." + key
			}
			if _, exists := seen[key]; exists {
				return childPath, nil
			}
			seen[key] = struct{}{}
			duplicatePath, err := duplicateJSONKeyPathInValue(decoder, childPath)
			if err != nil || duplicatePath != "" {
				return duplicatePath, err
			}
		}
		endToken, err := decoder.Token()
		if err != nil {
			return "", err
		}
		if endToken != json.Delim('}') {
			return "", fmt.Errorf("object was not terminated")
		}
	case '[':
		index := 0
		for decoder.More() {
			childPath := fmt.Sprintf("[%d]", index)
			if currentPath != "" {
				childPath = fmt.Sprintf("%s[%d]", currentPath, index)
			}
			duplicatePath, err := duplicateJSONKeyPathInValue(decoder, childPath)
			if err != nil || duplicatePath != "" {
				return duplicatePath, err
			}
			index++
		}
		endToken, err := decoder.Token()
		if err != nil {
			return "", err
		}
		if endToken != json.Delim(']') {
			return "", fmt.Errorf("array was not terminated")
		}
	default:
		return "", fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
	return "", nil
}

func finalizeRestoreReplaySafetyPreflight(preflight *models.RestoreReplaySafetyPreflight) {
	if !preflight.ZoneDesiredStateArtifactPresent {
		preflight.Warnings = append(preflight.Warnings, "zone desired-state artifact is missing")
	}
	if !preflight.NodeDesiredStateArtifactPresent {
		preflight.Warnings = append(preflight.Warnings, "node desired-state artifact is missing")
	}
	if preflight.ZoneDesiredStateCount == 0 {
		preflight.Warnings = append(preflight.Warnings, "no zone desired-state snapshots are present")
	} else if preflight.ZoneDesiredStateGenerationCount == 0 {
		preflight.Warnings = append(preflight.Warnings, "no zone desired-state snapshot has a positive generation and desired hash")
	}
	if preflight.NodeDesiredStateCount == 0 {
		preflight.Warnings = append(preflight.Warnings, "no node desired-state snapshots are present")
	} else if preflight.NodeDesiredStateGenerationCount == 0 {
		preflight.Warnings = append(preflight.Warnings, "no node desired-state snapshot has a positive generation")
	}
	if preflight.ZoneDeliveryFenceCount == 0 || preflight.MaxZoneEpoch == 0 || preflight.MaxRecoveryEpoch == 0 || preflight.MaxFencingToken == 0 {
		preflight.Warnings = append(preflight.Warnings, "zone delivery fence epoch and token metadata is incomplete")
	}
	preflight.RequiredMetadataPresent = preflight.ZoneDesiredStateArtifactPresent &&
		preflight.NodeDesiredStateArtifactPresent &&
		preflight.ZoneDesiredStateCount > 0 &&
		preflight.ZoneDesiredStateGenerationCount > 0 &&
		preflight.NodeDesiredStateGenerationCount > 0 &&
		preflight.ZoneDeliveryFenceCount > 0 &&
		preflight.MaxZoneEpoch > 0 &&
		preflight.MaxRecoveryEpoch > 0 &&
		preflight.MaxFencingToken > 0 &&
		len(preflight.Warnings) == 0
	if preflight.RequiredMetadataPresent {
		preflight.Status = "passed"
	} else {
		preflight.Status = "blocked"
	}
}

func restoreArchiveReader(archivePath string, encrypted bool, manager *secrets.Manager) (io.Reader, func(), error) {
	if !encrypted {
		file, err := os.Open(archivePath)
		if err != nil {
			return nil, func() {}, err
		}
		return file, func() { _ = file.Close() }, nil
	}
	if manager == nil || !manager.Enabled() {
		return nil, func() {}, secrets.ErrNoKey
	}
	encryptedBytes, err := os.ReadFile(archivePath)
	if err != nil {
		return nil, func() {}, err
	}
	plaintext, err := manager.DecryptBytes(encryptedBytes)
	if err != nil {
		return nil, func() {}, err
	}
	return bytes.NewReader(plaintext), func() {}, nil
}

func firstDecryptionManager(managers ...*secrets.Manager) *secrets.Manager {
	for _, manager := range managers {
		if manager != nil {
			return manager
		}
	}
	return nil
}

func EncryptArchive(path string, manager *secrets.Manager) (string, string, int64, error) {
	if manager == nil || !manager.Enabled() {
		return "", "", 0, secrets.ErrDisabled
	}
	plaintext, err := os.ReadFile(path)
	if err != nil {
		return "", "", 0, err
	}
	encrypted, err := manager.EncryptBytes(plaintext)
	if err != nil {
		return "", "", 0, err
	}
	encryptedPath := path + ".enc"
	if err := os.WriteFile(encryptedPath, encrypted, 0o600); err != nil {
		return "", "", 0, err
	}
	if err := os.Remove(path); err != nil {
		return "", "", 0, err
	}
	checksum, size, err := FileChecksum(encryptedPath)
	if err != nil {
		return "", "", 0, err
	}
	return encryptedPath, checksum, size, nil
}

func PlanRestore(manifest models.BackupManifest, executionEnabled bool, expectedArchiveChecksums ...string) models.RestorePlan {
	warnings := []string{}
	if manifest.EncryptionStatus == "encrypted" {
		warnings = append(warnings, "backup archive is encrypted; restore requires the configured backup encryption key")
	}
	if manifest.EncryptionStatus == "not_encrypted" || manifest.EncryptionStatus == "warning" {
		warnings = append(warnings, "backup archive is not encrypted")
	}
	if !executionEnabled {
		warnings = append(warnings, "restore execution is disabled; restore create/execute requests perform dry-run verification only")
	}
	manifestStatus := "planned"
	if manifest.ManifestVersion != ManifestVersion {
		manifestStatus = "blocked"
		warnings = append(warnings, "backup manifest version is unsupported")
	}
	if identityWarnings := restoreManifestIdentityWarnings(manifest); len(identityWarnings) > 0 {
		manifestStatus = "blocked"
		warnings = append(warnings, identityWarnings...)
	}
	if archiveChecksumWarnings := restoreManifestArchiveChecksumWarnings(manifest); len(archiveChecksumWarnings) > 0 {
		manifestStatus = "blocked"
		warnings = append(warnings, archiveChecksumWarnings...)
	}
	if artifactWarnings := restoreManifestArtifactMetadataWarnings(manifest); len(artifactWarnings) > 0 {
		manifestStatus = "blocked"
		warnings = append(warnings, artifactWarnings...)
	}
	archiveChecksumStatus := "planned"
	if len(expectedArchiveChecksums) > 0 {
		if checksumWarnings := restoreExpectedArchiveChecksumWarnings(expectedArchiveChecksums[0]); len(checksumWarnings) > 0 {
			archiveChecksumStatus = "blocked"
			warnings = append(warnings, checksumWarnings...)
		}
	}
	replaySafetyStatus := "planned"
	recoveryMetadataStatus := "planned"
	recoveryMetadataMissing := missingRestoreRecoveryMetadataArtifacts(manifest)
	if len(recoveryMetadataMissing) > 0 {
		recoveryMetadataStatus = "blocked"
		warnings = append(warnings, "backup manifest is missing restore recovery metadata artifacts: "+strings.Join(recoveryMetadataMissing, ", "))
	}
	if !backupManifestHasArtifacts(manifest, restoreZoneDesiredStatesPath, restoreNodeDesiredStatesPath) {
		replaySafetyStatus = "blocked"
	}
	if kindWarnings := restoreRequiredArtifactKindWarnings(manifest, restoreReplaySafetyArtifactKinds); len(kindWarnings) > 0 {
		replaySafetyStatus = "blocked"
		warnings = append(warnings, kindWarnings...)
	}
	if kindWarnings := restoreRequiredArtifactKindWarnings(manifest, restoreRecoveryMetadataArtifactKinds); len(kindWarnings) > 0 {
		recoveryMetadataStatus = "blocked"
		warnings = append(warnings, kindWarnings...)
	}
	preRestoreBackupStatus := "planned"
	if !executionEnabled {
		preRestoreBackupStatus = "blocked"
	}
	steps := []models.RestoreStep{
		{Name: "verify-manifest", Status: manifestStatus, Description: "Validate manifest format and checksum metadata"},
		{Name: "verify-archive-checksum", Status: archiveChecksumStatus, Description: "Verify tar.gz archive SHA-256 checksum"},
		{Name: "verify-restorable-artifacts", Status: "planned", Description: "Read the backup archive and match every artifact to the manifest without changing database state"},
		{Name: "verify-replay-safety-metadata", Status: replaySafetyStatus, Description: "Inspect desired-state generation, recovery epoch, and delivery-fence metadata needed to reject post-restore replay"},
		{Name: "verify-recovery-metadata-artifacts", Status: recoveryMetadataStatus, Description: "Confirm audit, signing-key, TSIG, DNSSEC, Agent journal backup-policy, and post-restore reconciliation policy metadata are present before restore rehearsal"},
		{Name: "pre-restore-backup", Status: preRestoreBackupStatus, Description: "Create a pre-restore backup before destructive restore", Destructive: false},
		{Name: "restore-control-plane-state", Status: "blocked", Description: "Full database replacement is deferred to a lab-only future step", Destructive: true},
		{Name: "assign-recovery-epoch", Status: "blocked", Description: "A destructive restore must assign a new recovery epoch before any restored desired state can be delivered"},
		{Name: "restore-reconciliation", Status: "blocked", Description: "Post-restore reconciliation against authoritative observed state is not implemented in this slice"},
		{Name: "reject-stale-writers-after-restore", Status: "blocked", Description: "Restored writers must prove current recovery epoch and fencing token before PowerDNS mutation"},
		{Name: "forward-recovery-generation", Status: "blocked", Description: "Superseded desired state must be advanced through a forward recovery generation after restore"},
		{Name: "restart-services", Status: "blocked", Description: "Production service restart is not implemented in this slice", Destructive: true},
	}
	return models.RestorePlan{
		BackupNumber:                      manifest.BackupNumber,
		DryRun:                            true,
		CanExecute:                        false,
		ExecutionEnabled:                  executionEnabled,
		DatabaseRestoreMode:               "portable-json-rehearsal-only",
		DestructiveExecutionAvailable:     false,
		DestructiveRestoreBlockers:        DestructiveRestoreBlockers(),
		RequiredDestructiveRestoreProofs:  RequiredDestructiveRestoreProofs(),
		SatisfiedDestructiveRestoreProofs: []string{},
		MissingDestructiveRestoreProofs:   RequiredDestructiveRestoreProofs(),
		RequiredPostRestoreControls:       RequiredPostRestoreControls(),
		PhysicalRestoreRequired:           true,
		PostgreSQLPITRRequired:            true,
		IsolatedRestoreTargetRequired:     true,
		PreRestoreBackupRequired:          true,
		RecoveryEpochAssignmentRequired:   true,
		PostRestoreReconciliationRequired: true,
		StaleWriterRejectionRequired:      true,
		ForwardRecoveryGenerationRequired: true,
		RestoreRehearsalRequired:          true,
		LatestRehearsalStatus:             "not_rehearsed",
		Compatibility:                     "plan-only",
		Warnings:                          warnings,
		Steps:                             steps,
	}
}

func restoreExpectedArchiveChecksumWarnings(expectedChecksum string) []string {
	if expectedChecksum == "" {
		return []string{"backup job archive checksum is missing"}
	}
	if expectedChecksum == strings.TrimSpace(expectedChecksum) && validSHA256Hex(expectedChecksum) {
		return nil
	}
	return []string{"backup job archive checksum is invalid"}
}

func restoreManifestIdentityWarnings(manifest models.BackupManifest) []string {
	warnings := []string{}
	if !validRestoreManifestText(manifest.Product, 128) || manifest.Product != "HexDNS Airgap" {
		warnings = append(warnings, "backup manifest product must identify HexDNS Airgap")
	}
	if !validRestoreManifestText(manifest.ProductVersion, 128) {
		warnings = append(warnings, "backup manifest productVersion is missing or invalid")
	}
	if !validRestoreManifestText(manifest.BackupNumber, 128) || !strings.HasPrefix(manifest.BackupNumber, "BKP-") {
		warnings = append(warnings, "backup manifest backupNumber must use a BKP- identity")
	}
	if !validRestoreManifestCreatedAt(manifest.CreatedAt) {
		warnings = append(warnings, "backup manifest createdAt must be a canonical UTC RFC3339 timestamp")
	}
	switch manifest.Kind {
	case models.BackupKindFull, models.BackupKindConfigOnly, models.BackupKindDatabaseOnly, models.BackupKindDNSExport:
	default:
		warnings = append(warnings, "backup manifest kind is not restorable")
	}
	switch manifest.EncryptionStatus {
	case "encrypted", "not_encrypted", "warning":
	default:
		warnings = append(warnings, "backup manifest encryptionStatus is invalid")
	}
	warnings = append(warnings, restoreManifestTextListWarnings("sections", manifest.Sections, 128, true)...)
	warnings = append(warnings, restoreManifestTextListWarnings("warnings", manifest.Warnings, 512, false)...)
	warnings = append(warnings, inspectRestoreManifestMetadata(manifest.Metadata)...)
	return warnings
}

func inspectRestoreManifestMetadata(metadata map[string]any) []string {
	if len(metadata) == 0 {
		return nil
	}
	return inspectRestoreManifestMetadataValue("metadata", metadata)
}

func inspectRestoreManifestMetadataValue(path string, value any) []string {
	warnings := []string{}
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			childPath := path + "." + key
			if sensitiveKey(key) {
				if !redactedJSONValue(child) {
					warnings = append(warnings, fmt.Sprintf("backup manifest metadata contains unredacted sensitive field %s", childPath))
				}
				continue
			}
			warnings = append(warnings, inspectRestoreManifestMetadataValue(childPath, child)...)
		}
	case []any:
		for index, child := range typed {
			childPath := fmt.Sprintf("%s[%d]", path, index)
			warnings = append(warnings, inspectRestoreManifestMetadataValue(childPath, child)...)
		}
	case string:
		if looksSensitive(typed) {
			warnings = append(warnings, fmt.Sprintf("backup manifest metadata contains sensitive value at %s", path))
		}
	}
	return warnings
}

func restoreManifestTextListWarnings(field string, values []string, maxLength int, rejectDuplicates bool) []string {
	warnings := []string{}
	seen := map[string]struct{}{}
	for index, value := range values {
		if !validRestoreManifestText(value, maxLength) {
			warnings = append(warnings, fmt.Sprintf("backup manifest %s entry %d is invalid", field, index))
			continue
		}
		if rejectDuplicates {
			if _, exists := seen[value]; exists {
				warnings = append(warnings, fmt.Sprintf("backup manifest %s entry %q is duplicated", field, value))
			}
			seen[value] = struct{}{}
		}
	}
	return warnings
}

func validRestoreManifestCreatedAt(value string) bool {
	if !validRestoreManifestText(value, 64) {
		return false
	}
	createdAt, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || createdAt.IsZero() {
		return false
	}
	return createdAt.UTC().Format(time.RFC3339Nano) == value
}

func validRestoreManifestText(value string, maxLength int) bool {
	if value == "" || value != strings.TrimSpace(value) || len(value) > maxLength {
		return false
	}
	for _, ch := range value {
		if ch < 0x20 || ch == 0x7f {
			return false
		}
	}
	return true
}

func restoreManifestArchiveChecksumWarnings(manifest models.BackupManifest) []string {
	checksum := manifest.ArchiveChecksumSHA256
	if checksum == "" {
		return nil
	}
	if checksum == strings.TrimSpace(checksum) && validSHA256Hex(checksum) {
		return nil
	}
	return []string{"backup manifest archive checksum is invalid"}
}

func restoreManifestArtifactMetadataWarnings(manifest models.BackupManifest) []string {
	warnings := []string{}
	seen := make(map[string]struct{}, len(manifest.Artifacts))
	for _, artifact := range manifest.Artifacts {
		rawName := firstNonEmpty(artifact.Path, artifact.Name)
		name := cleanArchiveName(rawName)
		if name == "" || name != rawName {
			warnings = append(warnings, fmt.Sprintf("backup manifest artifact has unsafe path %q", rawName))
			continue
		}
		if artifact.Path != "" && artifact.Name != "" && artifact.Path != artifact.Name {
			warnings = append(warnings, fmt.Sprintf("backup manifest artifact %q has name/path mismatch", name))
		}
		if _, exists := seen[name]; exists {
			warnings = append(warnings, fmt.Sprintf("backup manifest artifact %q is duplicated", name))
		}
		seen[name] = struct{}{}
		checksum := artifact.ChecksumSHA256
		if checksum == "" {
			warnings = append(warnings, fmt.Sprintf("backup manifest artifact %q missing checksum", name))
		} else if checksum != strings.TrimSpace(checksum) || !validSHA256Hex(checksum) {
			warnings = append(warnings, fmt.Sprintf("backup manifest artifact %q invalid checksum", name))
		}
		if !validManifestArtifactSize(artifact.SizeBytes) {
			warnings = append(warnings, fmt.Sprintf("backup manifest artifact %q invalid size", name))
		}
		if artifact.Kind != "" && !validRestoreManifestText(artifact.Kind, 128) {
			warnings = append(warnings, fmt.Sprintf("backup manifest artifact %q invalid kind", name))
		}
		if warning := restoreManifestArtifactIdentityWarning(name, artifact); warning != "" {
			warnings = append(warnings, warning)
		}
	}
	return warnings
}

func validManifestArtifactSize(size int64) bool {
	return size >= 0 && size <= MaxManifestArtifactSizeBytes
}

func restoreManifestArtifactIdentityWarning(name string, artifact models.BackupArtifact) string {
	if artifact.ID != "" && !validRestoreManifestText(artifact.ID, 128) {
		return fmt.Sprintf("backup manifest artifact %q invalid id", name)
	}
	if artifact.BackupID != "" && !validRestoreManifestText(artifact.BackupID, 128) {
		return fmt.Sprintf("backup manifest artifact %q invalid backupId", name)
	}
	if artifact.CreatedAt != "" && !validRestoreManifestCreatedAt(artifact.CreatedAt) {
		return fmt.Sprintf("backup manifest artifact %q invalid createdAt", name)
	}
	return ""
}

func validSHA256Hex(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	for _, ch := range value {
		if (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F') {
			continue
		}
		return false
	}
	return true
}

func missingRestoreRecoveryMetadataArtifacts(manifest models.BackupManifest) []string {
	paths := make(map[string]struct{}, len(manifest.Artifacts))
	for _, artifact := range manifest.Artifacts {
		name := cleanArchiveName(firstNonEmpty(artifact.Path, artifact.Name))
		if name != "" {
			paths[name] = struct{}{}
		}
	}
	missing := make([]string, 0)
	for _, required := range restoreRecoveryMetadataArtifactPaths {
		if _, ok := paths[required]; !ok {
			missing = append(missing, required)
		}
	}
	return missing
}

func restoreRequiredArtifactKindWarnings(manifest models.BackupManifest, required []restoreRequiredArtifactKind) []string {
	artifacts := make(map[string]models.BackupArtifact, len(manifest.Artifacts))
	for _, artifact := range manifest.Artifacts {
		rawName := firstNonEmpty(artifact.Path, artifact.Name)
		name := cleanArchiveName(rawName)
		if name == "" || name != rawName {
			continue
		}
		if _, exists := artifacts[name]; exists {
			continue
		}
		artifacts[name] = artifact
	}
	warnings := []string{}
	for _, expected := range required {
		artifact, ok := artifacts[expected.path]
		if !ok {
			continue
		}
		if artifact.Kind != "" && artifact.Kind != expected.kind {
			warnings = append(warnings, fmt.Sprintf("backup manifest artifact %q must declare kind %q", expected.path, expected.kind))
		}
	}
	return warnings
}

func backupManifestHasArtifacts(manifest models.BackupManifest, required ...string) bool {
	paths := make(map[string]struct{}, len(manifest.Artifacts))
	for _, artifact := range manifest.Artifacts {
		name := cleanArchiveName(firstNonEmpty(artifact.Path, artifact.Name))
		if name != "" {
			paths[name] = struct{}{}
		}
	}
	for _, name := range required {
		if _, ok := paths[name]; !ok {
			return false
		}
	}
	return true
}

func Sanitize(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			if sensitiveKey(key) {
				out[key] = "[REDACTED]"
				continue
			}
			out[key] = Sanitize(item)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = Sanitize(item)
		}
		return out
	case string:
		if looksSensitive(v) {
			return "[REDACTED]"
		}
		return v
	default:
		if value == nil {
			return nil
		}
		kind := reflect.TypeOf(value).Kind()
		if kind == reflect.Struct || kind == reflect.Slice || kind == reflect.Array || kind == reflect.Map {
			data, err := json.Marshal(value)
			if err == nil {
				var decoded any
				if json.Unmarshal(data, &decoded) == nil {
					return Sanitize(decoded)
				}
			}
		}
		return v
	}
}

func JSONEntry(name string, value any, kind string) Entry {
	data, _ := json.MarshalIndent(Sanitize(value), "", "  ")
	return Entry{Name: name, Body: data, Kind: kind}
}

func PlainJSONEntry(name string, value any, kind string) Entry {
	data, _ := json.MarshalIndent(value, "", "  ")
	return Entry{Name: name, Body: data, Kind: kind}
}

func TextEntry(name string, value string, kind string) Entry {
	return Entry{Name: name, Body: []byte(value), Kind: kind}
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func cleanArchiveName(name string) string {
	name = strings.TrimSpace(strings.ReplaceAll(filepath.ToSlash(name), "\\", "/"))
	if name == "" || strings.ContainsRune(name, '\x00') || strings.HasPrefix(name, "/") || filepath.IsAbs(name) || hasWindowsVolumePrefix(name) {
		return ""
	}
	for _, segment := range strings.Split(name, "/") {
		if segment == "." || segment == ".." {
			return ""
		}
	}
	cleaned := path.Clean(name)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return ""
	}
	return cleaned
}

func hasWindowsVolumePrefix(name string) bool {
	if len(name) < 2 || name[1] != ':' {
		return false
	}
	letter := name[0]
	return (letter >= 'a' && letter <= 'z') || (letter >= 'A' && letter <= 'Z')
}

func cleanArchiveBaseName(name string) string {
	name = strings.TrimSpace(strings.ReplaceAll(filepath.ToSlash(name), "\\", "/"))
	if name == "" || strings.ContainsRune(name, '\x00') || strings.Contains(name, "/") || filepath.IsAbs(name) || hasWindowsVolumePrefix(name) {
		return ""
	}
	if cleaned := path.Clean(name); cleaned != name || cleaned == "." || cleaned == ".." {
		return ""
	}
	return name
}

func sensitiveKey(key string) bool {
	normalized := strings.NewReplacer("_", "", "-", "", ".", "").Replace(strings.ToLower(strings.TrimSpace(key)))
	switch normalized {
	case "eventhash", "previoushash", "hashalgorithm":
		return false
	}
	key = strings.ToLower(key)
	markers := []string{"password", "token", "secret", "private", "credential", "api_key", "apikey", "hash", "keyfile", "nodecredential"}
	for _, marker := range markers {
		if strings.Contains(key, marker) {
			return true
		}
	}
	return false
}

func looksSensitive(value string) bool {
	lower := strings.ToLower(value)
	if strings.Contains(lower, "begin ") && strings.Contains(lower, "private key") {
		return true
	}
	markers := []string{"begin private key", "hexdns_tok", "hexdns_node", "hexdns_enroll", "lab-api-key", "hexdns-lab-admin-change-me", "password=", "api_key"}
	for _, marker := range markers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}
