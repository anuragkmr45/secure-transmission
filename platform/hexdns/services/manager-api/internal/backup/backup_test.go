package backup

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"hexdns.local/manager-api/internal/models"
	"hexdns.local/manager-api/internal/secrets"
)

func TestWriteArchiveVerifyAndTamper(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-test",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}

	result, err := WriteArchive(dir, "backup-test", []Entry{
		TextEntry("manager/zones.json", `{"name":"corp.internal"}`, "manager-state"),
	}, manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	if result.ChecksumSHA256 == "" || result.SizeBytes == 0 {
		t.Fatalf("archive result missing checksum/size: %#v", result)
	}
	if _, err := os.Stat(result.ManifestPath); err != nil {
		t.Fatalf("manifest was not written: %v", err)
	}

	verification := VerifyArchive(result.ArchivePath, result.ChecksumSHA256)
	if verification.Status != "verified" || !verification.ChecksumValid {
		t.Fatalf("expected verified archive, got %#v", verification)
	}

	file, err := os.OpenFile(result.ArchivePath, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatalf("open archive for tamper: %v", err)
	}
	if _, err := file.WriteString("tamper"); err != nil {
		t.Fatalf("tamper archive: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close archive: %v", err)
	}

	tampered := VerifyArchive(result.ArchivePath, result.ChecksumSHA256)
	if tampered.Status != "failed" || tampered.ChecksumValid {
		t.Fatalf("expected tampered archive to fail verification, got %#v", tampered)
	}
}

func TestRehearseRestoreArchiveVerifiesManifestArtifacts(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-rehearsal",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	result, err := WriteArchive(dir, "backup-rehearsal", []Entry{
		TextEntry("manager/zones.json", `{"name":"corp.internal"}`, "manager-state"),
		TextEntry("manager/audit.json", `[]`, "audit"),
	}, manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts

	rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
	if rehearsal.Status != "succeeded" || !rehearsal.Rehearsal || !rehearsal.ArchiveChecksumValid || rehearsal.VerifiedArtifacts != len(result.Artifacts) {
		t.Fatalf("expected successful restore rehearsal, got %#v", rehearsal)
	}
	if rehearsal.ReplaySafetyPreflight == nil || rehearsal.ReplaySafetyPreflight.Status != "blocked" {
		t.Fatalf("restore rehearsal should report missing replay-safety metadata as blocked, got %#v", rehearsal.ReplaySafetyPreflight)
	}
}

func TestRehearseRestoreArchiveReportsReplaySafetyMetadata(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-replay-safety",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	zoneStates := []RestoreSafetyZoneSnapshot{{
		ZoneID:          "zone-1",
		ZoneName:        "corp.internal.",
		ZoneGeneration:  7,
		DesiredZoneHash: strings.Repeat("a", 64),
		Managed:         true,
	}}
	nodeStates := []RestoreSafetyNodeSnapshot{{
		NodeID:     "node-1",
		Generation: 9,
		ZoneDeliveryFences: []models.DesiredStateZoneDeliveryFence{{
			ZoneID:          "zone-1",
			ZoneName:        "corp.internal.",
			ZoneGeneration:  7,
			DesiredZoneHash: strings.Repeat("a", 64),
			ZoneEpoch:       2,
			RecoveryEpoch:   3,
			FencingToken:    4,
		}},
	}}
	result, err := WriteArchive(dir, "backup-replay-safety", []Entry{
		PlainJSONEntry(restoreZoneDesiredStatesPath, zoneStates, "restore-safety-state"),
		PlainJSONEntry(restoreNodeDesiredStatesPath, nodeStates, "restore-safety-state"),
	}, manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts

	rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
	preflight := rehearsal.ReplaySafetyPreflight
	if rehearsal.Status != "succeeded" || preflight == nil || preflight.Status != "passed" || !preflight.RequiredMetadataPresent {
		t.Fatalf("expected passed replay-safety preflight, got result=%#v preflight=%#v", rehearsal, preflight)
	}
	if preflight.ZoneDesiredStateCount != 1 || preflight.NodeDesiredStateCount != 1 ||
		preflight.ZoneDeliveryFenceCount != 1 || preflight.MaxZoneGeneration != 7 ||
		preflight.MaxNodeDesiredGeneration != 9 || preflight.MaxZoneEpoch != 2 ||
		preflight.MaxRecoveryEpoch != 3 || preflight.MaxFencingToken != 4 {
		t.Fatalf("unexpected replay-safety summary: %#v", preflight)
	}
}

func TestRehearseRestoreArchiveReportsRecoveryMetadataPreflight(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-recovery-metadata-preflight",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	result, err := WriteArchive(dir, "backup-recovery-metadata-preflight", append(validReplaySafetyEntries(), validRecoveryMetadataEntries()...), manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts

	rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
	preflight := rehearsal.RecoveryMetadataPreflight
	if rehearsal.Status != "succeeded" || preflight == nil || preflight.Status != "passed" || !preflight.RequiredMetadataPresent {
		t.Fatalf("expected passed recovery metadata preflight, got result=%#v preflight=%#v", rehearsal, preflight)
	}
	if !preflight.AuditArtifactPresent ||
		!preflight.TSIGKeysArtifactPresent ||
		!preflight.DNSSECStatusArtifactPresent ||
		!preflight.DNSSECKeysArtifactPresent ||
		!preflight.DNSSECTrustAnchorsArtifactPresent ||
		!preflight.SigningKeyMetadataArtifactPresent ||
		!preflight.AgentJournalPolicyArtifactPresent ||
		!preflight.PostRestoreReconciliationPolicyPresent ||
		!preflight.RequiredPostRestoreControlsVerified ||
		!preflight.DestructiveRestoreBlockersVerified ||
		!preflight.RequiredDestructiveRestoreProofsVerified {
		t.Fatalf("recovery metadata preflight did not prove all required artifacts and policy controls: %#v", preflight)
	}
	if preflight.VerifiedRecoveryMetadataArtifactCount != 8 || preflight.RequiredRecoveryMetadataArtifactCount != 8 {
		t.Fatalf("unexpected recovery metadata counts: %#v", preflight)
	}
}

func TestRehearseRestoreArchiveAllowsBaselineDesiredStateRows(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-replay-safety-baseline-rows",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	zoneStates := []RestoreSafetyZoneSnapshot{
		{
			ZoneID:          "zone-1",
			ZoneName:        "corp.internal.",
			ZoneGeneration:  7,
			DesiredZoneHash: strings.Repeat("a", 64),
			Managed:         true,
		},
		{
			ZoneID:   "zone-baseline",
			ZoneName: "baseline.corp.internal.",
		},
	}
	nodeStates := []RestoreSafetyNodeSnapshot{
		{
			NodeID:     "node-1",
			Generation: 9,
			ZoneDeliveryFences: []models.DesiredStateZoneDeliveryFence{{
				ZoneID:          "zone-1",
				ZoneName:        "corp.internal.",
				ZoneGeneration:  7,
				DesiredZoneHash: strings.Repeat("a", 64),
				ZoneEpoch:       2,
				RecoveryEpoch:   3,
				FencingToken:    4,
			}},
		},
		{NodeID: "node-baseline"},
	}
	result, err := WriteArchive(dir, "backup-replay-safety-baseline-rows", []Entry{
		PlainJSONEntry(restoreZoneDesiredStatesPath, zoneStates, "restore-safety-state"),
		PlainJSONEntry(restoreNodeDesiredStatesPath, nodeStates, "restore-safety-state"),
	}, manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts

	rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
	preflight := rehearsal.ReplaySafetyPreflight
	if rehearsal.Status != "succeeded" || preflight == nil || preflight.Status != "passed" || !preflight.RequiredMetadataPresent {
		t.Fatalf("baseline desired-state rows should not block high-water replay metadata, got result=%#v preflight=%#v", rehearsal, preflight)
	}
	if preflight.ZoneDesiredStateCount != 2 || preflight.ZoneDesiredStateGenerationCount != 1 ||
		preflight.NodeDesiredStateCount != 2 || preflight.NodeDesiredStateGenerationCount != 1 ||
		preflight.ZoneDeliveryFenceCount != 1 {
		t.Fatalf("baseline desired-state rows should remain counted for evidence: %#v", preflight)
	}
}

func TestRehearseRestoreArchiveFailsInvalidAgentJournalPolicy(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-invalid-agent-policy",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	zoneStates := []RestoreSafetyZoneSnapshot{{
		ZoneID:          "zone-1",
		ZoneName:        "corp.internal.",
		ZoneGeneration:  7,
		DesiredZoneHash: strings.Repeat("a", 64),
		Managed:         true,
	}}
	nodeStates := []RestoreSafetyNodeSnapshot{{
		NodeID:     "node-1",
		Generation: 9,
		ZoneDeliveryFences: []models.DesiredStateZoneDeliveryFence{{
			ZoneID:          "zone-1",
			ZoneName:        "corp.internal.",
			ZoneGeneration:  7,
			DesiredZoneHash: strings.Repeat("a", 64),
			ZoneEpoch:       2,
			RecoveryEpoch:   3,
			FencingToken:    4,
		}},
	}}
	result, err := WriteArchive(dir, "backup-invalid-agent-policy", []Entry{
		PlainJSONEntry(restoreZoneDesiredStatesPath, zoneStates, "restore-safety-state"),
		PlainJSONEntry(restoreNodeDesiredStatesPath, nodeStates, "restore-safety-state"),
		{Name: restoreAgentJournalPolicyPath, Body: []byte(`{}`), Kind: "agent-journal-policy"},
	}, manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts

	rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
	preflight := rehearsal.ReplaySafetyPreflight
	if rehearsal.Status != "failed" || preflight == nil || preflight.Status != "passed" {
		t.Fatalf("invalid Agent journal policy should fail after replay-safety passes, got result=%#v preflight=%#v", rehearsal, preflight)
	}
	warnings := strings.Join(rehearsal.Warnings, "\n")
	if !strings.Contains(warnings, "restore recovery metadata preflight") ||
		!strings.Contains(warnings, "requiredNodeLocalArtifacts") ||
		!strings.Contains(rehearsal.Message, "recovery metadata") ||
		!strings.Contains(rehearsal.Message, "database replacement remains blocked") {
		t.Fatalf("invalid Agent journal policy should be reported as recovery metadata failure, got %#v", rehearsal)
	}
}

func TestRehearseRestoreArchiveFailsInvalidPostRestoreReconciliationPolicy(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-invalid-post-restore-policy",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	result, err := WriteArchive(dir, "backup-invalid-post-restore-policy", append(validReplaySafetyEntries(), Entry{
		Name: restorePostRestorePolicyPath,
		Body: []byte(`{
			"databaseReplacementBlocked": false,
			"recoveryEpochAssignmentRequired": true,
			"postRestoreReconciliationRequired": true,
			"authoritativeObservationRequired": true,
			"staleWriterRejectionRequired": false,
			"forwardRecoveryGenerationRequired": true,
			"policy": "",
			"requiredPostRestoreControls": ["assign recovery epoch"]
		}`),
		Kind: "post-restore-reconciliation-policy",
	}), manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts

	rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
	preflight := rehearsal.ReplaySafetyPreflight
	if rehearsal.Status != "failed" || preflight == nil || preflight.Status != "passed" {
		t.Fatalf("invalid post-restore reconciliation policy should fail after replay-safety passes, got result=%#v preflight=%#v", rehearsal, preflight)
	}
	warnings := strings.Join(rehearsal.Warnings, "\n")
	for _, expected := range []string{
		"restore recovery metadata preflight",
		"metadata/post-restore-reconciliation-policy.json must state databaseReplacementBlocked=true",
		"metadata/post-restore-reconciliation-policy.json must state staleWriterRejectionRequired=true",
		"metadata/post-restore-reconciliation-policy.json must describe the post-restore reconciliation policy",
		"metadata/post-restore-reconciliation-policy.json requiredPostRestoreControls is missing reconcile Manager database with PowerDNS state",
		"metadata/post-restore-reconciliation-policy.json must list destructiveRestoreBlockers",
		"metadata/post-restore-reconciliation-policy.json must list requiredDestructiveRestoreProofs",
	} {
		if !strings.Contains(warnings, expected) {
			t.Fatalf("invalid post-restore reconciliation policy warnings missing %q: %#v", expected, rehearsal)
		}
	}
	if !strings.Contains(rehearsal.Message, "recovery metadata") ||
		!strings.Contains(rehearsal.Message, "database replacement remains blocked") {
		t.Fatalf("invalid post-restore reconciliation policy should preserve destructive boundary, got %#v", rehearsal)
	}
}

func TestRehearseRestoreArchiveFailsReorderedPostRestoreProofContract(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-reordered-post-restore-proof-contract",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	result, err := WriteArchive(dir, "backup-reordered-post-restore-proof-contract", append(validReplaySafetyEntries(), Entry{
		Name: restorePostRestorePolicyPath,
		Body: []byte(`{
			"databaseReplacementBlocked": true,
			"recoveryEpochAssignmentRequired": true,
			"postRestoreReconciliationRequired": true,
			"authoritativeObservationRequired": true,
			"staleWriterRejectionRequired": true,
			"forwardRecoveryGenerationRequired": true,
			"policy": "Database replacement remains blocked until the exact destructive restore blockers and proof contract are satisfied in order.",
			"destructiveRestoreBlockers": [
				"postgresql-wal-pitr",
				"physical-database-restore",
				"isolated-restore-target",
				"destructive-database-replacement",
				"controlled-service-restart"
			],
			"requiredDestructiveRestoreProofs": [
				"verified-pre-restore-backup",
				"successful-restore-rehearsal",
				"assigned-recovery-epoch",
				"post-restore-manager-powerdns-reconciliation",
				"independent-authoritative-observation",
				"stale-writer-rejection",
				"forward-recovery-generation"
			],
			"requiredPostRestoreControls": [
				"assign recovery epoch",
				"reconcile Manager database with PowerDNS state",
				"verify independent authoritative observations",
				"reject stale writers",
				"advance forward recovery generation"
			]
		}`),
		Kind: "post-restore-reconciliation-policy",
	}), manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts

	rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
	preflight := rehearsal.ReplaySafetyPreflight
	if rehearsal.Status != "failed" || preflight == nil || preflight.Status != "passed" {
		t.Fatalf("reordered post-restore proof contract should fail after replay-safety passes, got result=%#v preflight=%#v", rehearsal, preflight)
	}
	warnings := strings.Join(rehearsal.Warnings, "\n")
	for _, expected := range []string{
		"metadata/post-restore-reconciliation-policy.json destructiveRestoreBlockers entry 0 must be physical-database-restore",
		"metadata/post-restore-reconciliation-policy.json requiredDestructiveRestoreProofs entry 0 must be successful-restore-rehearsal",
	} {
		if !strings.Contains(warnings, expected) {
			t.Fatalf("reordered post-restore proof contract warnings missing %q: %#v", expected, rehearsal)
		}
	}
	if !strings.Contains(rehearsal.Message, "recovery metadata") ||
		!strings.Contains(rehearsal.Message, "database replacement remains blocked") {
		t.Fatalf("reordered post-restore proof contract should preserve destructive boundary, got %#v", rehearsal)
	}
}

func TestRehearseRestoreArchiveFailsNonExactRecoveryPolicyLists(t *testing.T) {
	tests := []struct {
		name        string
		backupName  string
		entry       Entry
		wantWarning string
	}{
		{
			name:       "agent journal policy extra canonical artifact",
			backupName: "backup-extra-agent-journal-artifact",
			entry: Entry{
				Name: restoreAgentJournalPolicyPath,
				Body: []byte(`{
					"managerBackupContainsAgentJournal": false,
					"policy": "Agent journals must be restored from node-local durable state after Manager database restore.",
					"requiredNodeLocalArtifacts": [
						"durable inbox",
						"local journal",
						"durable fence state",
						"last-known-good state",
						"enrolled node identity",
						"operator approval"
					]
				}`),
				Kind: "agent-journal-policy",
			},
			wantWarning: restoreAgentJournalPolicyPath + " requiredNodeLocalArtifacts must contain exactly 5 entries",
		},
		{
			name:       "post restore controls reordered",
			backupName: "backup-reordered-post-restore-controls",
			entry: Entry{
				Name: restorePostRestorePolicyPath,
				Body: []byte(`{
					"databaseReplacementBlocked": true,
					"recoveryEpochAssignmentRequired": true,
					"postRestoreReconciliationRequired": true,
					"authoritativeObservationRequired": true,
					"staleWriterRejectionRequired": true,
					"forwardRecoveryGenerationRequired": true,
					"policy": "Database replacement remains blocked until epoch assignment, reconciliation, observation and writer rejection are independently verified.",
					"destructiveRestoreBlockers": [
						"physical-database-restore",
						"postgresql-wal-pitr",
						"isolated-restore-target",
						"destructive-database-replacement",
						"controlled-service-restart"
					],
					"requiredDestructiveRestoreProofs": [
						"successful-restore-rehearsal",
						"verified-pre-restore-backup",
						"assigned-recovery-epoch",
						"post-restore-manager-powerdns-reconciliation",
						"independent-authoritative-observation",
						"stale-writer-rejection",
						"forward-recovery-generation"
					],
					"requiredPostRestoreControls": [
						"reconcile Manager database with PowerDNS state",
						"assign recovery epoch",
						"verify independent authoritative observations",
						"reject stale writers",
						"advance forward recovery generation"
					]
				}`),
				Kind: "post-restore-reconciliation-policy",
			},
			wantWarning: restorePostRestorePolicyPath + " requiredPostRestoreControls entry 0 must be assign recovery epoch",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			manifest := models.BackupManifest{
				ManifestVersion:  ManifestVersion,
				Product:          "HexDNS Airgap",
				ProductVersion:   "test",
				BackupNumber:     "BKP-" + tc.backupName,
				CreatedAt:        "2026-07-28T00:00:00Z",
				Kind:             models.BackupKindFull,
				EncryptionStatus: "not_encrypted",
			}
			result, err := WriteArchive(dir, tc.backupName, append(validReplaySafetyEntries(), tc.entry), manifest)
			if err != nil {
				t.Fatalf("WriteArchive returned error: %v", err)
			}
			manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
			manifest.Artifacts = result.Artifacts

			rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
			preflight := rehearsal.ReplaySafetyPreflight
			if rehearsal.Status != "failed" || preflight == nil || preflight.Status != "passed" {
				t.Fatalf("non-exact recovery policy list should fail after replay-safety passes, got result=%#v preflight=%#v", rehearsal, preflight)
			}
			warnings := strings.Join(rehearsal.Warnings, "\n")
			if !strings.Contains(warnings, tc.wantWarning) ||
				!strings.Contains(rehearsal.Message, "recovery metadata") ||
				!strings.Contains(rehearsal.Message, "database replacement remains blocked") {
				t.Fatalf("non-exact recovery policy warning %q missing from %#v", tc.wantWarning, rehearsal)
			}
		})
	}
}

func TestRehearseRestoreArchiveFailsMalformedRecoveryPolicyListEntries(t *testing.T) {
	tests := []struct {
		name        string
		backupName  string
		entry       Entry
		wantWarning string
	}{
		{
			name:       "agent journal policy artifact",
			backupName: "backup-malformed-agent-journal-list",
			entry: Entry{
				Name: restoreAgentJournalPolicyPath,
				Body: []byte(`{
					"managerBackupContainsAgentJournal": false,
					"policy": "Agent journals must be restored from node-local durable state after Manager database restore.",
					"requiredNodeLocalArtifacts": [
						"durable inbox",
						"local journal",
						"durable fence state",
						"last-known-good state",
						"enrolled node identity",
						" operator note"
					]
				}`),
				Kind: "agent-journal-policy",
			},
			wantWarning: restoreAgentJournalPolicyPath + " requiredNodeLocalArtifacts entry 5 is not canonical restore policy text",
		},
		{
			name:       "post restore reconciliation policy controls",
			backupName: "backup-malformed-post-restore-list",
			entry: Entry{
				Name: restorePostRestorePolicyPath,
				Body: []byte(`{
					"databaseReplacementBlocked": true,
					"recoveryEpochAssignmentRequired": true,
					"postRestoreReconciliationRequired": true,
					"authoritativeObservationRequired": true,
					"staleWriterRejectionRequired": true,
					"forwardRecoveryGenerationRequired": true,
					"policy": "Database replacement remains blocked until epoch assignment, reconciliation, observation and writer rejection are independently verified.",
					"destructiveRestoreBlockers": [
						"physical-database-restore",
						"postgresql-wal-pitr",
						"isolated-restore-target",
						"destructive-database-replacement",
						"controlled-service-restart"
					],
					"requiredDestructiveRestoreProofs": [
						"successful-restore-rehearsal",
						"verified-pre-restore-backup",
						"assigned-recovery-epoch",
						"post-restore-manager-powerdns-reconciliation",
						"independent-authoritative-observation",
						"stale-writer-rejection",
						"forward-recovery-generation"
					],
					"requiredPostRestoreControls": [
						"assign recovery epoch",
						"reconcile Manager database with PowerDNS state",
						"verify independent authoritative observations",
						"reject stale writers",
						"advance forward recovery generation",
						"advance forward recovery generation\u0007"
					]
				}`),
				Kind: "post-restore-reconciliation-policy",
			},
			wantWarning: restorePostRestorePolicyPath + " requiredPostRestoreControls entry 5 is not canonical restore policy text",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			manifest := models.BackupManifest{
				ManifestVersion:  ManifestVersion,
				Product:          "HexDNS Airgap",
				ProductVersion:   "test",
				BackupNumber:     "BKP-malformed-recovery-policy-list",
				CreatedAt:        "2026-07-28T00:00:00Z",
				Kind:             models.BackupKindFull,
				EncryptionStatus: "not_encrypted",
			}
			result, err := WriteArchive(dir, tc.backupName, append(validReplaySafetyEntries(), tc.entry), manifest)
			if err != nil {
				t.Fatalf("WriteArchive returned error: %v", err)
			}
			manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
			manifest.Artifacts = result.Artifacts

			rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
			preflight := rehearsal.ReplaySafetyPreflight
			if rehearsal.Status != "failed" || preflight == nil || preflight.Status != "passed" {
				t.Fatalf("malformed recovery policy list should fail after replay-safety passes, got result=%#v preflight=%#v", rehearsal, preflight)
			}
			warnings := strings.Join(rehearsal.Warnings, "\n")
			if !strings.Contains(warnings, "restore recovery metadata preflight") ||
				!strings.Contains(warnings, tc.wantWarning) ||
				!strings.Contains(rehearsal.Message, "recovery metadata") ||
				!strings.Contains(rehearsal.Message, "database replacement remains blocked") {
				t.Fatalf("malformed recovery policy list warning %q missing from %#v", tc.wantWarning, rehearsal)
			}
		})
	}
}

func TestRehearseRestoreArchiveFailsDuplicateRecoveryMetadataKeys(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-duplicate-recovery-metadata-key",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	result, err := WriteArchive(dir, "backup-duplicate-recovery-metadata-key", append(validReplaySafetyEntries(), Entry{
		Name: restorePostRestorePolicyPath,
		Body: []byte(`{
			"databaseReplacementBlocked": false,
			"databaseReplacementBlocked": true,
			"recoveryEpochAssignmentRequired": true,
			"postRestoreReconciliationRequired": true,
			"authoritativeObservationRequired": true,
			"staleWriterRejectionRequired": true,
			"forwardRecoveryGenerationRequired": true,
			"policy": "assign a new recovery epoch and reconcile restored state before service promotion",
			"destructiveRestoreBlockers": [
				"physical-database-restore",
				"postgresql-wal-pitr",
				"isolated-restore-target",
				"destructive-database-replacement",
				"controlled-service-restart"
			],
			"requiredDestructiveRestoreProofs": [
				"successful-restore-rehearsal",
				"verified-pre-restore-backup",
				"assigned-recovery-epoch",
				"post-restore-manager-powerdns-reconciliation",
				"independent-authoritative-observation",
				"stale-writer-rejection",
				"forward-recovery-generation"
			],
			"requiredPostRestoreControls": [
				"assign recovery epoch",
				"reconcile Manager database with PowerDNS state",
				"verify independent authoritative observations",
				"reject stale writers",
				"advance forward recovery generation"
			]
		}`),
		Kind: "post-restore-reconciliation-policy",
	}), manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts

	rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
	preflight := rehearsal.ReplaySafetyPreflight
	if rehearsal.Status != "failed" || preflight == nil || preflight.Status != "passed" {
		t.Fatalf("duplicate recovery metadata key should fail after replay-safety passes, got result=%#v preflight=%#v", rehearsal, preflight)
	}
	warnings := strings.Join(rehearsal.Warnings, "\n")
	want := restorePostRestorePolicyPath + " contains duplicate JSON key databaseReplacementBlocked"
	if !strings.Contains(warnings, "restore recovery metadata preflight") ||
		!strings.Contains(warnings, want) ||
		!strings.Contains(rehearsal.Message, "recovery metadata") ||
		!strings.Contains(rehearsal.Message, "database replacement remains blocked") {
		t.Fatalf("duplicate recovery metadata key warning %q missing from %#v", want, rehearsal)
	}
}

func TestRehearseRestoreArchiveFailsInvalidRecoveryMetadataShape(t *testing.T) {
	for _, tc := range []struct {
		name        string
		path        string
		body        []byte
		wantWarning string
	}{
		{
			name:        "audit events scalar",
			path:        restoreAuditEventsPath,
			body:        []byte(`"not-an-array"`),
			wantWarning: restoreAuditEventsPath + " must be a JSON array",
		},
		{
			name:        "signing metadata array",
			path:        restoreSigningKeyMetadataPath,
			body:        []byte(`[]`),
			wantWarning: restoreSigningKeyMetadataPath + " must be a JSON object",
		},
		{
			name:        "post restore policy array",
			path:        restorePostRestorePolicyPath,
			body:        []byte(`[]`),
			wantWarning: restorePostRestorePolicyPath + " must be a JSON object",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			manifest := models.BackupManifest{
				ManifestVersion:  ManifestVersion,
				Product:          "HexDNS Airgap",
				ProductVersion:   "test",
				BackupNumber:     "BKP-invalid-recovery-shape",
				CreatedAt:        "2026-07-28T00:00:00Z",
				Kind:             models.BackupKindFull,
				EncryptionStatus: "not_encrypted",
			}
			result, err := WriteArchive(dir, "backup-invalid-recovery-shape", append(validReplaySafetyEntries(), Entry{
				Name: tc.path,
				Body: tc.body,
				Kind: "recovery-metadata",
			}), manifest)
			if err != nil {
				t.Fatalf("WriteArchive returned error: %v", err)
			}
			manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
			manifest.Artifacts = result.Artifacts

			rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
			preflight := rehearsal.ReplaySafetyPreflight
			if rehearsal.Status != "failed" || preflight == nil || preflight.Status != "passed" {
				t.Fatalf("invalid recovery metadata shape should fail after replay-safety passes, got result=%#v preflight=%#v", rehearsal, preflight)
			}
			warnings := strings.Join(rehearsal.Warnings, "\n")
			if !strings.Contains(warnings, "restore recovery metadata preflight") ||
				!strings.Contains(warnings, tc.wantWarning) ||
				!strings.Contains(rehearsal.Message, "recovery metadata") ||
				!strings.Contains(rehearsal.Message, "database replacement remains blocked") {
				t.Fatalf("invalid recovery metadata shape should be reported as recovery metadata failure, got %#v", rehearsal)
			}
		})
	}
}

func TestRehearseRestoreArchiveFailsUnredactedTSIGMetadata(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-unredacted-tsig-metadata",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	result, err := WriteArchive(dir, "backup-unredacted-tsig-metadata", append(validReplaySafetyEntries(), Entry{
		Name: restoreTSIGKeysPath,
		Body: []byte(`[{"id":"tsig-1","name":"bad","secret":"raw-tsig-secret","secretPreview":"raw-preview","secretRedacted":false}]`),
		Kind: "tsig-state",
	}), manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts

	rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
	preflight := rehearsal.ReplaySafetyPreflight
	if rehearsal.Status != "failed" || preflight == nil || preflight.Status != "passed" {
		t.Fatalf("unredacted TSIG metadata should fail after replay-safety passes, got result=%#v preflight=%#v", rehearsal, preflight)
	}
	warnings := strings.Join(rehearsal.Warnings, "\n")
	for _, want := range []string{
		"restore recovery metadata preflight",
		restoreTSIGKeysPath + " entry 0 contains unredacted secret",
		restoreTSIGKeysPath + " entry 0 contains unredacted secretPreview",
		restoreTSIGKeysPath + " entry 0 contains invalid secretRedacted marker",
	} {
		if !strings.Contains(warnings, want) {
			t.Fatalf("TSIG metadata warning %q missing from %#v", want, rehearsal.Warnings)
		}
	}
	if !strings.Contains(rehearsal.Message, "recovery metadata") || !strings.Contains(rehearsal.Message, "database replacement remains blocked") {
		t.Fatalf("unredacted TSIG metadata should preserve destructive boundary, got %#v", rehearsal)
	}
}

func TestRehearseRestoreArchiveFailsRecoveryMetadataArrayScalarEntry(t *testing.T) {
	for _, tc := range []struct {
		name string
		path string
	}{
		{name: "audit events", path: restoreAuditEventsPath},
		{name: "dnssec keys", path: restoreDNSSECKeysPath},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			manifest := models.BackupManifest{
				ManifestVersion:  ManifestVersion,
				Product:          "HexDNS Airgap",
				ProductVersion:   "test",
				BackupNumber:     "BKP-recovery-array-scalar",
				CreatedAt:        "2026-07-28T00:00:00Z",
				Kind:             models.BackupKindFull,
				EncryptionStatus: "not_encrypted",
			}
			result, err := WriteArchive(dir, "backup-recovery-array-scalar", append(validReplaySafetyEntries(), Entry{
				Name: tc.path,
				Body: []byte(`[{"id":"ok"},"not-an-object"]`),
				Kind: "recovery-metadata",
			}), manifest)
			if err != nil {
				t.Fatalf("WriteArchive returned error: %v", err)
			}
			manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
			manifest.Artifacts = result.Artifacts

			rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
			preflight := rehearsal.ReplaySafetyPreflight
			if rehearsal.Status != "failed" || preflight == nil || preflight.Status != "passed" {
				t.Fatalf("scalar recovery metadata entry should fail after replay-safety passes, got result=%#v preflight=%#v", rehearsal, preflight)
			}
			warnings := strings.Join(rehearsal.Warnings, "\n")
			want := tc.path + " entry 1 must be a JSON object"
			if !strings.Contains(warnings, "restore recovery metadata preflight") ||
				!strings.Contains(warnings, want) ||
				!strings.Contains(rehearsal.Message, "recovery metadata") ||
				!strings.Contains(rehearsal.Message, "database replacement remains blocked") {
				t.Fatalf("scalar recovery metadata entry warning %q missing from %#v", want, rehearsal)
			}
		})
	}
}

func TestRehearseRestoreArchiveAcceptsEmptyRecoveryMetadataArrays(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-empty-recovery-arrays",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	entries := append(validReplaySafetyEntries(),
		Entry{Name: restoreAuditEventsPath, Body: []byte(`[]`), Kind: "audit-state"},
		Entry{Name: restoreDNSSECStatusPath, Body: []byte(`[]`), Kind: "dnssec-state"},
		Entry{Name: restoreDNSSECKeysPath, Body: []byte(`[]`), Kind: "dnssec-state"},
		Entry{Name: restoreDNSSECTrustAnchorsPath, Body: []byte(`[]`), Kind: "dnssec-state"},
	)
	result, err := WriteArchive(dir, "backup-empty-recovery-arrays", entries, manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts

	rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
	if rehearsal.Status != "succeeded" || rehearsal.ReplaySafetyPreflight == nil || rehearsal.ReplaySafetyPreflight.Status != "passed" {
		t.Fatalf("empty recovery metadata arrays should not block restore rehearsal, got %#v", rehearsal)
	}
}

func TestRehearseRestoreArchiveFailsSensitiveAuditMetadata(t *testing.T) {
	for _, tc := range []struct {
		name        string
		body        []byte
		wantWarning string
	}{
		{
			name:        "nested raw password field",
			body:        []byte(`[{"action":"user.update","beforeValue":{"password":"raw-password-value"}}]`),
			wantWarning: restoreAuditEventsPath + " entry 0 contains unredacted audit metadata field beforeValue.password",
		},
		{
			name:        "prefixed token field",
			body:        []byte(`[{"action":"token.rotate","afterValue":{"previousApiToken":"rotated-by-custody"}}]`),
			wantWarning: restoreAuditEventsPath + " entry 0 contains unredacted audit metadata field afterValue.previousApiToken",
		},
		{
			name:        "sensitive token payload",
			body:        []byte(`[{"action":"token.issue","afterValue":{"note":"issued ` + `hexdns_tok_` + `fixture"}}]`),
			wantWarning: restoreAuditEventsPath + " entry 0 contains sensitive audit metadata value at afterValue.note",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			manifest := models.BackupManifest{
				ManifestVersion:  ManifestVersion,
				Product:          "HexDNS Airgap",
				ProductVersion:   "test",
				BackupNumber:     "BKP-sensitive-audit-metadata",
				CreatedAt:        "2026-07-28T00:00:00Z",
				Kind:             models.BackupKindFull,
				EncryptionStatus: "not_encrypted",
			}
			result, err := WriteArchive(dir, "backup-sensitive-audit-metadata", append(validReplaySafetyEntries(), Entry{
				Name: restoreAuditEventsPath,
				Body: tc.body,
				Kind: "audit-state",
			}), manifest)
			if err != nil {
				t.Fatalf("WriteArchive returned error: %v", err)
			}
			manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
			manifest.Artifacts = result.Artifacts

			rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
			preflight := rehearsal.ReplaySafetyPreflight
			if rehearsal.Status != "failed" || preflight == nil || preflight.Status != "passed" {
				t.Fatalf("sensitive audit metadata should fail after replay-safety passes, got result=%#v preflight=%#v", rehearsal, preflight)
			}
			warnings := strings.Join(rehearsal.Warnings, "\n")
			if !strings.Contains(warnings, "restore recovery metadata preflight") ||
				!strings.Contains(warnings, tc.wantWarning) ||
				!strings.Contains(rehearsal.Message, "recovery metadata") ||
				!strings.Contains(rehearsal.Message, "database replacement remains blocked") {
				t.Fatalf("sensitive audit metadata warning %q missing from %#v", tc.wantWarning, rehearsal)
			}
		})
	}
}

func TestRehearseRestoreArchiveAcceptsRedactedAuditMetadata(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-redacted-audit-metadata",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	result, err := WriteArchive(dir, "backup-redacted-audit-metadata", append(validReplaySafetyEntries(), Entry{
		Name: restoreAuditEventsPath,
		Body: []byte(`[{"action":"user.update","beforeValue":{"password":"[REDACTED]"},"eventHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","previousHash":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]`),
		Kind: "audit-state",
	}), manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts

	rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
	if rehearsal.Status != "succeeded" || rehearsal.ReplaySafetyPreflight == nil || rehearsal.ReplaySafetyPreflight.Status != "passed" {
		t.Fatalf("redacted audit metadata should not block restore rehearsal, got %#v", rehearsal)
	}
	if strings.Contains(strings.Join(rehearsal.Warnings, "\n"), "audit metadata") {
		t.Fatalf("redacted audit metadata produced unexpected warning: %#v", rehearsal.Warnings)
	}
}

func TestRehearseRestoreArchiveAcceptsRedactedTSIGMetadata(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-redacted-tsig-metadata",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	result, err := WriteArchive(dir, "backup-redacted-tsig-metadata", append(validReplaySafetyEntries(), Entry{
		Name: restoreTSIGKeysPath,
		Body: []byte(`[{"id":"tsig-1","name":"ok","secret":"[REDACTED]","secretPreview":"[REDACTED]","secretRedacted":"[REDACTED]"}]`),
		Kind: "tsig-state",
	}), manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts

	rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
	if rehearsal.Status != "succeeded" || rehearsal.ReplaySafetyPreflight == nil || rehearsal.ReplaySafetyPreflight.Status != "passed" {
		t.Fatalf("redacted TSIG metadata should not block restore rehearsal, got %#v", rehearsal)
	}
	if strings.Contains(strings.Join(rehearsal.Warnings, "\n"), "TSIG") {
		t.Fatalf("redacted TSIG metadata produced unexpected warnings: %#v", rehearsal.Warnings)
	}
}

func TestRehearseRestoreArchiveFailsPrivateDNSSECMetadata(t *testing.T) {
	for _, tc := range []struct {
		name        string
		path        string
		body        []byte
		wantWarning string
	}{
		{
			name:        "dnssec key private field",
			path:        restoreDNSSECKeysPath,
			body:        []byte(`[{"zoneId":"zone-1","dnskey":"public-dnskey","privateKey":"raw-dnssec-private-key"}]`),
			wantWarning: restoreDNSSECKeysPath + " entry 0 contains private DNSSEC metadata field privateKey",
		},
		{
			name:        "dnssec key prefixed private field",
			path:        restoreDNSSECKeysPath,
			body:        []byte(`[{"zoneId":"zone-1","dnskey":"public-dnskey","kskPrivateKey":"redacted-by-external-kms"}]`),
			wantWarning: restoreDNSSECKeysPath + " entry 0 contains private DNSSEC metadata field kskPrivateKey",
		},
		{
			name:        "trust anchor private payload",
			path:        restoreDNSSECTrustAnchorsPath,
			body:        []byte(`[{"zoneId":"zone-1","ds":"public-ds","metadata":{"note":"-----BEGIN PRIVATE` + ` KEY-----\nraw\n-----END PRIVATE` + ` KEY-----"}}]`),
			wantWarning: restoreDNSSECTrustAnchorsPath + " entry 0 contains private DNSSEC metadata value at metadata.note",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			manifest := models.BackupManifest{
				ManifestVersion:  ManifestVersion,
				Product:          "HexDNS Airgap",
				ProductVersion:   "test",
				BackupNumber:     "BKP-private-dnssec-metadata",
				CreatedAt:        "2026-07-28T00:00:00Z",
				Kind:             models.BackupKindFull,
				EncryptionStatus: "not_encrypted",
			}
			result, err := WriteArchive(dir, "backup-private-dnssec-metadata", append(validReplaySafetyEntries(), Entry{
				Name: tc.path,
				Body: tc.body,
				Kind: "dnssec-state",
			}), manifest)
			if err != nil {
				t.Fatalf("WriteArchive returned error: %v", err)
			}
			manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
			manifest.Artifacts = result.Artifacts

			rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
			preflight := rehearsal.ReplaySafetyPreflight
			if rehearsal.Status != "failed" || preflight == nil || preflight.Status != "passed" {
				t.Fatalf("private DNSSEC metadata should fail after replay-safety passes, got result=%#v preflight=%#v", rehearsal, preflight)
			}
			warnings := strings.Join(rehearsal.Warnings, "\n")
			if !strings.Contains(warnings, "restore recovery metadata preflight") ||
				!strings.Contains(warnings, tc.wantWarning) ||
				!strings.Contains(rehearsal.Message, "recovery metadata") ||
				!strings.Contains(rehearsal.Message, "database replacement remains blocked") {
				t.Fatalf("private DNSSEC metadata warning %q missing from %#v", tc.wantWarning, rehearsal)
			}
		})
	}
}

func TestRehearseRestoreArchiveAcceptsPublicDNSSECMetadata(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-public-dnssec-metadata",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	result, err := WriteArchive(dir, "backup-public-dnssec-metadata", append(validReplaySafetyEntries(),
		Entry{
			Name: restoreDNSSECKeysPath,
			Body: []byte(`[{"zoneId":"zone-1","keyType":"ksk","algorithm":"ECDSAP256SHA256","keyTag":12345,"dnskey":"257 3 13 public","ds":"12345 13 2 public","status":"active","active":true}]`),
			Kind: "dnssec-state",
		},
		Entry{
			Name: restoreDNSSECTrustAnchorsPath,
			Body: []byte(`[{"zoneId":"zone-1","zoneName":"corp.internal.","name":"corp.internal.","type":"DS","dnskey":"257 3 13 public","ds":"12345 13 2 public","status":"published"}]`),
			Kind: "dnssec-state",
		},
	), manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts

	rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
	if rehearsal.Status != "succeeded" || rehearsal.ReplaySafetyPreflight == nil || rehearsal.ReplaySafetyPreflight.Status != "passed" {
		t.Fatalf("public DNSSEC metadata should not block restore rehearsal, got %#v", rehearsal)
	}
	if strings.Contains(strings.Join(rehearsal.Warnings, "\n"), "private DNSSEC") {
		t.Fatalf("public DNSSEC metadata produced private-material warning: %#v", rehearsal.Warnings)
	}
}

func TestRehearseRestoreArchiveFailsIncompleteSigningKeyMetadata(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-incomplete-signing-metadata",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	result, err := WriteArchive(dir, "backup-incomplete-signing-metadata", append(validReplaySafetyEntries(), Entry{
		Name: restoreSigningKeyMetadataPath,
		Body: []byte(`{}`),
		Kind: "signing-key-metadata",
	}), manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts

	rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
	preflight := rehearsal.ReplaySafetyPreflight
	if rehearsal.Status != "failed" || preflight == nil || preflight.Status != "passed" {
		t.Fatalf("incomplete signing-key metadata should fail after replay-safety passes, got result=%#v preflight=%#v", rehearsal, preflight)
	}
	warnings := strings.Join(rehearsal.Warnings, "\n")
	for _, want := range []string{
		"restore recovery metadata preflight",
		restoreSigningKeyMetadataPath + " must include boolean enabled",
		restoreSigningKeyMetadataPath + " must include non-empty status",
		restoreSigningKeyMetadataPath + " must include non-negative trustedPublicKeyCount",
		restoreSigningKeyMetadataPath + " must include non-negative overlapKeyCount",
	} {
		if !strings.Contains(warnings, want) {
			t.Fatalf("incomplete signing-key metadata warning %q missing from %#v", want, rehearsal.Warnings)
		}
	}
	if !strings.Contains(rehearsal.Message, "recovery metadata") || !strings.Contains(rehearsal.Message, "database replacement remains blocked") {
		t.Fatalf("incomplete signing-key metadata should preserve destructive boundary, got %#v", rehearsal)
	}
}

func TestRehearseRestoreArchiveFailsContradictorySigningKeyMetadata(t *testing.T) {
	for _, tc := range []struct {
		name        string
		body        []byte
		wantWarning string
	}{
		{
			name: "enabled with no trusted keys",
			body: []byte(`{
				"enabled": true,
				"status": "active",
				"activeKeyId": "sha256:abc",
				"trustedPublicKeyCount": 0,
				"overlapKeyCount": 0
			}`),
			wantWarning: restoreSigningKeyMetadataPath + " enabled metadata must include at least one trusted public key",
		},
		{
			name: "disabled with active state",
			body: []byte(`{
				"enabled": false,
				"status": "active",
				"activeKeyId": "sha256:abc",
				"trustedPublicKeyCount": 1,
				"overlapKeyCount": 0
			}`),
			wantWarning: restoreSigningKeyMetadataPath + " disabled metadata status must be disabled",
		},
		{
			name: "active with overlap keys",
			body: []byte(`{
				"enabled": true,
				"status": "active",
				"activeKeyId": "sha256:abc",
				"trustedPublicKeyCount": 2,
				"overlapKeyCount": 1
			}`),
			wantWarning: restoreSigningKeyMetadataPath + " active metadata must have zero overlapKeyCount",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			manifest := models.BackupManifest{
				ManifestVersion:  ManifestVersion,
				Product:          "HexDNS Airgap",
				ProductVersion:   "test",
				BackupNumber:     "BKP-contradictory-signing-metadata",
				CreatedAt:        "2026-07-28T00:00:00Z",
				Kind:             models.BackupKindFull,
				EncryptionStatus: "not_encrypted",
			}
			result, err := WriteArchive(dir, "backup-contradictory-signing-metadata", append(validReplaySafetyEntries(), Entry{
				Name: restoreSigningKeyMetadataPath,
				Body: tc.body,
				Kind: "signing-key-metadata",
			}), manifest)
			if err != nil {
				t.Fatalf("WriteArchive returned error: %v", err)
			}
			manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
			manifest.Artifacts = result.Artifacts

			rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
			preflight := rehearsal.ReplaySafetyPreflight
			if rehearsal.Status != "failed" || preflight == nil || preflight.Status != "passed" {
				t.Fatalf("contradictory signing-key metadata should fail after replay-safety passes, got result=%#v preflight=%#v", rehearsal, preflight)
			}
			warnings := strings.Join(rehearsal.Warnings, "\n")
			if !strings.Contains(warnings, "restore recovery metadata preflight") ||
				!strings.Contains(warnings, tc.wantWarning) ||
				!strings.Contains(rehearsal.Message, "recovery metadata") ||
				!strings.Contains(rehearsal.Message, "database replacement remains blocked") {
				t.Fatalf("contradictory signing-key metadata warning %q missing from %#v", tc.wantWarning, rehearsal)
			}
		})
	}
}

func TestRehearseRestoreArchiveFailsPrivateSigningKeyMetadata(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-private-signing-metadata",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	privateKeyMarker := "-----BEGIN PRIVATE" + " KEY-----"
	result, err := WriteArchive(dir, "backup-private-signing-metadata", append(validReplaySafetyEntries(), Entry{
		Name: restoreSigningKeyMetadataPath,
		Body: []byte(`{
			"enabled": true,
			"status": "active",
			"activeKeyId": "sha256:abc",
			"trustedPublicKeyCount": 1,
			"overlapKeyCount": 0,
			"privateKeyFile": "/run/secrets/desired-state.key",
			"trustedPublicKeys": [{"keyId": "sha256:abc", "publicKey": "` + privateKeyMarker + `"}]
		}`),
		Kind: "signing-key-metadata",
	}), manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts

	rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
	preflight := rehearsal.ReplaySafetyPreflight
	if rehearsal.Status != "failed" || preflight == nil || preflight.Status != "passed" {
		t.Fatalf("private signing-key metadata should fail after replay-safety passes, got result=%#v preflight=%#v", rehearsal, preflight)
	}
	warnings := strings.Join(rehearsal.Warnings, "\n")
	for _, want := range []string{
		"restore recovery metadata preflight",
		restoreSigningKeyMetadataPath + " contains local/private signing metadata field privateKeyFile",
		restoreSigningKeyMetadataPath + " contains private signing metadata value at trustedPublicKeys[0].publicKey",
	} {
		if !strings.Contains(warnings, want) {
			t.Fatalf("private signing-key metadata warning %q missing from %#v", want, rehearsal.Warnings)
		}
	}
	if !strings.Contains(rehearsal.Message, "recovery metadata") || !strings.Contains(rehearsal.Message, "database replacement remains blocked") {
		t.Fatalf("private signing-key metadata should preserve destructive boundary, got %#v", rehearsal)
	}
}

func TestRehearseRestoreArchiveFailsAlternatePrivateSigningKeyPEM(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-alternate-private-signing-pem",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	privateKeyMarker := "-----BEGIN RSA PRIVATE" + " KEY-----"
	result, err := WriteArchive(dir, "backup-alternate-private-signing-pem", append(validReplaySafetyEntries(), Entry{
		Name: restoreSigningKeyMetadataPath,
		Body: []byte(`{
			"enabled": true,
			"status": "active",
			"activeKeyId": "sha256:abc",
			"trustedPublicKeyCount": 1,
			"overlapKeyCount": 0,
			"trustedPublicKeys": [{"keyId": "sha256:abc", "publicKey": "` + privateKeyMarker + `"}]
		}`),
		Kind: "signing-key-metadata",
	}), manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts

	rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
	preflight := rehearsal.ReplaySafetyPreflight
	if rehearsal.Status != "failed" || preflight == nil || preflight.Status != "passed" {
		t.Fatalf("alternate private signing-key PEM should fail after replay-safety passes, got result=%#v preflight=%#v", rehearsal, preflight)
	}
	warnings := strings.Join(rehearsal.Warnings, "\n")
	if !strings.Contains(warnings, restoreSigningKeyMetadataPath+" contains private signing metadata value at trustedPublicKeys[0].publicKey") {
		t.Fatalf("alternate private signing-key PEM warning missing from %#v", rehearsal.Warnings)
	}
	if !strings.Contains(rehearsal.Message, "recovery metadata") || !strings.Contains(rehearsal.Message, "database replacement remains blocked") {
		t.Fatalf("alternate private signing-key PEM should preserve destructive boundary, got %#v", rehearsal)
	}
}

func TestRehearseRestoreArchiveAcceptsPublicSigningKeyMetadata(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-public-signing-metadata",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	result, err := WriteArchive(dir, "backup-public-signing-metadata", append(validReplaySafetyEntries(), Entry{
		Name: restoreSigningKeyMetadataPath,
		Body: []byte(`{
			"enabled": true,
			"status": "overlap_staged",
			"activeKeyId": "sha256:abc",
			"trustedPublicKeyCount": 2,
			"overlapKeyCount": 1,
			"trustedPublicKeys": [
				{"keyId": "sha256:abc", "publicKey": "ZmFrZS1wdWJsaWMta2V5LTE="},
				{"keyId": "sha256:def", "publicKey": "ZmFrZS1wdWJsaWMta2V5LTI="}
			]
		}`),
		Kind: "signing-key-metadata",
	}), manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts

	rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
	if rehearsal.Status != "succeeded" || rehearsal.ReplaySafetyPreflight == nil || rehearsal.ReplaySafetyPreflight.Status != "passed" {
		t.Fatalf("public signing-key metadata should not block restore rehearsal, got %#v", rehearsal)
	}
	if strings.Contains(strings.Join(rehearsal.Warnings, "\n"), "signing metadata") {
		t.Fatalf("public signing-key metadata produced private-material warning: %#v", rehearsal.Warnings)
	}
}

func TestRehearseRestoreArchiveFailsBlockedReplaySafetyMetadata(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-replay-safety-blocked",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	result, err := WriteArchive(dir, "backup-replay-safety-blocked", []Entry{
		{Name: restoreZoneDesiredStatesPath, Body: []byte(`{`), Kind: "restore-safety-state"},
		PlainJSONEntry(restoreNodeDesiredStatesPath, []RestoreSafetyNodeSnapshot{}, "restore-safety-state"),
	}, manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts

	rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
	preflight := rehearsal.ReplaySafetyPreflight
	if rehearsal.Status != "failed" || preflight == nil || preflight.Status != "blocked" || preflight.RequiredMetadataPresent {
		t.Fatalf("blocked replay-safety metadata should fail restore rehearsal, got result=%#v preflight=%#v", rehearsal, preflight)
	}
	if !strings.Contains(strings.Join(rehearsal.Warnings, "\n"), "restore replay-safety preflight") {
		t.Fatalf("blocked replay-safety rehearsal should expose preflight warnings, got %#v", rehearsal.Warnings)
	}
	if !strings.Contains(rehearsal.Message, "replay-safety metadata") || !strings.Contains(rehearsal.Message, "database replacement remains blocked") {
		t.Fatalf("blocked replay-safety message should preserve destructive boundary, got %#v", rehearsal)
	}
}

func TestRehearseRestoreArchiveFailsIncompletePresentReplaySafetyMetadata(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-replay-safety-incomplete",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	result, err := WriteArchive(dir, "backup-replay-safety-incomplete", []Entry{
		PlainJSONEntry(restoreZoneDesiredStatesPath, []RestoreSafetyZoneSnapshot{{
			ZoneID:   "zone-1",
			ZoneName: "corp.internal.",
			Managed:  true,
		}}, "restore-safety-state"),
		PlainJSONEntry(restoreNodeDesiredStatesPath, []RestoreSafetyNodeSnapshot{{
			NodeID:     "node-1",
			Generation: 1,
		}}, "restore-safety-state"),
	}, manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts

	rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
	preflight := rehearsal.ReplaySafetyPreflight
	if rehearsal.Status != "failed" || preflight == nil || preflight.Status != "blocked" || preflight.RequiredMetadataPresent {
		t.Fatalf("incomplete replay-safety metadata should fail restore rehearsal, got result=%#v preflight=%#v", rehearsal, preflight)
	}
	warnings := strings.Join(rehearsal.Warnings, "\n")
	if !strings.Contains(warnings, "no zone desired-state snapshot has a positive generation and desired hash") ||
		!strings.Contains(warnings, "zone delivery fence epoch and token metadata is incomplete") {
		t.Fatalf("incomplete replay-safety rehearsal should explain missing high-water fields, got %#v", rehearsal.Warnings)
	}
	if !strings.Contains(rehearsal.Message, "replay-safety metadata") || !strings.Contains(rehearsal.Message, "database replacement remains blocked") {
		t.Fatalf("incomplete replay-safety message should preserve destructive boundary, got %#v", rehearsal)
	}
}

func validReplaySafetyEntries() []Entry {
	zoneStates := []RestoreSafetyZoneSnapshot{{
		ZoneID:          "zone-1",
		ZoneName:        "corp.internal.",
		ZoneGeneration:  7,
		DesiredZoneHash: strings.Repeat("a", 64),
		Managed:         true,
	}}
	nodeStates := []RestoreSafetyNodeSnapshot{{
		NodeID:     "node-1",
		Generation: 9,
		ZoneDeliveryFences: []models.DesiredStateZoneDeliveryFence{{
			ZoneID:          "zone-1",
			ZoneName:        "corp.internal.",
			ZoneGeneration:  7,
			DesiredZoneHash: strings.Repeat("a", 64),
			ZoneEpoch:       2,
			RecoveryEpoch:   3,
			FencingToken:    4,
		}},
	}}
	return []Entry{
		PlainJSONEntry(restoreZoneDesiredStatesPath, zoneStates, "restore-safety-state"),
		PlainJSONEntry(restoreNodeDesiredStatesPath, nodeStates, "restore-safety-state"),
	}
}

func validRecoveryMetadataEntries() []Entry {
	return []Entry{
		PlainJSONEntry(restoreAuditEventsPath, []map[string]any{}, "audit-state"),
		PlainJSONEntry(restoreTSIGKeysPath, []map[string]any{{
			"id":             "tsig-1",
			"name":           "transfer-key.",
			"algorithm":      "hmac-sha256",
			"secret":         "[REDACTED]",
			"secretPreview":  "[REDACTED]",
			"secretRedacted": true,
		}}, "tsig-state"),
		PlainJSONEntry(restoreDNSSECStatusPath, []map[string]any{}, "dnssec-state"),
		PlainJSONEntry(restoreDNSSECKeysPath, []map[string]any{}, "dnssec-state"),
		PlainJSONEntry(restoreDNSSECTrustAnchorsPath, []map[string]any{}, "dnssec-state"),
		PlainJSONEntry(restoreSigningKeyMetadataPath, map[string]any{
			"enabled":               false,
			"status":                "disabled",
			"trustedPublicKeyCount": 0,
			"overlapKeyCount":       0,
		}, "signing-key-metadata"),
		PlainJSONEntry(restoreAgentJournalPolicyPath, map[string]any{
			"managerBackupContainsAgentJournal": false,
			"policy":                            "Agent local journals remain node-local and must be collected separately for destructive restore.",
			"requiredNodeLocalArtifacts":        requiredAgentJournalArtifacts,
		}, "agent-journal-policy"),
		PlainJSONEntry(restorePostRestorePolicyPath, map[string]any{
			"databaseReplacementBlocked":        true,
			"recoveryEpochAssignmentRequired":   true,
			"postRestoreReconciliationRequired": true,
			"authoritativeObservationRequired":  true,
			"staleWriterRejectionRequired":      true,
			"forwardRecoveryGenerationRequired": true,
			"policy":                            "Database replacement remains blocked until the exact destructive restore blockers and proof contract are satisfied in order.",
			"destructiveRestoreBlockers":        destructiveRestoreBlockers,
			"requiredDestructiveRestoreProofs":  requiredDestructiveRestoreProofs,
			"requiredPostRestoreControls":       requiredPostRestoreControls,
		}, "post-restore-reconciliation-policy"),
	}
}

func TestPlanRestoreRequiresRecoveryMetadataArtifacts(t *testing.T) {
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-legacy",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
		Artifacts: []models.BackupArtifact{
			{Path: restoreZoneDesiredStatesPath, Kind: "restore-safety-state", ChecksumSHA256: strings.Repeat("1", 64)},
			{Path: restoreNodeDesiredStatesPath, Kind: "restore-safety-state", ChecksumSHA256: strings.Repeat("2", 64)},
		},
	}

	plan := PlanRestore(manifest, false)
	if restoreStepStatus(plan, "pre-restore-backup") != "blocked" {
		t.Fatalf("pre-restore-backup should be blocked while execution is disabled: %#v", plan.Steps)
	}
	if !strings.Contains(strings.Join(plan.Warnings, "\n"), "restore execution is disabled") {
		t.Fatalf("expected restore execution disabled warning in incomplete manifest plan: %#v", plan.Warnings)
	}
	if !plan.RestoreRehearsalRequired || plan.LatestRehearsalStatus != "not_rehearsed" {
		t.Fatalf("restore plan should not mark backup restore-proven without a rehearsal: %#v", plan)
	}
	if restoreStepStatus(plan, "verify-replay-safety-metadata") != "planned" {
		t.Fatalf("expected replay-safety step to remain planned when replay artifacts exist, got %#v", plan.Steps)
	}
	if restoreStepStatus(plan, "verify-recovery-metadata-artifacts") != "blocked" {
		t.Fatalf("expected recovery metadata step to block legacy backup, got %#v", plan.Steps)
	}
	if !strings.Contains(strings.Join(plan.Warnings, "\n"), "manager/audit-events.json") {
		t.Fatalf("expected missing recovery metadata warning, got %#v", plan.Warnings)
	}

	manifest.Artifacts = nil
	preflightKinds := append([]restoreRequiredArtifactKind{}, restoreReplaySafetyArtifactKinds...)
	preflightKinds = append(preflightKinds, restoreRecoveryMetadataArtifactKinds...)
	for index, required := range preflightKinds {
		manifest.Artifacts = append(manifest.Artifacts, models.BackupArtifact{
			Path:           required.path,
			Kind:           required.kind,
			ChecksumSHA256: strings.Repeat(fmt.Sprintf("%x", index+1), 64),
		})
	}
	plan = PlanRestore(manifest, false)
	if restoreStepStatus(plan, "verify-recovery-metadata-artifacts") != "planned" {
		t.Fatalf("expected complete recovery metadata step to be planned, got %#v", plan.Steps)
	}
	for _, warning := range plan.Warnings {
		if strings.Contains(warning, "missing restore recovery metadata") {
			t.Fatalf("complete manifest should not warn about missing recovery metadata: %#v", plan.Warnings)
		}
	}
	for _, blocked := range []string{"assign-recovery-epoch", "restore-reconciliation", "reject-stale-writers-after-restore", "forward-recovery-generation"} {
		if restoreStepStatus(plan, blocked) != "blocked" {
			t.Fatalf("restore gate %s should remain blocked until destructive restore is implemented: %#v", blocked, plan.Steps)
		}
	}
}

func TestPlanRestoreBlocksMismatchedRecoveryMetadataArtifactKind(t *testing.T) {
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-mismatched-recovery-kind",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
		Artifacts: []models.BackupArtifact{
			{Path: restoreZoneDesiredStatesPath, Kind: "restore-safety-state", ChecksumSHA256: strings.Repeat("1", 64)},
			{Path: restoreNodeDesiredStatesPath, Kind: "restore-safety-state", ChecksumSHA256: strings.Repeat("2", 64)},
			{Path: restoreAuditEventsPath, Kind: "audit-state", ChecksumSHA256: strings.Repeat("3", 64)},
			{Path: restoreTSIGKeysPath, Kind: "tsig-state", ChecksumSHA256: strings.Repeat("4", 64)},
			{Path: restoreDNSSECStatusPath, Kind: "dnssec-state", ChecksumSHA256: strings.Repeat("5", 64)},
			{Path: restoreDNSSECKeysPath, Kind: "dnssec-state", ChecksumSHA256: strings.Repeat("6", 64)},
			{Path: restoreDNSSECTrustAnchorsPath, Kind: "dnssec-state", ChecksumSHA256: strings.Repeat("7", 64)},
			{Path: restoreSigningKeyMetadataPath, Kind: "signing-key-metadata", ChecksumSHA256: strings.Repeat("8", 64)},
			{Path: restoreAgentJournalPolicyPath, Kind: "manager-state", ChecksumSHA256: strings.Repeat("9", 64)},
			{Path: restorePostRestorePolicyPath, Kind: "post-restore-reconciliation-policy", ChecksumSHA256: strings.Repeat("a", 64)},
		},
	}

	plan := PlanRestore(manifest, true)
	if restoreStepStatus(plan, "verify-manifest") != "planned" {
		t.Fatalf("syntactically valid manifest should keep manifest verification planned, got %#v warnings=%#v", plan.Steps, plan.Warnings)
	}
	if restoreStepStatus(plan, "verify-replay-safety-metadata") != "planned" {
		t.Fatalf("valid replay-safety artifact kinds should remain planned, got %#v", plan.Steps)
	}
	if restoreStepStatus(plan, "verify-recovery-metadata-artifacts") != "blocked" {
		t.Fatalf("mismatched recovery metadata artifact kind should block recovery metadata step, got %#v warnings=%#v", plan.Steps, plan.Warnings)
	}
	warnings := strings.Join(plan.Warnings, "\n")
	if !strings.Contains(warnings, restoreAgentJournalPolicyPath) ||
		!strings.Contains(warnings, "agent-journal-policy") {
		t.Fatalf("mismatched recovery metadata kind warning missing from %#v", plan.Warnings)
	}
}

func TestPlanRestoreBlocksUnsupportedManifestVersion(t *testing.T) {
	manifest := models.BackupManifest{
		ManifestVersion:  "hexdns.backup/v0",
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-unsupported-manifest",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	for _, path := range restoreRecoveryMetadataArtifactPaths {
		manifest.Artifacts = append(manifest.Artifacts, models.BackupArtifact{Path: path})
	}

	plan := PlanRestore(manifest, true)
	if restoreStepStatus(plan, "verify-manifest") != "blocked" {
		t.Fatalf("unsupported manifest version should block manifest verification, got %#v", plan.Steps)
	}
	if !strings.Contains(strings.Join(plan.Warnings, "\n"), "backup manifest version is unsupported") {
		t.Fatalf("unsupported manifest version should be exposed in restore plan warnings, got %#v", plan.Warnings)
	}
	if plan.CanExecute || plan.DestructiveExecutionAvailable {
		t.Fatalf("unsupported manifest plan must not become executable, got %#v", plan)
	}
}

func TestPlanRestoreBlocksInvalidManifestIdentity(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*models.BackupManifest)
		want   string
	}{
		{
			name: "non-HexDNS product",
			mutate: func(manifest *models.BackupManifest) {
				manifest.Product = "AegisDNS Airgap"
			},
			want: "product",
		},
		{
			name: "blank product version",
			mutate: func(manifest *models.BackupManifest) {
				manifest.ProductVersion = ""
			},
			want: "productVersion",
		},
		{
			name: "blank backup number",
			mutate: func(manifest *models.BackupManifest) {
				manifest.BackupNumber = ""
			},
			want: "backupNumber",
		},
		{
			name: "malformed creation timestamp",
			mutate: func(manifest *models.BackupManifest) {
				manifest.CreatedAt = "2026-07-28 00:00:00"
			},
			want: "createdAt",
		},
		{
			name: "unsupported backup kind",
			mutate: func(manifest *models.BackupManifest) {
				manifest.Kind = models.BackupKindSupport
			},
			want: "kind",
		},
		{
			name: "unsupported encryption status",
			mutate: func(manifest *models.BackupManifest) {
				manifest.EncryptionStatus = "maybe"
			},
			want: "encryptionStatus",
		},
		{
			name: "padded section",
			mutate: func(manifest *models.BackupManifest) {
				manifest.Sections = []string{" manager-state "}
			},
			want: "sections",
		},
		{
			name: "control warning",
			mutate: func(manifest *models.BackupManifest) {
				manifest.Warnings = []string{"restore warning\x7f"}
			},
			want: "warnings",
		},
		{
			name: "metadata secret field",
			mutate: func(manifest *models.BackupManifest) {
				manifest.Metadata = map[string]any{"apiToken": "hexdns_tok_restore"}
			},
			want: "metadata",
		},
		{
			name: "metadata private value",
			mutate: func(manifest *models.BackupManifest) {
				manifest.Metadata = map[string]any{"restoreNote": "-----BEGIN " + "PRIVATE" + " KEY-----"}
			},
			want: "metadata",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			manifest := models.BackupManifest{
				ManifestVersion:  ManifestVersion,
				Product:          "HexDNS Airgap",
				ProductVersion:   "test",
				BackupNumber:     "BKP-invalid-manifest-identity",
				CreatedAt:        "2026-07-28T00:00:00Z",
				Kind:             models.BackupKindFull,
				EncryptionStatus: "not_encrypted",
				Artifacts:        []models.BackupArtifact{},
			}
			for _, path := range restoreRecoveryMetadataArtifactPaths {
				manifest.Artifacts = append(manifest.Artifacts, models.BackupArtifact{Path: path, ChecksumSHA256: strings.Repeat("a", 64)})
			}
			tc.mutate(&manifest)

			plan := PlanRestore(manifest, true)
			if restoreStepStatus(plan, "verify-manifest") != "blocked" {
				t.Fatalf("invalid manifest identity should block manifest verification, got %#v", plan.Steps)
			}
			if !strings.Contains(strings.Join(plan.Warnings, "\n"), tc.want) {
				t.Fatalf("restore plan warnings should mention %q, got %#v", tc.want, plan.Warnings)
			}
			if plan.CanExecute || plan.DestructiveExecutionAvailable {
				t.Fatalf("invalid manifest identity plan must not become executable, got %#v", plan)
			}
		})
	}
}

func TestPlanRestoreAcceptsBenignManifestMetadata(t *testing.T) {
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-benign-metadata",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
		Artifacts:        []models.BackupArtifact{},
		Sections:         []string{"manager-state"},
		Warnings:         []string{"backup archive is not encrypted"},
		Metadata: map[string]any{
			"format":                  "portable-json-plus-docs",
			"restoreExecutionDefault": "rehearsal-only",
			"backupEncryptionMode":    "disabled",
			"backupEncryptionKeyId":   "key-id-public",
		},
	}
	for _, path := range restoreRecoveryMetadataArtifactPaths {
		manifest.Artifacts = append(manifest.Artifacts, models.BackupArtifact{Path: path, ChecksumSHA256: strings.Repeat("a", 64)})
	}

	plan := PlanRestore(manifest, true)
	if restoreStepStatus(plan, "verify-manifest") != "planned" {
		t.Fatalf("benign manifest metadata should remain restorable, got %#v warnings=%#v", plan.Steps, plan.Warnings)
	}
}

func TestPlanRestoreBlocksInvalidArtifactMetadata(t *testing.T) {
	for _, tc := range []struct {
		name      string
		artifacts []models.BackupArtifact
		want      string
	}{
		{
			name: "unsafe path",
			artifacts: []models.BackupArtifact{
				{Path: "../manager/zones.json", ChecksumSHA256: strings.Repeat("1", 64)},
			},
			want: "unsafe path",
		},
		{
			name: "padded path",
			artifacts: []models.BackupArtifact{
				{Path: " manager/zones.json ", ChecksumSHA256: strings.Repeat("1", 64)},
			},
			want: "unsafe path",
		},
		{
			name: "duplicate path",
			artifacts: []models.BackupArtifact{
				{Path: "manager/zones.json", ChecksumSHA256: strings.Repeat("1", 64)},
				{Path: "manager/zones.json", ChecksumSHA256: strings.Repeat("2", 64)},
			},
			want: "duplicated",
		},
		{
			name: "name path mismatch",
			artifacts: []models.BackupArtifact{
				{Name: "manager/audit-events.json", Path: "manager/zones.json", ChecksumSHA256: strings.Repeat("1", 64)},
			},
			want: "name/path mismatch",
		},
		{
			name: "missing checksum",
			artifacts: []models.BackupArtifact{
				{Path: "manager/zones.json"},
			},
			want: "missing checksum",
		},
		{
			name: "malformed checksum",
			artifacts: []models.BackupArtifact{
				{Path: "manager/zones.json", ChecksumSHA256: strings.Repeat("z", 64)},
			},
			want: "invalid checksum",
		},
		{
			name: "padded checksum",
			artifacts: []models.BackupArtifact{
				{Path: "manager/zones.json", ChecksumSHA256: " " + strings.Repeat("1", 64)},
			},
			want: "invalid checksum",
		},
		{
			name: "negative size",
			artifacts: []models.BackupArtifact{
				{Path: "manager/zones.json", SizeBytes: -1, ChecksumSHA256: strings.Repeat("1", 64)},
			},
			want: "invalid size",
		},
		{
			name: "excessive size",
			artifacts: []models.BackupArtifact{
				{Path: "manager/zones.json", SizeBytes: 1 << 60, ChecksumSHA256: strings.Repeat("1", 64)},
			},
			want: "invalid size",
		},
		{
			name: "padded kind",
			artifacts: []models.BackupArtifact{
				{Path: "manager/zones.json", Kind: " manager-state ", ChecksumSHA256: strings.Repeat("1", 64)},
			},
			want: "invalid kind",
		},
		{
			name: "padded id",
			artifacts: []models.BackupArtifact{
				{ID: " artifact-1 ", Path: "manager/zones.json", ChecksumSHA256: strings.Repeat("1", 64)},
			},
			want: "invalid id",
		},
		{
			name: "padded backup id",
			artifacts: []models.BackupArtifact{
				{BackupID: " backup-1 ", Path: "manager/zones.json", ChecksumSHA256: strings.Repeat("1", 64)},
			},
			want: "invalid backupId",
		},
		{
			name: "malformed created at",
			artifacts: []models.BackupArtifact{
				{Path: "manager/zones.json", CreatedAt: "2026-07-28 00:00:00", ChecksumSHA256: strings.Repeat("1", 64)},
			},
			want: "invalid createdAt",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manifest := models.BackupManifest{
				ManifestVersion:  ManifestVersion,
				Product:          "HexDNS Airgap",
				ProductVersion:   "test",
				BackupNumber:     "BKP-invalid-artifact-metadata",
				CreatedAt:        "2026-07-28T00:00:00Z",
				Kind:             models.BackupKindFull,
				EncryptionStatus: "not_encrypted",
				Artifacts:        tc.artifacts,
			}
			plan := PlanRestore(manifest, true)
			if restoreStepStatus(plan, "verify-manifest") != "blocked" {
				t.Fatalf("invalid artifact metadata should block manifest verification, got %#v", plan.Steps)
			}
			if !strings.Contains(strings.Join(plan.Warnings, "\n"), tc.want) {
				t.Fatalf("restore plan warnings should mention %q, got %#v", tc.want, plan.Warnings)
			}
		})
	}
}

func TestPlanRestoreBlocksMalformedArchiveChecksum(t *testing.T) {
	for _, tc := range []struct {
		name            string
		archiveChecksum string
	}{
		{name: "non_hex", archiveChecksum: strings.Repeat("z", 64)},
		{name: "padded", archiveChecksum: " " + strings.Repeat("1", 64)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manifest := models.BackupManifest{
				ManifestVersion:       ManifestVersion,
				Product:               "HexDNS Airgap",
				ProductVersion:        "test",
				BackupNumber:          "BKP-MALFORMED-ARCHIVE-CHECKSUM",
				CreatedAt:             "2026-07-28T00:00:00Z",
				Kind:                  models.BackupKindFull,
				EncryptionStatus:      "not_encrypted",
				ArchiveChecksumSHA256: tc.archiveChecksum,
				Artifacts:             []models.BackupArtifact{},
			}
			for _, path := range restoreRecoveryMetadataArtifactPaths {
				manifest.Artifacts = append(manifest.Artifacts, models.BackupArtifact{Path: path, ChecksumSHA256: strings.Repeat("a", 64)})
			}

			plan := PlanRestore(manifest, true)
			if restoreStepStatus(plan, "verify-manifest") != "blocked" {
				t.Fatalf("malformed archive checksum should block manifest verification, got %#v", plan.Steps)
			}
			if !strings.Contains(strings.Join(plan.Warnings, "\n"), "archive checksum") {
				t.Fatalf("malformed archive checksum should be exposed in restore plan warnings, got %#v", plan.Warnings)
			}
			if plan.CanExecute || plan.DestructiveExecutionAvailable {
				t.Fatalf("malformed archive checksum plan must not become executable, got %#v", plan)
			}
		})
	}
}

func TestPlanRestoreBlocksInvalidBackupJobArchiveChecksum(t *testing.T) {
	for _, tc := range []struct {
		name     string
		checksum string
	}{
		{name: "missing", checksum: ""},
		{name: "non_hex", checksum: strings.Repeat("z", 64)},
		{name: "padded", checksum: " " + strings.Repeat("1", 64)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manifest := models.BackupManifest{
				ManifestVersion:  ManifestVersion,
				Product:          "HexDNS Airgap",
				ProductVersion:   "test",
				BackupNumber:     "BKP-INVALID-JOB-CHECKSUM",
				CreatedAt:        "2026-07-28T00:00:00Z",
				Kind:             models.BackupKindFull,
				EncryptionStatus: "not_encrypted",
				Artifacts:        []models.BackupArtifact{},
			}
			for _, path := range restoreRecoveryMetadataArtifactPaths {
				manifest.Artifacts = append(manifest.Artifacts, models.BackupArtifact{Path: path, ChecksumSHA256: strings.Repeat("a", 64)})
			}

			plan := PlanRestore(manifest, true, tc.checksum)
			if restoreStepStatus(plan, "verify-archive-checksum") != "blocked" {
				t.Fatalf("invalid backup job checksum should block archive checksum verification, got %#v", plan.Steps)
			}
			if restoreStepStatus(plan, "verify-manifest") != "planned" {
				t.Fatalf("valid manifest should remain planned while job checksum is invalid, got %#v", plan.Steps)
			}
			if !strings.Contains(strings.Join(plan.Warnings, "\n"), "backup job archive checksum") {
				t.Fatalf("invalid backup job checksum should be exposed in restore plan warnings, got %#v", plan.Warnings)
			}
			if plan.CanExecute || plan.DestructiveExecutionAvailable {
				t.Fatalf("invalid backup job checksum plan must not become executable, got %#v", plan)
			}
		})
	}
}

func TestPlanRestoreWithExecutionDisabledMarksRehearsalOnly(t *testing.T) {
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-exec-disabled",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
		Artifacts:        []models.BackupArtifact{},
	}
	for _, path := range restoreRecoveryMetadataArtifactPaths {
		manifest.Artifacts = append(manifest.Artifacts, models.BackupArtifact{Path: path})
	}
	plan := PlanRestore(manifest, false)
	if plan.ExecutionEnabled {
		t.Fatalf("restore execution should remain disabled for rehearsal-only mode: %#v", plan)
	}
	if plan.CanExecute {
		t.Fatalf("restore plan should remain execution-incompatible in non-destructive mode: %#v", plan)
	}
	if restoreStepStatus(plan, "pre-restore-backup") != "blocked" {
		t.Fatalf("pre-restore-backup should be blocked while execution is disabled: %#v", plan.Steps)
	}
	if !strings.Contains(strings.Join(plan.Warnings, "\n"), "restore execution is disabled") {
		t.Fatalf("restore plan should expose disabled execution warning: %#v", plan.Warnings)
	}
}

func TestPlanRestoreExposesMachineReadableDestructiveRestoreProofs(t *testing.T) {
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-proof-contract",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
		Artifacts:        []models.BackupArtifact{},
	}
	for _, path := range restoreRecoveryMetadataArtifactPaths {
		manifest.Artifacts = append(manifest.Artifacts, models.BackupArtifact{Path: path})
	}

	encoded, err := json.Marshal(PlanRestore(manifest, true))
	if err != nil {
		t.Fatalf("marshal restore plan: %v", err)
	}
	var body map[string]any
	if err := json.Unmarshal(encoded, &body); err != nil {
		t.Fatalf("decode restore plan JSON: %v", err)
	}

	wantBlockers := []string{
		"physical-database-restore",
		"postgresql-wal-pitr",
		"isolated-restore-target",
		"destructive-database-replacement",
		"controlled-service-restart",
	}
	if got := stringSliceFromJSONForTest(body["destructiveRestoreBlockers"]); !reflect.DeepEqual(got, wantBlockers) {
		t.Fatalf("restore plan destructiveRestoreBlockers mismatch: got %#v want %#v body=%#v", got, wantBlockers, body)
	}

	wantProofs := []string{
		"successful-restore-rehearsal",
		"verified-pre-restore-backup",
		"assigned-recovery-epoch",
		"post-restore-manager-powerdns-reconciliation",
		"independent-authoritative-observation",
		"stale-writer-rejection",
		"forward-recovery-generation",
	}
	if got := stringSliceFromJSONForTest(body["requiredDestructiveRestoreProofs"]); !reflect.DeepEqual(got, wantProofs) {
		t.Fatalf("restore plan requiredDestructiveRestoreProofs mismatch: got %#v want %#v body=%#v", got, wantProofs, body)
	}
	if got := stringSliceFromJSONForTest(body["satisfiedDestructiveRestoreProofs"]); len(got) != 0 {
		t.Fatalf("new restore plan should not satisfy destructive restore proofs before rehearsal: got %#v body=%#v", got, body)
	}
	if got := stringSliceFromJSONForTest(body["missingDestructiveRestoreProofs"]); !reflect.DeepEqual(got, wantProofs) {
		t.Fatalf("restore plan missingDestructiveRestoreProofs mismatch before rehearsal: got %#v want %#v body=%#v", got, wantProofs, body)
	}
	wantControls := []string{
		"assign recovery epoch",
		"reconcile Manager database with PowerDNS state",
		"verify independent authoritative observations",
		"reject stale writers",
		"advance forward recovery generation",
	}
	if got := stringSliceFromJSONForTest(body["requiredPostRestoreControls"]); !reflect.DeepEqual(got, wantControls) {
		t.Fatalf("restore plan requiredPostRestoreControls mismatch: got %#v want %#v body=%#v", got, wantControls, body)
	}
}

func stringSliceFromJSONForTest(value any) []string {
	items, ok := stringSliceFromJSON(value)
	if !ok {
		return nil
	}
	return items
}

func TestRehearseRestoreArchiveRejectsManifestMismatch(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-rehearsal-mismatch",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	expected, err := WriteArchive(dir, "backup-expected", []Entry{
		TextEntry("manager/zones.json", `alpha`, "manager-state"),
	}, manifest)
	if err != nil {
		t.Fatalf("WriteArchive expected returned error: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = ""
	manifest.Artifacts = expected.Artifacts
	actual, err := WriteArchive(dir, "backup-actual", []Entry{
		TextEntry("manager/zones.json", `bravo`, "manager-state"),
	}, manifest)
	if err != nil {
		t.Fatalf("WriteArchive actual returned error: %v", err)
	}

	rehearsal := RehearseRestoreArchive(actual.ArchivePath, actual.ChecksumSHA256, manifest)
	if rehearsal.Status != "failed" || !strings.Contains(rehearsal.Message, "artifact") {
		t.Fatalf("expected manifest mismatch restore rehearsal failure, got %#v", rehearsal)
	}
}

func TestRehearseRestoreArchiveFailsManifestArtifactNamePathMismatch(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-artifact-name-path-mismatch",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	result, err := WriteArchive(dir, "backup-artifact-name-path-mismatch", validReplaySafetyEntries(), manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts
	manifest.Artifacts[0].Name = "manager/audit-events.json"

	rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
	if rehearsal.Status != "failed" {
		t.Fatalf("manifest artifact name/path mismatch should fail restore rehearsal, got %#v", rehearsal)
	}
	if !strings.Contains(rehearsal.Message, "artifact metadata") || !strings.Contains(strings.Join(rehearsal.Warnings, "\n"), "name/path mismatch") {
		t.Fatalf("manifest artifact name/path mismatch should report invalid artifact metadata, got %#v", rehearsal)
	}
}

func TestRehearseRestoreArchiveFailsPaddedManifestArtifactPath(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-padded-artifact-path",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	result, err := WriteArchive(dir, "backup-padded-artifact-path", validReplaySafetyEntries(), manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts
	manifest.Artifacts[0].Path = " " + manifest.Artifacts[0].Path + " "

	rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
	if rehearsal.Status != "failed" {
		t.Fatalf("padded manifest artifact path should fail restore rehearsal, got %#v", rehearsal)
	}
	if !strings.Contains(rehearsal.Message, "artifact metadata") || !strings.Contains(strings.Join(rehearsal.Warnings, "\n"), "unsafe path") {
		t.Fatalf("padded manifest artifact path should report invalid artifact metadata, got %#v", rehearsal)
	}
}

func TestRehearseRestoreArchiveFailsNegativeManifestArtifactSize(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-negative-artifact-size",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	result, err := WriteArchive(dir, "backup-negative-artifact-size", validReplaySafetyEntries(), manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts
	manifest.Artifacts[0].SizeBytes = -1

	rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
	if rehearsal.Status != "failed" {
		t.Fatalf("negative manifest artifact size should fail restore rehearsal, got %#v", rehearsal)
	}
	if !strings.Contains(rehearsal.Message, "artifact metadata") || !strings.Contains(strings.Join(rehearsal.Warnings, "\n"), "invalid size") {
		t.Fatalf("negative manifest artifact size should report invalid artifact metadata, got %#v", rehearsal)
	}
}

func TestRehearseRestoreArchiveFailsExcessiveManifestArtifactSize(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-excessive-artifact-size",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	result, err := WriteArchive(dir, "backup-excessive-artifact-size", validReplaySafetyEntries(), manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts
	manifest.Artifacts[0].SizeBytes = 1 << 60

	rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
	if rehearsal.Status != "failed" {
		t.Fatalf("excessive manifest artifact size should fail restore rehearsal, got %#v", rehearsal)
	}
	if !strings.Contains(rehearsal.Message, "artifact metadata") || !strings.Contains(strings.Join(rehearsal.Warnings, "\n"), "invalid size") {
		t.Fatalf("excessive manifest artifact size should report invalid artifact metadata, got %#v", rehearsal)
	}
}

func TestRehearseRestoreArchiveFailsMalformedManifestArtifactChecksum(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-malformed-artifact-checksum",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	result, err := WriteArchive(dir, "backup-malformed-artifact-checksum", validReplaySafetyEntries(), manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts
	manifest.Artifacts[0].ChecksumSHA256 = strings.Repeat("z", 64)

	rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
	if rehearsal.Status != "failed" {
		t.Fatalf("malformed manifest artifact checksum should fail restore rehearsal, got %#v", rehearsal)
	}
	if !strings.Contains(rehearsal.Message, "artifact metadata") || !strings.Contains(strings.Join(rehearsal.Warnings, "\n"), "invalid checksum") {
		t.Fatalf("malformed manifest artifact checksum should report invalid artifact metadata, got %#v", rehearsal)
	}
}

func TestRehearseRestoreArchiveFailsInvalidManifestArtifactKind(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-invalid-artifact-kind",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	result, err := WriteArchive(dir, "backup-invalid-artifact-kind", validReplaySafetyEntries(), manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts
	manifest.Artifacts[0].Kind = " restore-safety-state "

	rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
	if rehearsal.Status != "failed" {
		t.Fatalf("invalid manifest artifact kind should fail restore rehearsal, got %#v", rehearsal)
	}
	if !strings.Contains(rehearsal.Message, "artifact metadata") || !strings.Contains(strings.Join(rehearsal.Warnings, "\n"), "invalid kind") {
		t.Fatalf("invalid manifest artifact kind should report invalid artifact metadata, got %#v", rehearsal)
	}
}

func TestRehearseRestoreArchiveFailsInvalidManifestListMetadata(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*models.BackupManifest)
		want   string
	}{
		{
			name: "padded section",
			mutate: func(manifest *models.BackupManifest) {
				manifest.Sections = []string{" manager-state "}
			},
			want: "sections",
		},
		{
			name: "control warning",
			mutate: func(manifest *models.BackupManifest) {
				manifest.Warnings = []string{"restore warning\x7f"}
			},
			want: "warnings",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			manifest := models.BackupManifest{
				ManifestVersion:  ManifestVersion,
				Product:          "HexDNS Airgap",
				ProductVersion:   "test",
				BackupNumber:     "BKP-invalid-manifest-list-metadata",
				CreatedAt:        "2026-07-28T00:00:00Z",
				Kind:             models.BackupKindFull,
				EncryptionStatus: "not_encrypted",
			}
			result, err := WriteArchive(dir, "backup-invalid-manifest-list-metadata", validReplaySafetyEntries(), manifest)
			if err != nil {
				t.Fatalf("WriteArchive returned error: %v", err)
			}
			manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
			manifest.Artifacts = result.Artifacts
			tc.mutate(&manifest)

			rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
			if rehearsal.Status != "failed" {
				t.Fatalf("invalid manifest list metadata should fail restore rehearsal, got %#v", rehearsal)
			}
			if !strings.Contains(rehearsal.Message, "manifest identity") || !strings.Contains(strings.Join(rehearsal.Warnings, "\n"), tc.want) {
				t.Fatalf("invalid manifest list metadata should report %q, got %#v", tc.want, rehearsal)
			}
		})
	}
}

func TestRehearseRestoreArchiveFailsSensitiveManifestMetadata(t *testing.T) {
	tests := []struct {
		name     string
		metadata map[string]any
		want     string
	}{
		{
			name: "secret field",
			metadata: map[string]any{
				"apiToken": "hexdns_tok_restore",
			},
			want: "metadata",
		},
		{
			name: "nested private value",
			metadata: map[string]any{
				"restore": map[string]any{
					"note": "-----BEGIN " + "PRIVATE" + " KEY-----",
				},
			},
			want: "metadata",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			manifest := models.BackupManifest{
				ManifestVersion:  ManifestVersion,
				Product:          "HexDNS Airgap",
				ProductVersion:   "test",
				BackupNumber:     "BKP-sensitive-manifest-metadata",
				CreatedAt:        "2026-07-28T00:00:00Z",
				Kind:             models.BackupKindFull,
				EncryptionStatus: "not_encrypted",
				Metadata:         tc.metadata,
			}
			result, err := WriteArchive(dir, "backup-sensitive-manifest-metadata", validReplaySafetyEntries(), manifest)
			if err != nil {
				t.Fatalf("WriteArchive returned error: %v", err)
			}
			manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
			manifest.Artifacts = result.Artifacts

			rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
			if rehearsal.Status != "failed" {
				t.Fatalf("sensitive manifest metadata should fail restore rehearsal, got %#v", rehearsal)
			}
			if !strings.Contains(rehearsal.Message, "manifest identity") || !strings.Contains(strings.Join(rehearsal.Warnings, "\n"), tc.want) {
				t.Fatalf("sensitive manifest metadata should report %q, got %#v", tc.want, rehearsal)
			}
		})
	}
}

func TestRehearseRestoreArchiveFailsInvalidManifestArtifactIdentityMetadata(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*models.BackupArtifact)
		want   string
	}{
		{
			name: "padded id",
			mutate: func(artifact *models.BackupArtifact) {
				artifact.ID = " artifact-1 "
			},
			want: "invalid id",
		},
		{
			name: "padded backup id",
			mutate: func(artifact *models.BackupArtifact) {
				artifact.BackupID = " backup-1 "
			},
			want: "invalid backupId",
		},
		{
			name: "malformed created at",
			mutate: func(artifact *models.BackupArtifact) {
				artifact.CreatedAt = "2026-07-28 00:00:00"
			},
			want: "invalid createdAt",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			manifest := models.BackupManifest{
				ManifestVersion:  ManifestVersion,
				Product:          "HexDNS Airgap",
				ProductVersion:   "test",
				BackupNumber:     "BKP-invalid-artifact-identity",
				CreatedAt:        "2026-07-28T00:00:00Z",
				Kind:             models.BackupKindFull,
				EncryptionStatus: "not_encrypted",
			}
			result, err := WriteArchive(dir, "backup-invalid-artifact-identity", validReplaySafetyEntries(), manifest)
			if err != nil {
				t.Fatalf("WriteArchive returned error: %v", err)
			}
			manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
			manifest.Artifacts = result.Artifacts
			tc.mutate(&manifest.Artifacts[0])

			rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
			if rehearsal.Status != "failed" {
				t.Fatalf("invalid manifest artifact identity metadata should fail restore rehearsal, got %#v", rehearsal)
			}
			if !strings.Contains(rehearsal.Message, "artifact metadata") || !strings.Contains(strings.Join(rehearsal.Warnings, "\n"), tc.want) {
				t.Fatalf("invalid manifest artifact identity metadata should report %q, got %#v", tc.want, rehearsal)
			}
		})
	}
}

func TestRehearseRestoreArchiveFailsMalformedManifestArchiveChecksum(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-malformed-manifest-archive-checksum",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	result, err := WriteArchive(dir, "backup-malformed-manifest-archive-checksum", validReplaySafetyEntries(), manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = strings.Repeat("z", 64)
	manifest.Artifacts = result.Artifacts

	rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
	if rehearsal.Status != "failed" {
		t.Fatalf("malformed manifest archive checksum should fail restore rehearsal, got %#v", rehearsal)
	}
	warnings := strings.Join(rehearsal.Warnings, "\n")
	if !strings.Contains(rehearsal.Message, "checksum metadata") || !strings.Contains(warnings, "archive checksum is invalid") {
		t.Fatalf("malformed manifest archive checksum should report invalid checksum metadata, got %#v", rehearsal)
	}
	if strings.Contains(warnings, "checksum mismatch") {
		t.Fatalf("malformed manifest archive checksum should fail before mismatch comparison, got %#v", rehearsal)
	}
}

func TestRehearseRestoreArchiveFailsMalformedExpectedArchiveChecksum(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-malformed-expected-archive-checksum",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	result, err := WriteArchive(dir, "backup-malformed-expected-archive-checksum", validReplaySafetyEntries(), manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts

	rehearsal := RehearseRestoreArchive(result.ArchivePath, strings.Repeat("z", 64), manifest)
	if rehearsal.Status != "failed" {
		t.Fatalf("malformed expected archive checksum should fail restore rehearsal, got %#v", rehearsal)
	}
	warnings := strings.Join(rehearsal.Warnings, "\n")
	if !strings.Contains(rehearsal.Message, "checksum verification") || !strings.Contains(warnings, "backup job archive checksum is invalid") {
		t.Fatalf("malformed expected archive checksum should report invalid job checksum, got %#v", rehearsal)
	}
	if strings.Contains(warnings, "checksum mismatch") {
		t.Fatalf("malformed expected archive checksum should fail before mismatch comparison, got %#v", rehearsal)
	}
}

func TestRehearseRestoreArchiveFailsInvalidManifestIdentity(t *testing.T) {
	dir := t.TempDir()
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-invalid-manifest-identity",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	result, err := WriteArchive(dir, "backup-invalid-manifest-identity", validReplaySafetyEntries(), manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	manifest.ArchiveChecksumSHA256 = result.ChecksumSHA256
	manifest.Artifacts = result.Artifacts
	manifest.Product = "AegisDNS Airgap"

	rehearsal := RehearseRestoreArchive(result.ArchivePath, result.ChecksumSHA256, manifest)
	if rehearsal.Status != "failed" {
		t.Fatalf("invalid manifest identity should fail restore rehearsal, got %#v", rehearsal)
	}
	if !strings.Contains(rehearsal.Message, "manifest identity") || !strings.Contains(rehearsal.Message, "database replacement remains blocked") {
		t.Fatalf("invalid manifest identity should preserve destructive boundary, got %#v", rehearsal)
	}
	if !strings.Contains(strings.Join(rehearsal.Warnings, "\n"), "product") {
		t.Fatalf("invalid manifest identity warning should mention product, got %#v", rehearsal.Warnings)
	}
}

func TestRehearseRestoreArchiveVerifiesEncryptedManifestArtifactsWithConfiguredKey(t *testing.T) {
	dir := t.TempDir()
	manager := newBackupTestSecretsManager(t, dir, "restore-key")
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-encrypted",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "encrypted",
	}
	result, err := WriteArchive(dir, "backup-encrypted", []Entry{
		TextEntry("manager/zones.json", `{"name":"corp.internal"}`, "manager-state"),
		TextEntry("manager/audit.json", `[]`, "audit"),
	}, manifest)
	if err != nil {
		t.Fatalf("WriteArchive returned error: %v", err)
	}
	encryptedPath, encryptedChecksum, encryptedSize, err := EncryptArchive(result.ArchivePath, manager)
	if err != nil {
		t.Fatalf("EncryptArchive returned error: %v", err)
	}
	if encryptedPath == result.ArchivePath || encryptedChecksum == "" || encryptedSize == 0 {
		t.Fatalf("EncryptArchive did not return encrypted archive metadata: path=%q checksum=%q size=%d", encryptedPath, encryptedChecksum, encryptedSize)
	}
	manifest.ArchiveChecksumSHA256 = encryptedChecksum
	manifest.Artifacts = result.Artifacts

	withoutKey := RehearseRestoreArchive(encryptedPath, encryptedChecksum, manifest)
	if withoutKey.Status != "failed" || withoutKey.DecryptedArchiveValid {
		t.Fatalf("encrypted restore rehearsal without key should fail closed before artifact verification, got %#v", withoutKey)
	}
	withKey := RehearseRestoreArchive(encryptedPath, encryptedChecksum, manifest, manager)
	if withKey.Status != "succeeded" || !withKey.Rehearsal || !withKey.ArchiveChecksumValid || !withKey.DecryptedArchiveValid || withKey.VerifiedArtifacts != len(result.Artifacts) {
		t.Fatalf("expected successful encrypted restore rehearsal, got %#v", withKey)
	}
	if !strings.Contains(withKey.Message, "decrypted archive") || !strings.Contains(withKey.Message, "database replacement remains blocked") {
		t.Fatalf("encrypted restore rehearsal message should prove decryption and preserve destructive boundary: %#v", withKey)
	}
}

func newBackupTestSecretsManager(t *testing.T, dir string, keyID string) *secrets.Manager {
	t.Helper()
	keyFile := filepath.Join(dir, "backup.key")
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
		t.Fatalf("write backup key: %v", err)
	}
	manager, err := secrets.New(secrets.Config{Mode: secrets.ModeFileKey, KeyFile: keyFile, KeyID: keyID})
	if err != nil {
		t.Fatalf("create secrets manager: %v", err)
	}
	return manager
}

func TestWriteArchiveRejectsUnsafeAndDuplicateEntryNames(t *testing.T) {
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-invalid",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	for _, tc := range []struct {
		name string
		want string
	}{
		{name: "../outside.json", want: "invalid archive entry name"},
		{name: `..\\outside.json`, want: "invalid archive entry name"},
		{name: `C:\\outside.json`, want: "invalid archive entry name"},
		{name: "/absolute.json", want: "invalid archive entry name"},
		{name: "nested/../outside.json", want: "invalid archive entry name"},
		{name: "nested/./outside.json", want: "invalid archive entry name"},
		{name: "nested\x00.json", want: "invalid archive entry name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			_, err := WriteArchive(dir, "unsafe", []Entry{{Name: tc.name, Body: []byte("secret"), Kind: "test"}}, manifest)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("WriteArchive error = %v, want %q", err, tc.want)
			}
			if _, statErr := os.Stat(filepath.Join(dir, "unsafe.tar.gz")); !os.IsNotExist(statErr) {
				t.Fatalf("unsafe archive was created: %v", statErr)
			}
		})
	}

	dir := t.TempDir()
	_, err := WriteArchive(dir, "duplicate", []Entry{
		{Name: "manager/zones.json", Body: []byte("one"), Kind: "manager"},
		{Name: "manager/zones.json", Body: []byte("two"), Kind: "manager"},
	}, manifest)
	if err == nil || !strings.Contains(err.Error(), "duplicate archive entry name") {
		t.Fatalf("duplicate WriteArchive error = %v", err)
	}
}

func restoreStepStatus(plan models.RestorePlan, name string) string {
	for _, step := range plan.Steps {
		if step.Name == name {
			return step.Status
		}
	}
	return ""
}

func TestWriteArchiveRejectsUnsafeBaseNames(t *testing.T) {
	manifest := models.BackupManifest{
		ManifestVersion:  ManifestVersion,
		Product:          "HexDNS Airgap",
		ProductVersion:   "test",
		BackupNumber:     "BKP-invalid-base",
		CreatedAt:        "2026-07-28T00:00:00Z",
		Kind:             models.BackupKindFull,
		EncryptionStatus: "not_encrypted",
	}
	for _, name := range []string{"../outside", `..\\outside`, `C:\\outside`, "/absolute", "nested/name", "nested/../outside", "nested/./outside", "bad\x00name"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			_, err := WriteArchive(dir, name, []Entry{{Name: "manager/zones.json", Body: []byte("safe"), Kind: "manager"}}, manifest)
			if err == nil || !strings.Contains(err.Error(), "invalid archive base name") {
				t.Fatalf("WriteArchive error = %v, want invalid archive base name", err)
			}
			entries, readErr := os.ReadDir(dir)
			if readErr != nil {
				t.Fatalf("read archive directory: %v", readErr)
			}
			if len(entries) != 0 {
				t.Fatalf("unsafe base name created output: %#v", entries)
			}
		})
	}
}

func TestSanitizeRedactsTypedStructSecrets(t *testing.T) {
	type diagnostic struct {
		Username       string `json:"username"`
		PasswordHash   string `json:"passwordHash"`
		NodeCredential string `json:"nodeCredential"`
		Message        string `json:"message"`
		Nested         struct {
			APIKey string `json:"apiKey"`
		} `json:"nested"`
	}
	input := diagnostic{
		Username:       "admin",
		PasswordHash:   "hash-value",
		NodeCredential: "hexdns_node_secret",
		Message:        "contains hexdns-lab-admin-change-me marker",
	}
	input.Nested.APIKey = "lab-api-key"

	entry := JSONEntry("support/diagnostic.json", input, "support")
	body := string(entry.Body)
	if strings.Contains(body, "hash-value") || strings.Contains(body, "hexdns_node_secret") || strings.Contains(body, "lab-api-key") || strings.Contains(body, "hexdns-lab-admin-change-me") {
		t.Fatalf("sanitized JSON leaked secret-like content: %s", body)
	}
	if !strings.Contains(body, "[REDACTED]") {
		t.Fatalf("sanitized JSON did not contain redaction marker: %s", body)
	}
}
