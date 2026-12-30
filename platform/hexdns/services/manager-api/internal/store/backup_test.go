package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/models"
)

func validRestoreSucceededResultForTest() models.RestoreResult {
	return models.RestoreResult{
		Status:               "succeeded",
		Rehearsal:            true,
		ArchiveChecksumValid: true,
		ArtifactCount:        2,
		VerifiedArtifacts:    2,
		RecoveryMetadataPreflight: &models.RestoreRecoveryMetadataPreflight{
			Status:                                   "passed",
			RequiredMetadataPresent:                  true,
			AuditArtifactPresent:                     true,
			TSIGKeysArtifactPresent:                  true,
			DNSSECStatusArtifactPresent:              true,
			DNSSECKeysArtifactPresent:                true,
			DNSSECTrustAnchorsArtifactPresent:        true,
			SigningKeyMetadataArtifactPresent:        true,
			AgentJournalPolicyArtifactPresent:        true,
			PostRestoreReconciliationPolicyPresent:   true,
			RequiredPostRestoreControlsVerified:      true,
			DestructiveRestoreBlockersVerified:       true,
			RequiredDestructiveRestoreProofsVerified: true,
			VerifiedRecoveryMetadataArtifactCount:    8,
			RequiredRecoveryMetadataArtifactCount:    8,
		},
		ReplaySafetyPreflight: &models.RestoreReplaySafetyPreflight{
			Status:                          "passed",
			RequiredMetadataPresent:         true,
			ZoneDesiredStateArtifactPresent: true,
			NodeDesiredStateArtifactPresent: true,
			ZoneDesiredStateCount:           1,
			ZoneDesiredStateGenerationCount: 1,
			NodeDesiredStateCount:           1,
			NodeDesiredStateGenerationCount: 1,
			ZoneDeliveryFenceCount:          1,
			MaxZoneEpoch:                    1,
			MaxRecoveryEpoch:                1,
			MaxFencingToken:                 1,
		},
	}
}

func TestSeedBackupVerificationRejectsNonVerifiableStatusMutation(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	job, err := st.CreateBackupJob(ctx, BackupJobCreate{
		BackupNumber:     "BKP-EXPIRED",
		Kind:             models.BackupKindFull,
		Status:           models.BackupStatusExpired,
		EncryptionStatus: "not_encrypted",
		StartedAt:        time.Now().UTC().Format(time.RFC3339Nano),
		CompletedAt:      time.Now().UTC().Format(time.RFC3339Nano),
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob expired: %v", err)
	}
	auditsBefore := len(st.AuditEvents())
	if _, err := st.UpdateBackupVerification(ctx, job.ID, models.BackupVerificationResult{Status: "verified", ChecksumValid: true}, audit.Event{Action: "backup.verified", Result: "success"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("UpdateBackupVerification expired error = %v, want ErrConflict", err)
	}
	after, err := st.GetBackupJob(ctx, job.ID)
	if err != nil {
		t.Fatalf("GetBackupJob after denied verification: %v", err)
	}
	if after.Status != models.BackupStatusExpired || after.Verification != nil {
		t.Fatalf("expired backup was mutated by denied verification: %#v", after)
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("denied backup verification appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
	}
}

func TestSeedBackupVerificationRejectsExpiredSucceededMutation(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	now := time.Now().UTC()
	job, err := st.CreateBackupJob(ctx, BackupJobCreate{
		BackupNumber:     "BKP-EXPIRED-SUCCEEDED",
		Kind:             models.BackupKindFull,
		Status:           models.BackupStatusSucceeded,
		EncryptionStatus: "not_encrypted",
		StartedAt:        now.Add(-2 * time.Hour).Format(time.RFC3339Nano),
		CompletedAt:      now.Add(-time.Hour).Format(time.RFC3339Nano),
		ExpiresAt:        now.Add(-time.Minute).Format(time.RFC3339Nano),
	}, audit.Event{Action: "backup.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateBackupJob expired succeeded: %v", err)
	}
	auditsBefore := len(st.AuditEvents())
	if _, err := st.UpdateBackupVerification(ctx, job.ID, models.BackupVerificationResult{Status: "verified", ChecksumValid: true}, audit.Event{Action: "backup.verified", Result: "success"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("UpdateBackupVerification expired succeeded error = %v, want ErrConflict", err)
	}
	after, err := st.GetBackupJob(ctx, job.ID)
	if err != nil {
		t.Fatalf("GetBackupJob after denied expired succeeded verification: %v", err)
	}
	if after.Status != models.BackupStatusSucceeded || after.Verification != nil {
		t.Fatalf("expired succeeded backup was mutated by denied verification: %#v", after)
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("denied expired succeeded verification appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
	}
}

func TestSeedRestoreJobUpdateRejectsTerminalStatusMutation(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	planned, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
		RestoreNumber: "RST-PLANNED",
		Status:        models.RestoreStatusPlanned,
		DryRun:        true,
		Result:        models.RestoreResult{Status: "planned"},
	}, audit.Event{Action: "restore.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRestoreJob planned: %v", err)
	}
	if _, err := st.UpdateRestoreJob(ctx, planned.ID, models.RestoreStatusCancelled, models.RestoreResult{Status: "cancelled"}, audit.Event{Action: "restore.cancelled", Result: "success"}); err != nil {
		t.Fatalf("UpdateRestoreJob planned cancel: %v", err)
	}

	now := time.Now().UTC()
	terminal, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
		RestoreNumber: "RST-SUCCEEDED",
		Status:        models.RestoreStatusSucceeded,
		DryRun:        true,
		Result:        validRestoreSucceededResultForTest(),
		StartedAt:     now.Format(time.RFC3339Nano),
		CompletedAt:   now.Add(time.Second).Format(time.RFC3339Nano),
	}, audit.Event{Action: "restore.rehearsed", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRestoreJob terminal: %v", err)
	}
	auditsBefore := len(st.AuditEvents())
	if _, err := st.UpdateRestoreJob(ctx, terminal.ID, models.RestoreStatusCancelled, models.RestoreResult{Status: "cancelled"}, audit.Event{Action: "restore.cancelled", Result: "success"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("UpdateRestoreJob terminal error = %v, want ErrConflict", err)
	}
	after, err := st.GetRestoreJob(ctx, terminal.ID)
	if err != nil {
		t.Fatalf("GetRestoreJob terminal after denied update: %v", err)
	}
	if after.Status != models.RestoreStatusSucceeded || after.Result.Status != "succeeded" || !after.Result.Rehearsal {
		t.Fatalf("terminal restore job was mutated after denied update: %#v", after)
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("terminal denied update appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
	}
}

func TestSeedRestoreJobCreateRejectsUnknownInitialStatus(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	auditsBefore := len(st.AuditEvents())

	if _, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
		RestoreNumber: "RST-UNKNOWN",
		Status:        models.RestoreStatus("operator_override"),
		Result:        models.RestoreResult{Status: "operator_override"},
	}, audit.Event{Action: "restore.created", Result: "success"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("CreateRestoreJob unknown initial status error = %v, want ErrConflict", err)
	}
	if _, err := st.GetRestoreJob(ctx, "RST-UNKNOWN"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetRestoreJob after denied unknown status create error = %v, want ErrNotFound", err)
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("denied unknown status create appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
	}
}

func TestSeedRestoreJobCreateRejectsTerminalTimestampRewind(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	now := time.Now().UTC()
	auditsBefore := len(st.AuditEvents())

	if _, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
		RestoreNumber: "RST-REWOUND",
		Status:        models.RestoreStatusSucceeded,
		DryRun:        true,
		Result:        models.RestoreResult{Status: "succeeded", Rehearsal: true},
		StartedAt:     now.Format(time.RFC3339Nano),
		CompletedAt:   now.Add(-time.Second).Format(time.RFC3339Nano),
	}, audit.Event{Action: "restore.rehearsed", Result: "success"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("CreateRestoreJob terminal timestamp rewind error = %v, want ErrConflict", err)
	}
	if _, err := st.GetRestoreJob(ctx, "RST-REWOUND"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetRestoreJob after denied terminal timestamp rewind error = %v, want ErrNotFound", err)
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("denied terminal timestamp rewind appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
	}
}

func TestSeedRestoreJobRejectsMismatchedResultStatusMutation(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	now := time.Now().UTC()
	auditsBefore := len(st.AuditEvents())

	if _, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
		RestoreNumber: "RST-MISMATCHED-CREATE",
		Status:        models.RestoreStatusSucceeded,
		DryRun:        true,
		Result:        models.RestoreResult{Status: "failed", Rehearsal: true},
		StartedAt:     now.Format(time.RFC3339Nano),
		CompletedAt:   now.Add(time.Second).Format(time.RFC3339Nano),
	}, audit.Event{Action: "restore.rehearsed", Result: "success"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("CreateRestoreJob mismatched result status error = %v, want ErrConflict", err)
	}
	if _, err := st.GetRestoreJob(ctx, "RST-MISMATCHED-CREATE"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetRestoreJob after denied mismatched create error = %v, want ErrNotFound", err)
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("denied mismatched create appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
	}

	running, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
		RestoreNumber: "RST-MISMATCHED-UPDATE",
		Status:        models.RestoreStatusRunning,
		DryRun:        true,
		Result:        models.RestoreResult{Status: "running"},
		StartedAt:     now.Format(time.RFC3339Nano),
	}, audit.Event{Action: "restore.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRestoreJob running: %v", err)
	}
	auditsBefore = len(st.AuditEvents())
	if _, err := st.UpdateRestoreJob(ctx, running.ID, models.RestoreStatusSucceeded, models.RestoreResult{Status: "failed", Rehearsal: true}, audit.Event{Action: "restore.updated", Result: "success"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("UpdateRestoreJob mismatched result status error = %v, want ErrConflict", err)
	}
	after, err := st.GetRestoreJob(ctx, running.ID)
	if err != nil {
		t.Fatalf("GetRestoreJob after denied mismatched update: %v", err)
	}
	if after.Status != models.RestoreStatusRunning || after.Result.Status != "running" || after.CompletedAt != "" {
		t.Fatalf("running restore job was mutated after denied mismatched update: %#v", after)
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("denied mismatched update appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
	}
}

func TestSeedRestoreJobRejectsTerminalNonRehearsalProof(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	now := time.Now().UTC()

	for _, tc := range []struct {
		name   string
		dryRun bool
		result models.RestoreResult
	}{
		{
			name:   "non-dry-run-success",
			dryRun: false,
			result: models.RestoreResult{Status: "succeeded", Rehearsal: true},
		},
		{
			name:   "non-rehearsal-success",
			dryRun: true,
			result: models.RestoreResult{Status: "succeeded", Rehearsal: false},
		},
		{
			name:   "non-dry-run-failure",
			dryRun: false,
			result: models.RestoreResult{Status: "failed", Rehearsal: true},
		},
		{
			name:   "non-rehearsal-failure",
			dryRun: true,
			result: models.RestoreResult{Status: "failed", Rehearsal: false},
		},
	} {
		t.Run("create/"+tc.name, func(t *testing.T) {
			status := models.RestoreStatus(tc.result.Status)
			auditsBefore := len(st.AuditEvents())
			if _, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
				RestoreNumber: "RST-TERMINAL-" + tc.name,
				Status:        status,
				DryRun:        tc.dryRun,
				Result:        tc.result,
				StartedAt:     now.Format(time.RFC3339Nano),
				CompletedAt:   now.Add(time.Second).Format(time.RFC3339Nano),
			}, audit.Event{Action: "restore.rehearsed", Result: "success"}); !errors.Is(err, ErrConflict) {
				t.Fatalf("CreateRestoreJob terminal non-rehearsal proof error = %v, want ErrConflict", err)
			}
			if _, err := st.GetRestoreJob(ctx, "RST-TERMINAL-"+tc.name); !errors.Is(err, ErrNotFound) {
				t.Fatalf("GetRestoreJob after denied terminal proof error = %v, want ErrNotFound", err)
			}
			if len(st.AuditEvents()) != auditsBefore {
				t.Fatalf("denied terminal proof create appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
			}
		})
		if !tc.dryRun {
			continue
		}

		t.Run("update/"+tc.name, func(t *testing.T) {
			status := models.RestoreStatus(tc.result.Status)
			running, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
				RestoreNumber: "RST-RUNNING-" + tc.name,
				Status:        models.RestoreStatusRunning,
				DryRun:        tc.dryRun,
				Result:        models.RestoreResult{Status: "running"},
				StartedAt:     now.Format(time.RFC3339Nano),
			}, audit.Event{Action: "restore.created", Result: "success"})
			if err != nil {
				t.Fatalf("CreateRestoreJob running: %v", err)
			}
			auditsBefore := len(st.AuditEvents())
			if _, err := st.UpdateRestoreJob(ctx, running.ID, status, tc.result, audit.Event{Action: "restore.updated", Result: "success"}); !errors.Is(err, ErrConflict) {
				t.Fatalf("UpdateRestoreJob terminal non-rehearsal proof error = %v, want ErrConflict", err)
			}
			after, err := st.GetRestoreJob(ctx, running.ID)
			if err != nil {
				t.Fatalf("GetRestoreJob after denied terminal proof update: %v", err)
			}
			if after.Status != models.RestoreStatusRunning || after.Result.Status != "running" || after.CompletedAt != "" {
				t.Fatalf("running restore job was mutated after denied terminal proof: %#v", after)
			}
			if len(st.AuditEvents()) != auditsBefore {
				t.Fatalf("denied terminal proof update appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
			}
		})
	}
}

func TestSeedRestoreJobRejectsSucceededWithoutVerifiedRehearsalProof(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	now := time.Now().UTC()
	weakSuccess := models.RestoreResult{Status: "succeeded", Rehearsal: true}

	auditsBefore := len(st.AuditEvents())
	if _, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
		RestoreNumber: "RST-WEAK-SUCCEEDED-CREATE",
		Status:        models.RestoreStatusSucceeded,
		DryRun:        true,
		Result:        weakSuccess,
		StartedAt:     now.Format(time.RFC3339Nano),
		CompletedAt:   now.Add(time.Second).Format(time.RFC3339Nano),
	}, audit.Event{Action: "restore.rehearsed", Result: "success"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("CreateRestoreJob weak succeeded proof error = %v, want ErrConflict", err)
	}
	if _, err := st.GetRestoreJob(ctx, "RST-WEAK-SUCCEEDED-CREATE"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetRestoreJob after denied weak succeeded create error = %v, want ErrNotFound", err)
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("denied weak succeeded create appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
	}

	running, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
		RestoreNumber: "RST-WEAK-SUCCEEDED-UPDATE",
		Status:        models.RestoreStatusRunning,
		DryRun:        true,
		Result:        models.RestoreResult{Status: "running"},
		StartedAt:     now.Format(time.RFC3339Nano),
	}, audit.Event{Action: "restore.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRestoreJob running: %v", err)
	}
	auditsBefore = len(st.AuditEvents())
	if _, err := st.UpdateRestoreJob(ctx, running.ID, models.RestoreStatusSucceeded, weakSuccess, audit.Event{Action: "restore.updated", Result: "success"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("UpdateRestoreJob weak succeeded proof error = %v, want ErrConflict", err)
	}
	after, err := st.GetRestoreJob(ctx, running.ID)
	if err != nil {
		t.Fatalf("GetRestoreJob after denied weak succeeded update: %v", err)
	}
	if after.Status != models.RestoreStatusRunning || after.Result.Status != "running" || after.CompletedAt != "" {
		t.Fatalf("running restore job was mutated after denied weak succeeded proof: %#v", after)
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("denied weak succeeded update appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
	}
}

func TestSeedRestoreJobRejectsFailedWithoutFailureEvidence(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	now := time.Now().UTC()
	weakFailure := models.RestoreResult{Status: "failed", Rehearsal: true}

	auditsBefore := len(st.AuditEvents())
	if _, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
		RestoreNumber: "RST-WEAK-FAILED-CREATE",
		Status:        models.RestoreStatusFailed,
		DryRun:        true,
		Result:        weakFailure,
		StartedAt:     now.Format(time.RFC3339Nano),
		CompletedAt:   now.Add(time.Second).Format(time.RFC3339Nano),
	}, audit.Event{Action: "restore.rehearsed", Result: "failure"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("CreateRestoreJob weak failed proof error = %v, want ErrConflict", err)
	}
	if _, err := st.GetRestoreJob(ctx, "RST-WEAK-FAILED-CREATE"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetRestoreJob after denied weak failed create error = %v, want ErrNotFound", err)
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("denied weak failed create appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
	}

	running, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
		RestoreNumber: "RST-WEAK-FAILED-UPDATE",
		Status:        models.RestoreStatusRunning,
		DryRun:        true,
		Result:        models.RestoreResult{Status: "running"},
		StartedAt:     now.Format(time.RFC3339Nano),
	}, audit.Event{Action: "restore.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRestoreJob running: %v", err)
	}
	auditsBefore = len(st.AuditEvents())
	if _, err := st.UpdateRestoreJob(ctx, running.ID, models.RestoreStatusFailed, weakFailure, audit.Event{Action: "restore.updated", Result: "failure"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("UpdateRestoreJob weak failed proof error = %v, want ErrConflict", err)
	}
	after, err := st.GetRestoreJob(ctx, running.ID)
	if err != nil {
		t.Fatalf("GetRestoreJob after denied weak failed update: %v", err)
	}
	if after.Status != models.RestoreStatusRunning || after.Result.Status != "running" || after.CompletedAt != "" {
		t.Fatalf("running restore job was mutated after denied weak failed proof: %#v", after)
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("denied weak failed update appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
	}
}

func TestSeedRestoreJobRejectsFailedWithAmbiguousFailureEvidence(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()

	for _, tc := range []struct {
		name   string
		result models.RestoreResult
	}{
		{
			name: "blank-warning",
			result: models.RestoreResult{
				Status:    "failed",
				Rehearsal: true,
				Message:   "restore rehearsal failed",
				Warnings:  []string{" \t "},
			},
		},
		{
			name: "passed-preflight",
			result: models.RestoreResult{
				Status:    "failed",
				Rehearsal: true,
				Message:   "restore rehearsal failed",
				ReplaySafetyPreflight: &models.RestoreReplaySafetyPreflight{
					Status: "passed",
				},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := NewSeedStore()
			auditsBefore := len(st.AuditEvents())
			if _, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
				RestoreNumber: "RST-AMBIGUOUS-FAILED-" + tc.name,
				Status:        models.RestoreStatusFailed,
				DryRun:        true,
				Result:        tc.result,
				StartedAt:     now.Format(time.RFC3339Nano),
				CompletedAt:   now.Add(time.Second).Format(time.RFC3339Nano),
			}, audit.Event{Action: "restore.rehearsed", Result: "failure"}); !errors.Is(err, ErrConflict) {
				t.Fatalf("CreateRestoreJob ambiguous failed proof error = %v, want ErrConflict", err)
			}
			if _, err := st.GetRestoreJob(ctx, "RST-AMBIGUOUS-FAILED-"+tc.name); !errors.Is(err, ErrNotFound) {
				t.Fatalf("GetRestoreJob after denied ambiguous failed create error = %v, want ErrNotFound", err)
			}
			if len(st.AuditEvents()) != auditsBefore {
				t.Fatalf("denied ambiguous failed create appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
			}

			running, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
				RestoreNumber: "RST-AMBIGUOUS-FAILED-UPDATE-" + tc.name,
				Status:        models.RestoreStatusRunning,
				DryRun:        true,
				Result:        models.RestoreResult{Status: "running"},
				StartedAt:     now.Format(time.RFC3339Nano),
			}, audit.Event{Action: "restore.created", Result: "success"})
			if err != nil {
				t.Fatalf("CreateRestoreJob running: %v", err)
			}
			auditsBefore = len(st.AuditEvents())
			if _, err := st.UpdateRestoreJob(ctx, running.ID, models.RestoreStatusFailed, tc.result, audit.Event{Action: "restore.updated", Result: "failure"}); !errors.Is(err, ErrConflict) {
				t.Fatalf("UpdateRestoreJob ambiguous failed proof error = %v, want ErrConflict", err)
			}
			after, err := st.GetRestoreJob(ctx, running.ID)
			if err != nil {
				t.Fatalf("GetRestoreJob after denied ambiguous failed update: %v", err)
			}
			if after.Status != models.RestoreStatusRunning || after.Result.Status != "running" || after.CompletedAt != "" {
				t.Fatalf("running restore job was mutated after denied ambiguous failed proof: %#v", after)
			}
			if len(st.AuditEvents()) != auditsBefore {
				t.Fatalf("denied ambiguous failed update appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
			}
		})
	}
}

func TestSeedRestoreJobCreateRejectsNonDryRunExecutionState(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	now := time.Now().UTC()

	for _, tc := range []struct {
		name        string
		status      models.RestoreStatus
		result      models.RestoreResult
		startedAt   string
		completedAt string
	}{
		{
			name:   "planned",
			status: models.RestoreStatusPlanned,
			result: models.RestoreResult{Status: "planned"},
		},
		{
			name:   "running",
			status: models.RestoreStatusRunning,
			result: models.RestoreResult{Status: "running"},
		},
		{
			name:        "cancelled",
			status:      models.RestoreStatusCancelled,
			result:      models.RestoreResult{Status: "cancelled"},
			startedAt:   now.Format(time.RFC3339Nano),
			completedAt: now.Add(time.Second).Format(time.RFC3339Nano),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auditsBefore := len(st.AuditEvents())
			if _, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
				RestoreNumber: "RST-NON-DRY-RUN-" + tc.name,
				Status:        tc.status,
				DryRun:        false,
				Result:        tc.result,
				StartedAt:     tc.startedAt,
				CompletedAt:   tc.completedAt,
			}, audit.Event{Action: "restore.created", Result: "success"}); !errors.Is(err, ErrConflict) {
				t.Fatalf("CreateRestoreJob non-dry-run %s error = %v, want ErrConflict", tc.status, err)
			}
			if _, err := st.GetRestoreJob(ctx, "RST-NON-DRY-RUN-"+tc.name); !errors.Is(err, ErrNotFound) {
				t.Fatalf("GetRestoreJob after denied non-dry-run create error = %v, want ErrNotFound", err)
			}
			if len(st.AuditEvents()) != auditsBefore {
				t.Fatalf("denied non-dry-run create appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
			}
		})
	}
}

func TestSeedRestoreJobCreateRejectsRunningWithoutStartedAt(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	auditsBefore := len(st.AuditEvents())

	if _, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
		RestoreNumber: "RST-RUNNING-MISSING-STARTED-AT",
		Status:        models.RestoreStatusRunning,
		DryRun:        true,
		Result:        models.RestoreResult{Status: "running"},
	}, audit.Event{Action: "restore.created", Result: "success"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("CreateRestoreJob running without startedAt error = %v, want ErrConflict", err)
	}
	if _, err := st.GetRestoreJob(ctx, "RST-RUNNING-MISSING-STARTED-AT"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetRestoreJob after denied running without startedAt error = %v, want ErrNotFound", err)
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("denied running without startedAt create appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
	}
}

func TestSeedRestoreJobUpdateRejectsRetainedNonDryRunJob(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	createdAt := nowString()
	st.restoreJobs = append(st.restoreJobs, models.RestoreJob{
		ID:            "restore-legacy-non-dry-run",
		RestoreNumber: "RST-LEGACY-NON-DRY-RUN",
		Status:        models.RestoreStatusPlanned,
		DryRun:        false,
		Result:        models.RestoreResult{Status: "planned"},
		CreatedAt:     createdAt,
		UpdatedAt:     createdAt,
	})
	auditsBefore := len(st.AuditEvents())

	if _, err := st.UpdateRestoreJob(ctx, "RST-LEGACY-NON-DRY-RUN", models.RestoreStatusCancelled, models.RestoreResult{Status: "cancelled"}, audit.Event{Action: "restore.cancelled", Result: "success"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("UpdateRestoreJob retained non-dry-run error = %v, want ErrConflict", err)
	}
	after, err := st.GetRestoreJob(ctx, "RST-LEGACY-NON-DRY-RUN")
	if err != nil {
		t.Fatalf("GetRestoreJob after denied retained non-dry-run update: %v", err)
	}
	if after.Status != models.RestoreStatusPlanned || after.Result.Status != "planned" || after.CompletedAt != "" {
		t.Fatalf("retained non-dry-run restore job was mutated after denied update: %#v", after)
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("denied retained non-dry-run update appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
	}
}

func TestSeedRestoreJobUpdateAssignsRunningStartedAt(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	planned, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
		RestoreNumber: "RST-PLANNED-TO-RUNNING-STARTED-AT",
		Status:        models.RestoreStatusPlanned,
		DryRun:        true,
		Result:        models.RestoreResult{Status: "planned"},
	}, audit.Event{Action: "restore.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRestoreJob planned: %v", err)
	}

	updated, err := st.UpdateRestoreJob(ctx, planned.ID, models.RestoreStatusRunning, models.RestoreResult{Status: "running"}, audit.Event{Action: "restore.running", Result: "success"})
	if err != nil {
		t.Fatalf("UpdateRestoreJob planned->running: %v", err)
	}
	if updated.Status != models.RestoreStatusRunning || updated.Result.Status != "running" {
		t.Fatalf("updated restore job status/result mismatch: %#v", updated)
	}
	if updated.StartedAt == "" || updated.CompletedAt != "" || updated.Result.CompletedAt != "" {
		t.Fatalf("planned->running update did not assign only startedAt: %#v", updated)
	}
	if _, ok := parseRestoreJobLifecycleTimestamp(updated.StartedAt); !ok {
		t.Fatalf("planned->running update assigned malformed startedAt: %q", updated.StartedAt)
	}
	after, err := st.GetRestoreJob(ctx, planned.ID)
	if err != nil {
		t.Fatalf("GetRestoreJob after planned->running: %v", err)
	}
	if after.StartedAt != updated.StartedAt || after.CompletedAt != "" || after.Result.CompletedAt != "" {
		t.Fatalf("retained planned->running lifecycle timestamps mismatch: %#v", after)
	}
}

func TestSeedRestoreJobUpdateScrubsNonTerminalCompletedAt(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	now := time.Now().UTC()
	staleCompletedAt := now.Add(-time.Hour).Format(time.RFC3339Nano)
	createdAt := nowString()
	st.restoreJobs = append(st.restoreJobs, models.RestoreJob{
		ID:            "restore-legacy-nonterminal-completed-at",
		RestoreNumber: "RST-LEGACY-NONTERMINAL-COMPLETED-AT",
		Status:        models.RestoreStatusPlanned,
		DryRun:        true,
		Result:        models.RestoreResult{Status: "planned", CompletedAt: staleCompletedAt},
		CompletedAt:   staleCompletedAt,
		CreatedAt:     createdAt,
		UpdatedAt:     createdAt,
	})

	updated, err := st.UpdateRestoreJob(ctx, "RST-LEGACY-NONTERMINAL-COMPLETED-AT", models.RestoreStatusRunning, models.RestoreResult{Status: "running", CompletedAt: staleCompletedAt}, audit.Event{Action: "restore.running", Result: "success"})
	if err != nil {
		t.Fatalf("UpdateRestoreJob retained non-terminal completedAt: %v", err)
	}
	if updated.Status != models.RestoreStatusRunning || updated.Result.Status != "running" {
		t.Fatalf("updated restore job status/result mismatch: %#v", updated)
	}
	if updated.CompletedAt != "" || updated.Result.CompletedAt != "" {
		t.Fatalf("non-terminal restore update preserved completedAt: job=%q result=%q", updated.CompletedAt, updated.Result.CompletedAt)
	}
	after, err := st.GetRestoreJob(ctx, "RST-LEGACY-NONTERMINAL-COMPLETED-AT")
	if err != nil {
		t.Fatalf("GetRestoreJob after non-terminal completedAt scrub: %v", err)
	}
	if after.CompletedAt != "" || after.Result.CompletedAt != "" {
		t.Fatalf("retained non-terminal restore job kept completedAt after update: %#v", after)
	}
}

func TestSeedRestoreJobUpdateRejectsTerminalTimestampRewind(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	now := time.Now().UTC()
	futureStartedAt := now.Add(time.Hour).Format(time.RFC3339Nano)
	createdAt := nowString()
	st.restoreJobs = append(st.restoreJobs, models.RestoreJob{
		ID:            "restore-legacy-future-started-at",
		RestoreNumber: "RST-LEGACY-FUTURE-STARTED-AT",
		Status:        models.RestoreStatusRunning,
		DryRun:        true,
		Result:        models.RestoreResult{Status: "running"},
		StartedAt:     futureStartedAt,
		CreatedAt:     createdAt,
		UpdatedAt:     createdAt,
	})
	auditsBefore := len(st.AuditEvents())

	if _, err := st.UpdateRestoreJob(ctx, "RST-LEGACY-FUTURE-STARTED-AT", models.RestoreStatusSucceeded, models.RestoreResult{Status: "succeeded", Rehearsal: true}, audit.Event{Action: "restore.updated", Result: "success"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("UpdateRestoreJob terminal timestamp rewind error = %v, want ErrConflict", err)
	}
	after, err := st.GetRestoreJob(ctx, "RST-LEGACY-FUTURE-STARTED-AT")
	if err != nil {
		t.Fatalf("GetRestoreJob after denied terminal timestamp rewind: %v", err)
	}
	if after.Status != models.RestoreStatusRunning || after.Result.Status != "running" || after.CompletedAt != "" {
		t.Fatalf("running restore job was mutated after denied terminal timestamp rewind: %#v", after)
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("denied terminal timestamp rewind appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
	}
}

func TestSeedRestoreJobCanonicalizesResultCompletedAt(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	now := time.Now().UTC()
	staleCompletedAt := now.Add(-24 * time.Hour).Format(time.RFC3339Nano)

	created, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
		RestoreNumber: "RST-CANONICAL-CREATE",
		Status:        models.RestoreStatusSucceeded,
		DryRun:        true,
		Result: func() models.RestoreResult {
			result := validRestoreSucceededResultForTest()
			result.CompletedAt = staleCompletedAt
			return result
		}(),
		StartedAt:   now.Format(time.RFC3339Nano),
		CompletedAt: now.Add(time.Second).Format(time.RFC3339Nano),
	}, audit.Event{Action: "restore.rehearsed", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRestoreJob terminal with stale result completedAt: %v", err)
	}
	if created.Result.CompletedAt != created.CompletedAt || created.Result.CompletedAt == staleCompletedAt {
		t.Fatalf("created restore result completedAt not canonicalized to job completedAt: job=%q result=%q stale=%q", created.CompletedAt, created.Result.CompletedAt, staleCompletedAt)
	}

	running, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
		RestoreNumber: "RST-CANONICAL-UPDATE",
		Status:        models.RestoreStatusRunning,
		DryRun:        true,
		Result:        models.RestoreResult{Status: "running"},
		StartedAt:     now.Format(time.RFC3339Nano),
	}, audit.Event{Action: "restore.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRestoreJob running: %v", err)
	}
	updateResult := validRestoreSucceededResultForTest()
	updateResult.CompletedAt = staleCompletedAt
	updated, err := st.UpdateRestoreJob(ctx, running.ID, models.RestoreStatusSucceeded, updateResult, audit.Event{Action: "restore.updated", Result: "success"})
	if err != nil {
		t.Fatalf("UpdateRestoreJob terminal with stale result completedAt: %v", err)
	}
	if updated.CompletedAt == "" {
		t.Fatalf("terminal restore update missing job completedAt: %#v", updated)
	}
	if updated.Result.CompletedAt != updated.CompletedAt || updated.Result.CompletedAt == staleCompletedAt {
		t.Fatalf("updated restore result completedAt not canonicalized to job completedAt: job=%q result=%q stale=%q", updated.CompletedAt, updated.Result.CompletedAt, staleCompletedAt)
	}
}

func TestSeedRestoreJobUpdateRejectsBackwardAndUnknownStatusMutation(t *testing.T) {
	ctx := context.Background()
	st := NewSeedStore()
	now := time.Now().UTC()
	running, err := st.CreateRestoreJob(ctx, RestoreJobCreate{
		RestoreNumber: "RST-RUNNING",
		Status:        models.RestoreStatusRunning,
		DryRun:        true,
		Result:        models.RestoreResult{Status: "running"},
		StartedAt:     now.Format(time.RFC3339Nano),
	}, audit.Event{Action: "restore.created", Result: "success"})
	if err != nil {
		t.Fatalf("CreateRestoreJob running: %v", err)
	}
	auditsBefore := len(st.AuditEvents())
	if _, err := st.UpdateRestoreJob(ctx, running.ID, models.RestoreStatusPlanned, models.RestoreResult{Status: "planned"}, audit.Event{Action: "restore.rewound", Result: "success"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("UpdateRestoreJob running->planned error = %v, want ErrConflict", err)
	}
	after, err := st.GetRestoreJob(ctx, running.ID)
	if err != nil {
		t.Fatalf("GetRestoreJob after denied rewind: %v", err)
	}
	if after.Status != models.RestoreStatusRunning || after.Result.Status != "running" || after.CompletedAt != "" {
		t.Fatalf("running restore job was mutated after denied rewind: %#v", after)
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("denied rewind appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
	}

	if _, err := st.UpdateRestoreJob(ctx, running.ID, models.RestoreStatus("operator_override"), models.RestoreResult{Status: "operator_override"}, audit.Event{Action: "restore.unknown", Result: "success"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("UpdateRestoreJob unknown target status error = %v, want ErrConflict", err)
	}
	afterUnknown, err := st.GetRestoreJob(ctx, running.ID)
	if err != nil {
		t.Fatalf("GetRestoreJob after denied unknown status: %v", err)
	}
	if afterUnknown.Status != models.RestoreStatusRunning || afterUnknown.Result.Status != "running" || afterUnknown.CompletedAt != "" {
		t.Fatalf("running restore job was mutated after denied unknown status: %#v", afterUnknown)
	}
	if len(st.AuditEvents()) != auditsBefore {
		t.Fatalf("denied unknown status appended audit events: before=%d after=%d events=%#v", auditsBefore, len(st.AuditEvents()), st.AuditEvents())
	}
}
