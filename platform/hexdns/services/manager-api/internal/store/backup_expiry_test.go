package store

import (
	"context"
	"testing"
	"time"

	"hexdns.local/manager-api/internal/audit"
	"hexdns.local/manager-api/internal/models"
)

func TestSeedExpireBackupJobsMarksEligiblePastExpiry(t *testing.T) {
	now := time.Now().UTC()
	st := &SeedStore{
		backupJobs: []models.BackupJob{
			{ID: "expired-succeeded", BackupNumber: "BKP-EXPIRED-SUCCEEDED", Status: models.BackupStatusSucceeded, ExpiresAt: now.Add(-time.Minute).Format(time.RFC3339Nano)},
			{ID: "expired-verified", BackupNumber: "BKP-EXPIRED-VERIFIED", Status: models.BackupStatusVerified, ExpiresAt: now.Add(-time.Minute).Format(time.RFC3339Nano)},
			{ID: "expired-failed", BackupNumber: "BKP-EXPIRED-FAILED", Status: models.BackupStatusFailed, ExpiresAt: now.Add(-time.Minute).Format(time.RFC3339Nano)},
			{ID: "active", BackupNumber: "BKP-ACTIVE", Status: models.BackupStatusSucceeded, ExpiresAt: now.Add(time.Hour).Format(time.RFC3339Nano)},
			{ID: "running", BackupNumber: "BKP-RUNNING", Status: models.BackupStatusRunning, ExpiresAt: now.Add(-time.Minute).Format(time.RFC3339Nano)},
			{ID: "already-expired", BackupNumber: "BKP-ALREADY-EXPIRED", Status: models.BackupStatusExpired, ExpiresAt: now.Add(-time.Minute).Format(time.RFC3339Nano)},
			{ID: "malformed", BackupNumber: "BKP-MALFORMED", Status: models.BackupStatusSucceeded, ExpiresAt: "not-a-timestamp"},
		},
	}

	expired, err := st.ExpireBackupJobs(context.Background(), now, audit.Event{Action: "backup.expired", ObjectType: "backup", Result: "success"})
	if err != nil {
		t.Fatalf("ExpireBackupJobs: %v", err)
	}
	if len(expired) != 3 {
		t.Fatalf("expired jobs=%#v, want three eligible transitions", expired)
	}
	wantExpired := map[string]bool{
		"BKP-EXPIRED-SUCCEEDED": true,
		"BKP-EXPIRED-VERIFIED":  true,
		"BKP-EXPIRED-FAILED":    true,
	}
	for _, job := range expired {
		if !wantExpired[job.BackupNumber] || job.Status != models.BackupStatusExpired {
			t.Fatalf("unexpected expired job transition: %#v", job)
		}
	}
	statuses := map[string]models.BackupStatus{}
	for _, job := range st.backupJobs {
		statuses[job.BackupNumber] = job.Status
	}
	for backupNumber := range wantExpired {
		if statuses[backupNumber] != models.BackupStatusExpired {
			t.Fatalf("%s status=%s, want expired", backupNumber, statuses[backupNumber])
		}
	}
	if statuses["BKP-ACTIVE"] != models.BackupStatusSucceeded {
		t.Fatalf("active backup status=%s, want succeeded", statuses["BKP-ACTIVE"])
	}
	if statuses["BKP-RUNNING"] != models.BackupStatusRunning {
		t.Fatalf("running backup status=%s, want running", statuses["BKP-RUNNING"])
	}
	if statuses["BKP-ALREADY-EXPIRED"] != models.BackupStatusExpired {
		t.Fatalf("already-expired backup status=%s, want expired", statuses["BKP-ALREADY-EXPIRED"])
	}
	if statuses["BKP-MALFORMED"] != models.BackupStatusSucceeded {
		t.Fatalf("malformed expiry backup status=%s, want succeeded for operator inspection", statuses["BKP-MALFORMED"])
	}
	audits := st.AuditEvents()
	if len(audits) != 3 {
		t.Fatalf("audit count=%d events=%#v, want one backup.expired event per transitioned backup", len(audits), audits)
	}
	for _, event := range audits {
		if event.Action != "backup.expired" || event.ObjectType != "backup" || event.Result != "success" {
			t.Fatalf("unexpected expiry audit: %#v", event)
		}
		if !wantExpired[statusesToBackupNumber(t, st.backupJobs, event.ObjectID)] {
			t.Fatalf("audit object %q does not reference a transitioned backup: %#v", event.ObjectID, event)
		}
		if event.BeforeValue == nil || event.AfterValue == nil {
			t.Fatalf("expiry audit missing before/after values: %#v", event)
		}
	}
}

func statusesToBackupNumber(t *testing.T, jobs []models.BackupJob, id string) string {
	t.Helper()
	for _, job := range jobs {
		if job.ID == id {
			return job.BackupNumber
		}
	}
	t.Fatalf("audit referenced unknown backup id %q", id)
	return ""
}
