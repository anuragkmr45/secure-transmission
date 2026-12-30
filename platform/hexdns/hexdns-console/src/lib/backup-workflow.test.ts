import { describe, expect, test } from "bun:test";
import {
  backupArtifactDownloadPath,
  restorePlanPostRestoreControls,
  restorePlanProofs,
} from "./backup-workflow";

describe("backup workflow helpers", () => {
  test("builds Manager artifact download endpoints", () => {
    expect(backupArtifactDownloadPath("backup", "backup:nightly/1")).toEqual({
      path: "/api/v1/backups/backup%3Anightly%2F1/download",
    });
    expect(backupArtifactDownloadPath("support-bundle", "support-123")).toEqual({
      path: "/api/v1/support-bundles/support-123/download",
    });
  });

  test("rejects unsafe artifact identifiers before rendering download links", () => {
    expect(backupArtifactDownloadPath("backup", "")).toEqual({
      error: "Artifact ID is required",
    });
    expect(backupArtifactDownloadPath("backup", " backup-1 ")).toEqual({
      error: "Artifact ID must be exact text without whitespace padding or control characters",
    });
    expect(backupArtifactDownloadPath("support-bundle", "support\n1")).toEqual({
      error: "Artifact ID must be exact text without whitespace padding or control characters",
    });
    expect(backupArtifactDownloadPath("backup", "b".repeat(257))).toEqual({
      error: "Artifact ID must be at most 256 characters",
    });
  });

  test("keeps bounded restore-plan proof and post-restore control labels", () => {
    expect(
      restorePlanPostRestoreControls({
        requiredPostRestoreControls: [
          " assign recovery epoch ",
          "reconcile Manager database with PowerDNS state",
          "",
          "bad\ncontrol",
          "x".repeat(257),
        ],
      }),
    ).toEqual(["assign recovery epoch", "reconcile Manager database with PowerDNS state"]);

    expect(restorePlanProofs([" verified-pre-restore-backup ", "bad\u0000proof"])).toEqual([
      "verified-pre-restore-backup",
    ]);
  });
});
