export interface RestorePlanResult {
  backupNumber?: string;
  latestRehearsalStatus?: string;
  compatibility?: string;
  databaseRestoreMode?: string;
  destructiveExecutionAvailable?: boolean;
  requiredPostRestoreControls?: string[];
  satisfiedDestructiveRestoreProofs?: string[];
  missingDestructiveRestoreProofs?: string[];
  warnings?: string[];
  steps?: Array<{ name?: string; status?: string }>;
}

export type BackupArtifactKind = "backup" | "support-bundle";

export function backupArtifactDownloadPath(
  kind: BackupArtifactKind,
  artifactId: string,
): { path: string } | { error: string } {
  const normalizedArtifactId = artifactId.trim();
  if (normalizedArtifactId === "") {
    return { error: "Artifact ID is required" };
  }
  if (normalizedArtifactId !== artifactId || hasUnsafeText(normalizedArtifactId)) {
    return {
      error: "Artifact ID must be exact text without whitespace padding or control characters",
    };
  }
  if (normalizedArtifactId.length > 256) {
    return { error: "Artifact ID must be at most 256 characters" };
  }
  const encoded = encodeURIComponent(normalizedArtifactId);
  return {
    path:
      kind === "backup"
        ? `/api/v1/backups/${encoded}/download`
        : `/api/v1/support-bundles/${encoded}/download`,
  };
}

export function restorePlanPostRestoreControls(plan: RestorePlanResult): string[] {
  return safeStringList(plan.requiredPostRestoreControls);
}

export function restorePlanProofs(values: string[] | undefined): string[] {
  return safeStringList(values);
}

function safeStringList(values: string[] | undefined): string[] {
  return (
    values
      ?.map((value) => value.trim())
      .filter((value) => value.length > 0 && !hasUnsafeText(value) && value.length <= 256) ?? []
  );
}

function hasUnsafeText(value: string): boolean {
  return Array.from(value).some((character) => {
    const codePoint = character.codePointAt(0) ?? 0;
    return codePoint <= 0x1f || codePoint === 0x7f;
  });
}
