import { expect, test } from "@playwright/test";
import { prepareInterceptedSession } from "../utils/api";
import { selectMockRole, waitForAppHydration } from "../utils/ui";

const actor = {
  id: "compliance-auditor",
  type: "user",
  displayName: "Compliance Auditor",
  roles: ["Auditor"],
  scopes: [],
  permissions: ["security:read", "audit:read"],
};

const platformActor = {
  id: "compliance-platform-admin",
  type: "user",
  displayName: "Compliance Platform Admin",
  roles: ["Platform Admin"],
  scopes: [],
  permissions: ["*"],
};

const workflowRequest = {
  id: "CR-E2E-EVIDENCE-TRUTH",
  title: "Source-backed evidence contract",
  requesterDisplayName: "Evidence Requester",
  reason: "Verify that workflow metadata is not presented as cryptographic or retention proof.",
  ticketRef: "EVIDENCE-TRUTH-42",
  zoneName: "corp.internal.",
  risk: "low",
  status: "pending_approval",
  createdAt: "2026-07-15T04:00:00Z",
  updatedAt: "2026-07-15T04:00:00Z",
  diff: {
    before: null,
    after: { name: "truth.corp.internal.", type: "A", value: "10.20.30.40" },
  },
  approvals: [],
  events: [],
};

const complianceSummary = {
  generatedAt: "2026-07-15T04:30:00Z",
  passwordPolicy: {
    minLength: 18,
    requireUpper: true,
    requireLower: true,
    requireDigit: true,
    requireSymbol: true,
    blockUsername: true,
    maxAgeDays: 120,
    historyCount: 8,
    mode: "warn",
    effectiveEnforce: false,
  },
  lockoutPolicy: { maxFailedAttempts: 7, lockoutMinutes: 20 },
  sessionPolicy: { ttlMinutes: 30, idleTimeoutMinutes: 10, absoluteTimeoutHours: 6 },
  apiTokenPolicy: {
    defaultTtlDays: 14,
    maxTtlDays: 60,
    inactivityDays: 21,
    rotationWarningDays: 5,
  },
  identity: {
    activeProvider: "local",
    ldapEnabled: false,
    oidcEnabled: false,
    providers: ["local"],
    localFallback: true,
  },
  mfa: {
    enabled: false,
    requiredForAdmins: false,
    supportedMethods: ["totp-placeholder", "webauthn-placeholder"],
    status: "runtime-certified",
    warning: "MFA runtime enrollment is not implemented.",
  },
  auditIntegrity: {
    status: "unverifiable",
    verifiedEvents: 3,
    legacyEvents: 7,
    message: "Seven legacy events do not carry the current chain fields.",
    generatedAt: "2026-07-15T04:29:58Z",
    hashAlgorithm: "sha256-v2",
    lastVerifiableHash: "sha256:source-backed-hash",
  },
  backupEncryption: {
    mode: "disabled",
    requireEncryption: true,
    keyFileConfigured: false,
    status: "vault-proven",
    warning: "Backup encryption is required but disabled.",
  },
  breakGlass: {
    enabled: false,
    active: false,
    localRequired: true,
  },
  desiredStateSigning: { enabled: true },
  tsigCustody: { totalKeys: 4, unencryptedSecrets: 2, encryptionRequired: true },
  nodeCertificates: { nodes: 5, expiringSoon: 1 },
  supportBundleRedaction: { enabled: true, mode: "default-sanitized" },
  offlineBundleVerification: {
    status: "operator-run",
    note: "Verification must be run with the local air-gap scripts.",
  },
  knownGaps: ["External audit anchoring is not implemented."],
};

test("API-mode compliance evidence is Manager-sourced and does not expose walkthrough claims @api", async ({
  page,
}) => {
  await prepareInterceptedSession(page);
  await page.route("**/api/v1/auth/me", (route) => route.fulfill({ json: { data: actor } }));
  await page.route("**/api/v1/security/compliance/summary", (route) =>
    route.fulfill({ json: { data: complianceSummary } }),
  );
  await page.route("**/api/v1/audit/integrity/status", (route) =>
    route.fulfill({ json: { data: complianceSummary.auditIntegrity } }),
  );

  await page.goto("/security-compliance");
  await waitForAppHydration(page);

  const main = page.locator("main");
  await expect(page.getByRole("heading", { name: /security & compliance/i })).toBeVisible();
  await expect(main).toContainText("unverifiable");
  await expect(main).toContainText("3 verified");
  await expect(main).toContainText("7 legacy");
  await expect(main).toContainText("18 chars");
  await expect(main).toContainText("2 unencrypted");
  await expect(main).toContainText("1 expiring soon");
  await expect(main).toContainText("Operator-run only");
  await expect(main).toContainText("Unsupported status");
  await expect(main).toContainText("External audit anchoring is not implemented.");

  for (const unsupportedClaim of [
    "MFA 6/6 admins",
    "no leaks detected",
    "offline HSM · slot 2",
    "passed · 6h ago",
    "printed and physically signed",
    "tsig/dc1-xfer",
    "runtime-certified",
    "vault-proven",
    "signed-hsm",
    "External notarization verified",
  ]) {
    await expect(main).not.toContainText(unsupportedClaim);
  }
});

test("API-mode workflow evidence renders request metadata without invented proof @api", async ({
  page,
}) => {
  await prepareInterceptedSession(page);
  await page.route("**/api/v1/auth/me", (route) =>
    route.fulfill({ json: { data: platformActor } }),
  );
  await page.route("**/api/v1/change-requests", (route) =>
    route.fulfill({ json: { data: [workflowRequest] } }),
  );
  await page.route("**/api/v1/zones", (route) => route.fulfill({ json: { data: [] } }));

  await page.goto("/workflows");
  await waitForAppHydration(page);

  const main = page.locator("main");
  await expect(page.getByRole("heading", { name: /change workflow/i })).toBeVisible();
  await expect(main).toContainText(workflowRequest.ticketRef);
  await expect(main).toContainText(workflowRequest.requesterDisplayName);
  await expect(page.getByTestId("workflow-rollback-plan-unreported")).toContainText(
    "Manager does not report a rollback execution plan",
  );
  for (const unsupportedClaim of [
    "tamper-evident",
    "Request hash",
    "blake3:",
    "merkle-chained",
    "WORM bucket",
    "snap-pre-",
    "hidden primary",
    "IXFR",
    "DC1",
    "24h post-execute",
  ]) {
    await expect(main).not.toContainText(unsupportedClaim);
  }
});

test("mock compliance walkthrough labels fixture data and exposes no evidence actions @mock", async ({
  page,
}) => {
  await selectMockRole(page, "Platform Admin");
  await page.goto("/security-compliance");
  await waitForAppHydration(page);

  const main = page.locator("main");
  await expect(page.getByTestId("compliance-walkthrough-notice")).toContainText(
    "not compliance evidence",
  );
  await expect(main).toContainText("fixed training data");
  await expect(main).toContainText("walkthrough checks shown");
  await expect(main).toContainText("not a Manager compliance verdict");
  await expect(main).toContainText("MFA placeholder");
  await expect(main).not.toContainText("controls passing");
  for (const unsupportedClaim of [
    "MFA 6/6 admins",
    "6/6 privileged accounts enrolled",
    "Hash chain verified",
    "verified · 8m ago",
    "passed · 8m ago",
    "offline HSM · slot 2",
    "passed · 6h ago",
    "printed and physically signed",
    "2-of-3 co-sign",
  ]) {
    await expect(main).not.toContainText(unsupportedClaim);
  }
  await expect(main.getByRole("button", { name: /export evidence bundle/i })).toHaveCount(0);
  await expect(main.getByRole("button", { name: /anchor now/i })).toHaveCount(0);
});

test("mock compliance drill-downs do not render unsupported evidence labels @mock", async ({
  page,
}) => {
  await selectMockRole(page, "Platform Admin");
  await page.goto("/security-compliance");
  await waitForAppHydration(page);

  const main = page.locator("main");
  await expect(main).toContainText("Walkthrough audit events");
  await expect(main).toContainText("Audit fixture boundaries");
  for (const unsupportedClaim of [
    "Hash chain",
    "Chain integrity",
    "Last verification",
    "Notary anchor",
    "Anchor co-signers",
    "Re-verify chain",
  ]) {
    await expect(main).not.toContainText(unsupportedClaim);
  }

  await page.getByRole("tab", { name: "TSIG & backups" }).click();
  await expect(main).toContainText("not Manager scan evidence");
  await expect(main).toContainText("Not reported by Manager");
  for (const unsupportedClaim of [
    "no leaks detected",
    "healthy",
    "AES-256-GCM",
    "wrapped, length 32B",
    "DC2 vault",
  ]) {
    await expect(main).not.toContainText(unsupportedClaim);
  }

  await page.getByRole("tab", { name: "Export & anchor" }).click();
  await expect(main).toContainText("Fixture status");
  await expect(main).toContainText("Latest local anchor fixture");
  for (const unsupportedClaim of ["Verified", "Tamper events", "Next due in 4 days"]) {
    await expect(main).not.toContainText(unsupportedClaim);
  }
});

test("mock workflow walkthrough does not present cryptographic or retention proof @mock", async ({
  page,
}) => {
  await selectMockRole(page, "Platform Admin");
  await page.goto("/workflows");
  await waitForAppHydration(page);

  const main = page.locator("main");
  await expect(page.getByRole("heading", { name: /change workflow/i })).toBeVisible();
  await expect(main).toContainText("Walkthrough metadata");
  await expect(main).toContainText("fixed training data");
  for (const unsupportedClaim of [
    "Audit evidence",
    "Request hash",
    "blake3:",
    "merkle-chained",
    "WORM bucket",
    "snap-pre-",
    "hidden primary",
    "IXFR",
    "DC1+DC2",
    "24h post-execute",
  ]) {
    await expect(main).not.toContainText(unsupportedClaim);
  }
});

test("mock secure DNS walkthrough labels certificate ownership and rotation boundary @mock", async ({
  page,
}) => {
  await selectMockRole(page, "Platform Admin");
  await page.goto("/secure-dns");
  await waitForAppHydration(page);

  const main = page.locator("main");
  await expect(page.getByTestId("secure-dns-walkthrough-notice")).toContainText(
    "not proof of a bound listener",
  );
  await expect(main).toContainText("fixed training fixture");
  await expect(main).toContainText(/site PKI, SecureCommKit, or HexShield/i);
  await expect(main).toContainText("temporary _acme-challenge TXT proof");
  await expect(main).toContainText("Site PKI fixture (unverified)");
  await expect(main).not.toContainText("HexDNS Internal CA");
});
