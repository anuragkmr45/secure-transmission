import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  createClientSecretResolver,
  planClientSecretRotation,
  resolveSecretReference,
} from "../internal/identity/secret-reference.js";

test("OIDC client secret resolver supports env protected filesystem and docker-secret references", async () => {
  const tempDir = await mkdtemp(join(tmpdir(), "hexshield-cp4-secrets-"));
  try {
    const protectedPath = join(tempDir, "client-current");
    const dockerSecretDir = join(tempDir, "docker-secrets");
    await writeFile(protectedPath, `${randomTestMaterial("current")}\n`, { mode: 0o600 });
    await import("node:fs/promises").then(({ mkdir }) => mkdir(dockerSecretDir, { mode: 0o700 }));
    await writeFile(join(dockerSecretDir, "keycloak-client-next"), `${randomTestMaterial("next")}\n`, { mode: 0o600 });

    const env = { HEXSHIELD_TEST_CLIENT_MATERIAL: randomTestMaterial("env") };
    assert.equal(resolveSecretReference("env:HEXSHIELD_TEST_CLIENT_MATERIAL", { env }).ok, true);
    assert.equal(resolveSecretReference(`development-protected-filesystem:${protectedPath}`).ok, true);
    assert.equal(resolveSecretReference("docker-secret:keycloak-client-next", { dockerSecretDir }).ok, true);

    const resolver = createClientSecretResolver({ env, dockerSecretDir });
    assert.equal(resolver("env:HEXSHIELD_TEST_CLIENT_MATERIAL"), env.HEXSHIELD_TEST_CLIENT_MATERIAL);
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
});

test("OIDC client secret rotation returns safe fingerprints not raw values", async () => {
  const tempDir = await mkdtemp(join(tmpdir(), "hexshield-cp4-rotation-"));
  try {
    const currentPath = join(tempDir, "client-current");
    const nextPath = join(tempDir, "client-next");
    await writeFile(currentPath, `${randomTestMaterial("current")}\n`, { mode: 0o600 });
    await writeFile(nextPath, `${randomTestMaterial("next")}\n`, { mode: 0o600 });

    const plan = planClientSecretRotation({
      current_ref: `development-protected-filesystem:${currentPath}`,
      next_ref: `development-protected-filesystem:${nextPath}`,
    });
    assert.equal(plan.ok, true);
    assert.equal(plan.raw_secret_returned, false);
    assert.equal(plan.fallback_used, false);
    assert.match(plan.current_fingerprint, /^sha256:[a-f0-9]{16}$/);
    assert.match(plan.next_fingerprint, /^sha256:[a-f0-9]{16}$/);
    assert.notEqual(plan.current_fingerprint, plan.next_fingerprint);
    assert.doesNotMatch(JSON.stringify(plan), /current-material|next-material|PRIVATE KEY|Authorization|Bearer|client_secret/i);
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
});

test("secret references fail closed for broad files and unavailable hardware providers", async () => {
  const tempDir = await mkdtemp(join(tmpdir(), "hexshield-cp4-secret-fail-"));
  try {
    const broadPath = join(tempDir, "client-broad");
    const protectedPath = join(tempDir, "client-protected");
    const symlinkPath = join(tempDir, "client-linked");
    await writeFile(broadPath, `${randomTestMaterial("broad")}\n`, { mode: 0o644 });
    await writeFile(protectedPath, `${randomTestMaterial("protected")}\n`, { mode: 0o600 });
    await symlink(protectedPath, symlinkPath);
    assert.equal(resolveSecretReference(`development-protected-filesystem:${broadPath}`).reason, "SECRET_FILE_PERMISSIONS_TOO_BROAD");
    assert.equal(resolveSecretReference(`development-protected-filesystem:${symlinkPath}`).reason, "SECRET_FILE_SYMLINK_FORBIDDEN");

    if (typeof process.getuid === "function") {
      const wrongOwner = resolveSecretReference(`development-protected-filesystem:${protectedPath}`, {
        expectedOwnerUid: process.getuid() + 1,
      });
      assert.equal(wrongOwner.reason, "SECRET_FILE_OWNER_INVALID");
    }

    const unavailable = planClientSecretRotation({
      current_ref: `development-protected-filesystem:${broadPath}`,
      next_ref: "hsm:hexshield/keycloak-client-next",
    });
    assert.equal(unavailable.ok, false);
    assert.equal(unavailable.reason, "CURRENT_SECRET_UNRESOLVED");

    const hardware = resolveSecretReference("pkcs11:token=hexshield;object=keycloak-client");
    assert.equal(hardware.ok, false);
    assert.equal(hardware.reason, "SECRET_PROVIDER_NOT_AVAILABLE");
    assert.equal(hardware.fallback_used, false);
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
});

function randomTestMaterial(label) {
  return `${label}-${Date.now()}-${Math.random().toString(36).slice(2)}`;
}
