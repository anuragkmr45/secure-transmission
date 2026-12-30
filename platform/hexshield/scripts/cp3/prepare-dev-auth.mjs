#!/usr/bin/env node
import { randomBytes } from "node:crypto";
import { chmod, stat } from "node:fs/promises";

import {
  findSupersededDevelopmentSecretCandidates,
  writeProtectedDevelopmentSecret,
} from "../../internal/custody/key-custody.js";
import { resolveRepoInputPath } from "../qa/repo-paths.mjs";

const probeSecretFile = resolveRepoInputPath(
  process.env.HEXSHIELD_PROBE_AUTH_SECRET_FILE ?? ".hexshield-dev/probe-auth-secret.txt",
  "Probe auth secret file",
);
const localAdminPasswordFile = resolveRepoInputPath(
  process.env.HEXSHIELD_LOCAL_ADMIN_DEV_PASSWORD_FILE ?? ".hexshield-dev/local-admin-password.txt",
  "Local admin password file",
);
const rotate = process.env.HEXSHIELD_ROTATE_PROBE_AUTH_SECRET === "true";
const rotateLocalAdminCredential = process.env["HEXSHIELD_ROTATE_LOCAL_ADMIN_PASSWORD"] === "true";

const probe = await prepareProtectedSecret({
  path: probeSecretFile,
  label: "probe",
  material: generateSecret(),
  rotate,
});
const localAdmin = await prepareProtectedSecret({
  path: localAdminPasswordFile,
  label: "local_admin",
  material: generateLocalAdminPassword(),
  rotate: rotateLocalAdminCredential,
});

console.log(JSON.stringify({
  ok: true,
  probe_auth: {
    created: probe.created,
    rotated: probe.rotated,
    secret_file: ".hexshield-dev/probe-auth-secret.txt",
    mode: "0600",
    cleanup_deleted: probe.cleanupDeleted,
  },
  local_admin: {
    created: localAdmin.created,
    rotated: localAdmin.rotated,
    credential_file: ".hexshield-dev/local-admin-password.txt",
    mode: "0600",
    cleanup_deleted: localAdmin.cleanupDeleted,
  },
  secret_material_exposed: false,
}, null, 2));

async function prepareProtectedSecret({ path, material, rotate }) {
  let created = false;
  let rotated = false;
  let cleanupDeleted = 0;
  try {
    const existing = await stat(path);
    if ((existing.mode & 0o077) !== 0) {
      await chmod(path, 0o600);
    }
    if (rotate) {
      const writeResult = await writeProtectedDevelopmentSecret({
        path,
        material,
        environment: "dev",
        cleanupCandidatePaths: await findSupersededDevelopmentSecretCandidates(path),
      });
      if (!writeResult.ok) {
        throw new Error(writeResult.reason);
      }
      cleanupDeleted = writeResult.cleanup.deleted_count;
      rotated = true;
    }
  } catch (error) {
    if (error.code !== "ENOENT") {
      throw error;
    }
    const writeResult = await writeProtectedDevelopmentSecret({
      path,
      material,
      environment: "dev",
      cleanupCandidatePaths: await findSupersededDevelopmentSecretCandidates(path),
    });
    if (!writeResult.ok) {
      throw new Error(writeResult.reason);
    }
    cleanupDeleted = writeResult.cleanup.deleted_count;
    created = true;
  }

  await chmod(path, 0o600);
  return { created, rotated, cleanupDeleted };
}

function generateSecret() {
  return randomBytes(48).toString("base64url");
}

function generateLocalAdminPassword() {
  return `${randomBytes(24).toString("base64url")}Aa1!`;
}
