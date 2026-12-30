#!/usr/bin/env node
import { randomBytes } from "node:crypto";
import { chmod, stat } from "node:fs/promises";

import {
  findSupersededDevelopmentSecretCandidates,
  writeProtectedDevelopmentSecret,
} from "../../internal/custody/key-custody.js";
import { resolveRepoInputPath } from "../qa/repo-paths.mjs";

const passwordFile = resolveRepoInputPath(
  process.env.HEXSHIELD_STEP_CA_PASSWORD_FILE ?? ".hexshield-dev/step-ca-password.txt",
  "Step CA password file",
);
const minLength = 24;
const rotate = process.env["HEXSHIELD_ROTATE_STEP_CA_PASSWORD"] === "true";

let existing = null;
try {
  existing = await stat(passwordFile);
} catch (error) {
  if (error.code !== "ENOENT") {
    throw error;
  }
}

if (existing) {
  if (rotate) {
    const writeResult = await writeProtectedDevelopmentSecret({
      path: passwordFile,
      material: generateSecret(),
      environment: "dev",
      cleanupCandidatePaths: await findSupersededDevelopmentSecretCandidates(passwordFile),
    });
    if (!writeResult.ok) {
      throw new Error(writeResult.reason);
    }
    console.log(JSON.stringify({
      ok: true,
      created: false,
      rotated: true,
      password_file: ".hexshield-dev/step-ca-password.txt",
      mode: "0600",
      cleanup_deleted: writeResult.cleanup.deleted_count,
    }, null, 2));
    process.exit(0);
  }
  if ((existing.mode & 0o077) !== 0) {
    await chmod(passwordFile, 0o600);
  }
  console.log(JSON.stringify({
    ok: true,
    created: false,
    password_file: ".hexshield-dev/step-ca-password.txt",
    mode: "0600",
  }, null, 2));
} else {
  const writeResult = await writeProtectedDevelopmentSecret({
    path: passwordFile,
    material: generateSecret(),
    environment: "dev",
    cleanupCandidatePaths: await findSupersededDevelopmentSecretCandidates(passwordFile),
  });
  if (!writeResult.ok) {
    throw new Error(writeResult.reason);
  }
  console.log(JSON.stringify({
    ok: true,
    created: true,
    password_file: ".hexshield-dev/step-ca-password.txt",
    mode: "0600",
    cleanup_deleted: writeResult.cleanup.deleted_count,
  }, null, 2));
}

function generateSecret() {
  const secret = randomBytes(32).toString("base64url");
  if (secret.length < minLength) {
    throw new Error("generated password was too short");
  }
  return secret;
}
