#!/usr/bin/env node
import { execFile } from "node:child_process";
import { randomBytes } from "node:crypto";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const containerName = `hexshield-sp-restore-${process.pid}`;
const defaultPostgresImage =
  "postgres:16-alpine@sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777";
const image =
  process.env.HEXSHIELD_RESTORE_POSTGRES_IMAGE
  ?? process.env.HEXSHIELD_QA_POSTGRES_IMAGE
  ?? defaultPostgresImage;
const ephemeralCredential = randomBytes(32).toString("base64url");
let started = false;
let stage = "start_database";

try {
  await execFileAsync("docker", [
    "run",
    "--detach",
    "--rm",
    "--name",
    containerName,
    "--label",
    "com.hexshield.qa.project=restore-reconciliation",
    "--read-only",
    "--tmpfs",
    "/tmp:rw,noexec,nosuid,size=32m",
    "--tmpfs",
    "/run/postgresql:rw,noexec,nosuid,size=8m",
    "--tmpfs",
    "/var/lib/postgresql/data:rw,nosuid,size=512m",
    "--security-opt",
    "no-new-privileges",
    "--memory",
    "512m",
    "-e",
    "POSTGRES_USER=hexshield",
    "-e",
    `POSTGRES_PASSWORD=${ephemeralCredential}`,
    "-e",
    "POSTGRES_DB=hexshield",
    "-p",
    "127.0.0.1::5432",
    image,
  ], { timeout: 30000 });
  started = true;
  stage = "wait_for_database";
  await waitForPostgres();
  stage = "discover_database_port";
  const { stdout: portOutput } = await execFileAsync("docker", ["port", containerName, "5432/tcp"]);
  const port = Number(String(portOutput).trim().split(":").at(-1));
  if (!Number.isInteger(port)) {
    throw new Error("restore QA database port was unavailable");
  }
  stage = "run_restore_tests";
  const result = await execFileAsync(
    process.execPath,
    ["--test", "test/restore-reconciliation.test.js"],
    {
      env: {
        ...process.env,
        HEXSHIELD_RESTORE_TEST_DATABASE_URL:
          `postgres://hexshield:${ephemeralCredential}@127.0.0.1:${port}/hexshield`,
      },
      timeout: 90000,
      maxBuffer: 10 * 1024 * 1024,
    },
  );
  process.stdout.write(result.stdout);
} catch (error) {
  process.stderr.write(`${JSON.stringify({
    classification: "FAILED",
    stage,
    failure_code: safeFailureCode(error),
    details: safeDetails(error),
    sensitive_connection_details_withheld: true,
  })}\n`);
  process.exitCode = 1;
} finally {
  if (started) {
    await execFileAsync("docker", ["rm", "-f", containerName], { timeout: 15000 }).catch(() => {});
  }
}

function safeFailureCode(error) {
  if (error?.killed) {
    return "COMMAND_TIMEOUT";
  }
  if (typeof error?.code === "string" && /^[A-Z0-9_-]+$/.test(error.code)) {
    return error.code;
  }
  return "RESTORE_RUNTIME_GATE_FAILED";
}

function safeDetails(error) {
  return `${error?.stderr ?? ""}\n${error?.stdout ?? ""}`
    .replaceAll(/postgres(?:ql)?:\/\/[^\s]+/gi, "postgres://REDACTED")
    .replaceAll(/(password|secret|token|authorization|private[_ -]?key)[=: ]+[^\s]+/gi, "$1=REDACTED")
    .split("\n")
    .filter(Boolean)
    .slice(-12)
    .join("\n") || "No non-sensitive command detail was available.";
}

async function waitForPostgres() {
  for (let attempt = 0; attempt < 60; attempt += 1) {
    const ready = await execFileAsync(
      "docker",
      [
        "exec",
        containerName,
        "pg_isready",
        "-U",
        "hexshield",
        "-d",
        "hexshield",
      ],
      { timeout: 5000 },
    ).then(() => true).catch(() => false);
    if (ready) {
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  throw new Error("restore QA database did not become ready");
}
