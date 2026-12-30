import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { access, mkdtemp, readFile, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const localAuthComposePath = new URL("../deploy/compose/docker-compose.local-auth.yml", import.meta.url);

test("dev secret preparers accept repo-local override files without exposing material", async () => {
  const dir = await mkdtemp(join(repoRoot, ".tmp-hexshield-dev-secrets-"));
  const passwordPath = join(dir, "step-ca-password.txt");
  const probeSecretPath = join(dir, "probe-auth-secret.txt");
  const localAdminPasswordPath = join(dir, "local-admin-password.txt");
  try {
    const pki = await execFileAsync(process.execPath, ["scripts/cp2/prepare-pki-dev.mjs"], {
      cwd: repoRoot,
      env: {
        ...process.env,
        HEXSHIELD_STEP_CA_PASSWORD_FILE: passwordPath,
      },
    });
    const auth = await execFileAsync(process.execPath, ["scripts/cp3/prepare-dev-auth.mjs"], {
      cwd: repoRoot,
      env: {
        ...process.env,
        HEXSHIELD_PROBE_AUTH_SECRET_FILE: probeSecretPath,
        HEXSHIELD_LOCAL_ADMIN_DEV_PASSWORD_FILE: localAdminPasswordPath,
      },
    });

    assert.equal(JSON.parse(pki.stdout).ok, true);
    const authResult = JSON.parse(auth.stdout);
    assert.equal(authResult.secret_material_exposed, false);
    assert.equal(authResult.local_admin.credential_file, ".hexshield-dev/local-admin-password.txt");
    assert.ok((await readFile(passwordPath, "utf8")).length >= 24);
    assert.ok((await readFile(probeSecretPath, "utf8")).length >= 48);
    assert.ok((await readFile(localAdminPasswordPath, "utf8")).length >= 24);
    assert.equal((await stat(passwordPath)).mode & 0o077, 0);
    assert.equal((await stat(probeSecretPath)).mode & 0o077, 0);
    assert.equal((await stat(localAdminPasswordPath)).mode & 0o077, 0);
    assert.doesNotMatch(pki.stdout, /[A-Za-z0-9_-]{24,}/);
    assert.doesNotMatch(auth.stdout, /[A-Za-z0-9_-]{24,}/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("dev secret preparers reject external override files before writing", async () => {
  const dir = await mkdtemp(join(tmpdir(), "hexshield-dev-secret-external-"));
  const passwordPath = join(dir, "step-ca-password.txt");
  const probeSecretPath = join(dir, "probe-auth-secret.txt");
  const localAdminPasswordPath = join(dir, "local-admin-password.txt");
  try {
    await assert.rejects(
      execFileAsync(process.execPath, ["scripts/cp2/prepare-pki-dev.mjs"], {
        cwd: repoRoot,
        env: {
          ...process.env,
          HEXSHIELD_STEP_CA_PASSWORD_FILE: passwordPath,
        },
      }),
      (error) => {
        assert.equal(error.code, 1);
        assert.match(error.stderr, /Step CA password file must stay inside repository/);
        return true;
      },
    );
    await assert.rejects(
      execFileAsync(process.execPath, ["scripts/cp3/prepare-dev-auth.mjs"], {
        cwd: repoRoot,
        env: {
          ...process.env,
          HEXSHIELD_PROBE_AUTH_SECRET_FILE: probeSecretPath,
          HEXSHIELD_LOCAL_ADMIN_DEV_PASSWORD_FILE: localAdminPasswordPath,
        },
      }),
      (error) => {
        assert.equal(error.code, 1);
        assert.match(error.stderr, /Probe auth secret file must stay inside repository|Local admin password file must stay inside repository/);
        return true;
      },
    );

    await assert.rejects(access(passwordPath), /ENOENT/);
    await assert.rejects(access(probeSecretPath), /ENOENT/);
    await assert.rejects(access(localAdminPasswordPath), /ENOENT/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("local auth compose overlay defaults to the prepared dev password file", async () => {
  const compose = await readFile(localAuthComposePath, "utf8");

  assert.match(compose, /HEXSHIELD_LOCAL_ADMIN_PASSWORD_FILE:\s*\/run\/secrets\/local_admin_password/);
  assert.match(compose, /\$\{HEXSHIELD_LOCAL_ADMIN_PASSWORD_FILE_ON_HOST:-\.\.\/\.\.\/\.hexshield-dev\/local-admin-password\.txt\}/);
  assert.doesNotMatch(compose, /password_hash|CorrectHorseBatteryStaple|PRIVATE KEY|Authorization|Bearer/i);
});
