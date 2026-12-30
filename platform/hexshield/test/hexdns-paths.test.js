import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import test from "node:test";

import {
  displayHexdnsPath,
  redactHexdnsMessage,
  repoRoot,
  resolveHexdnsContractRoot,
  resolveHexdnsRepoRoot,
} from "../scripts/qa/hexdns-paths.mjs";

const execFileAsync = promisify(execFile);

test("HexDNS QA paths accept the sibling repository and repo-local fixtures", async () => {
  const fixtureRoot = await mkdtemp(join(repoRoot, ".tmp-hexshield-hexdns-"));
  try {
    const contractRoot = join(fixtureRoot, "contracts/hexdns-hexshield/v1");

    assert.equal(resolveHexdnsRepoRoot(fixtureRoot), fixtureRoot);
    assert.equal(resolveHexdnsContractRoot(contractRoot, fixtureRoot), contractRoot);
    assert.match(displayHexdnsPath(contractRoot, fixtureRoot), /^\.tmp-hexshield-hexdns-/);
    assert.match(displayHexdnsPath(join(repoRoot, "scripts/qa/hexdns-contract-compat.mjs")), /^scripts\/qa\//);
  } finally {
    await rm(fixtureRoot, { recursive: true, force: true });
  }
});

test("HexDNS QA paths reject external repository and contract roots", async () => {
  const fixtureRoot = await mkdtemp(join(repoRoot, ".tmp-hexshield-hexdns-"));
  const externalRoot = await mkdtemp(join(tmpdir(), "hexshield-external-hexdns-"));
  try {
    assert.throws(
      () => resolveHexdnsRepoRoot(externalRoot),
      /HexDNS repo root must be the sibling hexdns repository or a repo-local fixture/,
    );
    assert.throws(
      () => resolveHexdnsContractRoot(join(externalRoot, "contracts/hexdns-hexshield/v1"), fixtureRoot),
      /HexDNS contract root must stay inside the selected HexDNS repo root/,
    );

    const redacted = redactHexdnsMessage(`failed reading ${repoRoot} and ${fixtureRoot}`, fixtureRoot);
    assert.doesNotMatch(redacted, new RegExp(escapeRegExp(repoRoot)));
    assert.doesNotMatch(redacted, new RegExp(escapeRegExp(fixtureRoot)));
  } finally {
    await rm(fixtureRoot, { recursive: true, force: true });
    await rm(externalRoot, { recursive: true, force: true });
  }
});

test("HexDNS candidate pin script fails closed before reading an external repo root", async () => {
  const externalRoot = await mkdtemp(join(tmpdir(), "hexshield-external-hexdns-"));
  try {
    await assert.rejects(
      execFileAsync(process.execPath, ["scripts/qa/hexdns-candidate-pin.mjs"], {
        cwd: repoRoot,
        env: { ...process.env, HEXDNS_REPO_ROOT: externalRoot },
      }),
      (error) => {
        assert.equal(error.code, 1);
        assert.match(error.stdout, /UNRESOLVED_HEXDNS_ROOT/);
        assert.match(error.stdout, /HexDNS repo root must be the sibling hexdns repository or a repo-local fixture/);
        assert.doesNotMatch(error.stdout, new RegExp(escapeRegExp(externalRoot)));
        assert.doesNotMatch(error.stderr, new RegExp(escapeRegExp(externalRoot)));
        return true;
      },
    );
  } finally {
    await rm(externalRoot, { recursive: true, force: true });
  }
});

test("HexDNS contract compatibility script fails closed before reading external roots", async () => {
  const fixtureRoot = await mkdtemp(join(repoRoot, ".tmp-hexshield-hexdns-"));
  const externalRoot = await mkdtemp(join(tmpdir(), "hexshield-external-hexdns-"));
  try {
    await assert.rejects(
      execFileAsync(process.execPath, ["scripts/qa/hexdns-contract-compat.mjs"], {
        cwd: repoRoot,
        env: { ...process.env, HEXDNS_REPO_ROOT: externalRoot },
      }),
      (error) => {
        assert.equal(error.code, 1);
        assert.match(error.stdout, /UNRESOLVED_HEXDNS_ROOT/);
        assert.match(error.stdout, /HexDNS repo root must be the sibling hexdns repository or a repo-local fixture/);
        assert.doesNotMatch(error.stdout, new RegExp(escapeRegExp(externalRoot)));
        assert.doesNotMatch(error.stderr, new RegExp(escapeRegExp(externalRoot)));
        return true;
      },
    );

    await assert.rejects(
      execFileAsync(process.execPath, ["scripts/qa/hexdns-contract-compat.mjs"], {
        cwd: repoRoot,
        env: {
          ...process.env,
          HEXDNS_REPO_ROOT: fixtureRoot,
          HEXDNS_HEXSHIELD_CONTRACT_ROOT: join(externalRoot, "contracts/hexdns-hexshield/v1"),
        },
      }),
      (error) => {
        assert.equal(error.code, 1);
        assert.match(error.stdout, /UNRESOLVED_CONTRACT_ROOT/);
        assert.match(error.stdout, /HexDNS contract root must stay inside the selected HexDNS repo root/);
        assert.doesNotMatch(error.stdout, new RegExp(escapeRegExp(externalRoot)));
        assert.doesNotMatch(error.stderr, new RegExp(escapeRegExp(externalRoot)));
        return true;
      },
    );
  } finally {
    await rm(fixtureRoot, { recursive: true, force: true });
    await rm(externalRoot, { recursive: true, force: true });
  }
});

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
