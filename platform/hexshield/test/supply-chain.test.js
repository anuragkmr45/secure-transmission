import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const repoRoot = fileURLToPath(new URL("..", import.meta.url));

test("supply-chain gate reports Helm image coverage and release digest blockers", async () => {
  const { stdout } = await execFileAsync("npm", ["run", "qa:supply-chain"], {
    cwd: repoRoot,
    maxBuffer: 20 * 1024 * 1024,
  });
  const result = JSON.parse(stdout.slice(stdout.indexOf("{")));

  assert.equal(result.classification, "PASSED");
  assert.equal(result.production_gate_eligible, false);
  assert.equal(result.image_inventory.helm_image_count, 1);
  assert.equal(result.image_inventory.digest_pinned_helm_image_count, 0);
  assert.equal(result.image_inventory.all_helm_images_digest_pinned, false);
  assert.deepEqual(result.release_blockers, [
    {
      code: "HELM_IMAGE_DIGEST_UNVERIFIED",
      path: "deploy/helm/hexshield/values.yaml",
      image: "registry.local/hexshield/hexdns-dns01-webhook:design-s13",
      status: "BLOCKED_RELEASE_DIGEST_UNAVAILABLE",
    },
  ]);
});
