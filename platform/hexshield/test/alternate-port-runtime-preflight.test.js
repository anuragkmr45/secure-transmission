import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { promisify } from "node:util";
import test from "node:test";

const execFileAsync = promisify(execFile);
const scriptPath = new URL("../scripts/qa/alternate-port-runtime-preflight.mjs", import.meta.url);
const scriptText = await readFile(scriptPath, "utf8");

test("alternate-port runtime preflight is wired as a public command", async () => {
  const packageJson = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));

  assert.equal(
    packageJson.scripts["qa:compose-ports:runtime-preflight"],
    "node scripts/qa/alternate-port-runtime-preflight.mjs",
  );
});

test("alternate-port runtime preflight preserves external and QA boundaries", () => {
  assert.match(scriptText, /started_docker_services:\s*false/);
  assert.match(scriptText, /contacted_external_services:\s*false/);
  assert.match(scriptText, /implicit_image_pulls_allowed:\s*false/);
  assert.match(scriptText, /full_runtime_retest_passed:\s*false/);
  assert.match(scriptText, /full_runtime_retest_claimed:\s*false/);
  assert.match(scriptText, /qa_full_claimed:\s*false/);
  assert.match(scriptText, /live_hexdns_claimed:\s*false/);
  assert.match(scriptText, /production_ready_claimed:\s*false/);
  assert.match(scriptText, /missing_exact_digest_image_is_not_pass:\s*true/);
  assert.match(scriptText, /compose_render_is_not_runtime_enforcement:\s*true/);
});

test("alternate-port runtime preflight fails closed when exact local images are missing", async () => {
  const fakeBin = await mkdir(join(tmpdir(), `hexshield-alt-port-preflight-${process.pid}-`), {
    recursive: true,
  });
  const fakeDocker = join(fakeBin, "docker");
  await writeFile(fakeDocker, `#!/bin/sh
if [ "$1" = "compose" ]; then
  cat <<'JSON'
{"services":{"hexshield-api":{"image":"hexshield/node-runtime:0.17.2-s17c","ports":[{"host_ip":"127.0.0.1","published":"28080","target":8080}]},"hexshield-prometheus":{"image":"prom/prometheus:v2.55.1@sha256:missing","ports":[{"host_ip":"127.0.0.1","published":"29090","target":9090}]}}}
JSON
  exit 0
fi
if [ "$1" = "image" ] && [ "$2" = "inspect" ]; then
  case "$3" in
    hexshield/node-runtime:0.17.2-s17c) echo "sha256:local-node"; exit 0 ;;
    *) echo "No such image: $3" >&2; exit 1 ;;
  esac
fi
echo "unexpected fake docker call" >&2
exit 1
`);
  await execFileAsync("chmod", ["0755", fakeDocker]);

  try {
    await execFileAsync(process.execPath, [scriptPath.pathname], {
      env: {
        ...process.env,
        PATH: `${fakeBin}:/usr/bin:/bin`,
      },
      maxBuffer: 1024 * 1024,
    });
    assert.fail("alternate-port preflight should fail closed");
  } catch (error) {
    assert.equal(error.code, 3);
    const body = JSON.parse(error.stdout);
    assert.equal(body.ok, false);
    assert.equal(body.status, "BLOCKED_EXTERNAL");
    assert.equal(body.classification, "M2_ALTERNATE_PORT_RUNTIME_PREFLIGHT_BLOCKED_LOCAL_IMAGES_MISSING");
    assert.equal(body.started_docker_services, false);
    assert.equal(body.contacted_external_services, false);
    assert.deepEqual(body.missing_required_images, ["prom/prometheus:v2.55.1@sha256:missing"]);
  }
});
