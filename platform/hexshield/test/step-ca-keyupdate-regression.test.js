import assert from "node:assert/strict";
import test from "node:test";

import {
  analyzeKeyUpdateResults,
  createKeyUpdateSteps,
  GO_INSPECTOR_IMAGE,
  parseGoVersionMetadata,
  TARGET_IMAGE,
  TEST_NAME,
} from "../scripts/qa/step-ca-keyupdate-regression.mjs";

const validGoTestOutput = `=== RUN   ${TEST_NAME}\n--- PASS: ${TEST_NAME} (0.00s)\nPASS\nok  \tcrypto/tls\t0.123s\n`;
const validStepCaMetadata = `/scan/step-ca: go1.26.2\n\tpath\tgithub.com/smallstep/certificates/cmd/step-ca\n\tmod\tgithub.com/smallstep/certificates\tv0.30.2\th1:fixture\n`;
const validStepMetadata = `/scan/step: go1.26.2\n\tpath\tgithub.com/smallstep/cli/cmd/step\n\tmod\tgithub.com/smallstep/cli\tv0.30.2\th1:fixture\n`;

test("step-ca KeyUpdate regression plan is bounded and network-isolated", () => {
  const steps = createKeyUpdateSteps();
  const goTest = steps.find((step) => step.id === "go_crypto_tls_multiple_keyupdate");

  assert.ok(goTest);
  assert.equal(goTest.command, "docker");
  assert.ok(goTest.args.includes("--network"));
  assert.ok(goTest.args.includes("none"));
  assert.ok(goTest.args.includes("--pids-limit"));
  assert.ok(goTest.args.includes("--memory"));
  assert.ok(goTest.args.includes("--cpus"));
  assert.ok(goTest.args.includes("--cap-drop"));
  assert.ok(goTest.args.includes("ALL"));
  assert.ok(goTest.args.includes("no-new-privileges:true"));
  assert.ok(goTest.args.includes(GO_INSPECTOR_IMAGE));
  assert.ok(goTest.args.includes(`^${TEST_NAME}$`));
  assert.ok(steps.find((step) => step.id === "inspect_step_ca_image").args.includes(TARGET_IMAGE));
});

test("step-ca KeyUpdate regression passes with upstream test and patched binary metadata", () => {
  const summary = analyzeKeyUpdateResults({
    results: validResults(),
    cleanup: {
      temporary_workspace_removed: true,
      inspection_container_removed: true,
    },
  });

  assert.equal(summary.ok, true);
  assert.equal(summary.classification, "STEP_CA_KEYUPDATE_REGRESSION_PASSED");
  assert.equal(summary.evidence.upstream_multiple_keyupdate_test_passed, true);
  assert.equal(summary.evidence.binary_metadata_patched, true);
  assert.deepEqual(summary.closure_remaining, ["independent retest", "QA/UAT and production approval"]);
  assert.equal(summary.contains_live_hexdns_evidence, false);
  assert.equal(summary.contains_human_qa_signoff, false);
  assert.equal(summary.production_gate_eligible, false);
});

test("step-ca KeyUpdate regression fails when upstream multiple-KeyUpdate test fails", () => {
  const results = validResults().map((result) =>
    result.id === "go_crypto_tls_multiple_keyupdate"
      ? { ...result, status: 1, stdout: "FAIL\n", stderr: "tls: unexpected pass\n" }
      : result,
  );
  const summary = analyzeKeyUpdateResults({
    results,
    cleanup: {
      temporary_workspace_removed: true,
      inspection_container_removed: true,
    },
  });

  assert.equal(summary.ok, false);
  assert.equal(summary.classification, "STEP_CA_KEYUPDATE_REGRESSION_FAILED");
  assert.equal(summary.evidence.upstream_multiple_keyupdate_test_passed, false);
});

test("step-ca KeyUpdate regression fails when final binary metadata is not patched", () => {
  const results = validResults().map((result) =>
    result.id === "inspect_step_ca_binary_metadata"
      ? { ...result, stdout: validStepCaMetadata.replace("go1.26.2", "go1.26.1") }
      : result,
  );
  const summary = analyzeKeyUpdateResults({
    results,
    cleanup: {
      temporary_workspace_removed: true,
      inspection_container_removed: true,
    },
  });

  assert.equal(summary.ok, false);
  assert.equal(summary.evidence.binary_metadata_patched, false);
  assert.equal(summary.evidence.step_ca_binary_go_version, "go1.26.1");
});

test("step-ca KeyUpdate regression fails when cleanup is incomplete", () => {
  const summary = analyzeKeyUpdateResults({
    results: validResults(),
    cleanup: {
      temporary_workspace_removed: true,
      inspection_container_removed: false,
    },
  });

  assert.equal(summary.ok, false);
  assert.equal(summary.evidence.temporary_workspace_removed, true);
  assert.equal(summary.evidence.inspection_container_removed, false);
});

test("Go version metadata parser extracts module identity", () => {
  assert.deepEqual(parseGoVersionMetadata(validStepMetadata), {
    go_version: "go1.26.2",
    module_path: "github.com/smallstep/cli",
    module_version: "v0.30.2",
  });
});

function validResults() {
  return [
    result("inspect_go_builder_image"),
    result("inspect_step_ca_image"),
    result("go_crypto_tls_multiple_keyupdate", { stdout: validGoTestOutput }),
    result("create_step_ca_inspection_container"),
    result("copy_step_ca_binary"),
    result("copy_step_binary"),
    result("inspect_step_ca_binary_metadata", { stdout: validStepCaMetadata }),
    result("inspect_step_binary_metadata", { stdout: validStepMetadata }),
  ];
}

function result(id, overrides = {}) {
  return {
    id,
    command: `fixture ${id}`,
    status: 0,
    signal: null,
    stdout: "",
    stderr: "",
    ...overrides,
  };
}
