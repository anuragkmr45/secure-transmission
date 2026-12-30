import test from "node:test";
import assert from "node:assert/strict";

import {
  analyzeRegressionResults,
  createRegressionSteps,
} from "../scripts/qa/step-ca-renewal-regression.mjs";

test("step-ca renewal regression plan uses a project-scoped Docker stack", () => {
  const steps = createRegressionSteps({
    project: "hexshield-stepca-renewal-test",
    rootCaPath: "/tmp/hexshield-step-ca-renewal-root-ca-test.crt",
    controlCertPath: "/tmp/hexshield-step-ca-renewal-control-test.crt",
    controlKeyPath: "/tmp/hexshield-step-ca-renewal-control-test.key",
  });

  assert.equal(steps[0].id, "prepare_pki_dev");
  assert.equal(steps.find((step) => step.id === "cleanup_before").cleanup, true);
  assert.ok(steps.find((step) => step.id === "start_pki_stack").args.includes("hexshield-step-ca"));
  assert.ok(steps.find((step) => step.id === "start_gateway_stack").args.includes("envoy-gateway-a"));
  assert.ok(steps.find((step) => step.id === "copy_root_ca").args.includes("/tmp/hexshield-step-ca-renewal-root-ca-test.crt"));
  assert.ok(steps.find((step) => step.id === "copy_control_client_cert").args.includes("/tmp/hexshield-step-ca-renewal-control-test.crt"));
  assert.ok(steps.find((step) => step.id === "copy_control_client_key").args.includes("/tmp/hexshield-step-ca-renewal-control-test.key"));
  assert.deepEqual(
    steps.find((step) => step.id === "cp5_renewed_sds_runtime").env,
    {
      HEXSHIELD_CP3_ROOT_CA: "/tmp/hexshield-step-ca-renewal-root-ca-test.crt",
      HEXSHIELD_CP3_CONTROL_CERT: "/tmp/hexshield-step-ca-renewal-control-test.crt",
      HEXSHIELD_CP3_CONTROL_KEY: "/tmp/hexshield-step-ca-renewal-control-test.key",
    },
  );
});

test("step-ca renewal regression passes with CP2 issuance and renewed SDS evidence", () => {
  const steps = createRegressionSteps();
  const results = successfulResults(steps);
  const summary = analyzeRegressionResults({
    steps,
    results,
    cleanupResult: cleanupResult(0),
    rootCaRemoved: true,
    controlCertRemoved: true,
    controlKeyRemoved: true,
  });

  assert.equal(summary.ok, true);
  assert.equal(summary.classification, "STEP_CA_RENEWAL_REGRESSION_PASSED");
  assert.equal(summary.evidence.cp2_issuance_passed, true);
  assert.equal(summary.evidence.renewed_sds_runtime_passed, true);
  assert.equal(summary.evidence.raw_private_key_returned, false);
  assert.equal(summary.evidence.key_reference_returned, false);
  assert.equal(summary.evidence.root_ca_copy_removed, true);
  assert.equal(summary.evidence.control_client_cert_removed, true);
  assert.equal(summary.evidence.control_client_key_removed, true);
  assert.equal(summary.contains_live_hexdns_evidence, false);
  assert.equal(summary.contains_human_qa_signoff, false);
  assert.equal(summary.production_gate_eligible, false);
});

test("step-ca renewal regression fails if renewed SDS does not serve the renewed serial", () => {
  const steps = createRegressionSteps();
  const results = successfulResults(steps, {
    renewed: { live_served_serial_matches_renewed_certificate: false },
  });
  const summary = analyzeRegressionResults({
    steps,
    results,
    cleanupResult: cleanupResult(0),
    rootCaRemoved: true,
    controlCertRemoved: true,
    controlKeyRemoved: true,
  });

  assert.equal(summary.ok, false);
  assert.equal(summary.classification, "STEP_CA_RENEWAL_REGRESSION_FAILED");
  assert.equal(summary.evidence.renewed_sds_runtime_passed, false);
});

test("step-ca renewal regression fails if renewal output leaks key references", () => {
  const steps = createRegressionSteps();
  const results = successfulResults(steps, {
    renewed: { key_reference_returned: true },
  });
  const summary = analyzeRegressionResults({
    steps,
    results,
    cleanupResult: cleanupResult(0),
    rootCaRemoved: true,
    controlCertRemoved: true,
    controlKeyRemoved: true,
  });

  assert.equal(summary.ok, false);
  assert.equal(summary.evidence.key_reference_returned, true);
});

function successfulResults(steps, overrides = {}) {
  return steps.map((step) => ({
    id: step.id,
    command: `${step.command} ${step.args.join(" ")}`,
    status: 0,
    signal: null,
    duration_ms: 1,
    stdout: step.id === "cp5_renewed_sds_runtime"
      ? JSON.stringify({
        ok: true,
        live_served_serial_matches_renewed_certificate: true,
        served_serial_changed_after_renewal: true,
        serial_retained_after_invalid_renewed_sds: true,
        raw_private_key_returned: false,
        key_reference_returned: false,
        ...overrides.renewed,
      })
      : "{}",
    stderr: "",
  }));
}

function cleanupResult(status) {
  return {
    id: "cleanup_after",
    command: "docker compose down",
    status,
    signal: null,
    duration_ms: 1,
    stdout: "",
    stderr: "",
  };
}
