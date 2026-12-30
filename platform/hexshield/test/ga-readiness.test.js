import { readFileSync } from "node:fs";
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  HEXDNS_NETWORK_READINESS_LEVELS,
  classifyHexDnsNetworkReadiness,
  REQUIRED_GATES,
  validateGaReadinessDocument,
} from "../scripts/ga-readiness-check.js";

const templateFile = new URL(
  "../evidence/ga-readiness/ga-readiness.template.json",
  import.meta.url,
).pathname;

test("GA readiness template contains all required gates and stays QA pending", () => {
  const document = JSON.parse(readFileSync(templateFile, "utf8"));
  const result = validateGaReadinessDocument(document);

  assert.equal(result.ok, true);
  assert.equal(result.gatesChecked, REQUIRED_GATES.length);
  assert.equal(document.qa_status, "QA_PENDING");
  assert.equal(document.qa_full_claimed, false);
  assert.deepEqual(document.gates.map((gate) => gate.id), REQUIRED_GATES);
});

test("GA readiness validation rejects QA_FULL without evidence and signoff", () => {
  const document = JSON.parse(readFileSync(templateFile, "utf8"));
  document.gates[0].status = "QA_FULL";

  const result = validateGaReadinessDocument(document);

  assert.equal(result.ok, false);
  assert.ok(result.issues.some((issue) => issue.code === "ga_qa_full_without_evidence"));
});

test("GA readiness validation rejects secret-like evidence strings", () => {
  const document = JSON.parse(readFileSync(templateFile, "utf8"));
  document.gates[0].evidence_files = [
    "Authorization: " + "Bearer " + "unsafe-token-value",
  ];

  const result = validateGaReadinessDocument(document);

  assert.equal(result.ok, false);
  assert.ok(result.issues.some((issue) => issue.code === "ga_sensitive_evidence_detected"));
});

test("HexDNS network readiness levels classify localhost and lab proof safely", () => {
  assert.deepEqual(HEXDNS_NETWORK_READINESS_LEVELS.map((level) => level.level), ["L0", "L1", "L2", "L3", "L4"]);

  const localhost = classifyHexDnsNetworkReadiness({
    network_readiness: {
      levels: {
        L0: {
          status: "PASS",
          endpoint: "http://127.0.0.1:18080",
        },
      },
    },
  });
  assert.equal(localhost.highestLevel, "L0");
  assert.equal(localhost.verificationLevel, "BLOCKED");
  assert.equal(localhost.s17dStatus, "BLOCKED");
  assert.equal(localhost.productionAirgapNetworkProof, "PENDING");

  const labNonLocal = classifyHexDnsNetworkReadiness({
    network_readiness: {
      levels: {
        L1: {
          status: "PASS",
          endpoint: "http://host.docker.internal:18080",
        },
      },
    },
  });
  assert.equal(labNonLocal.highestLevel, "L1");
  assert.equal(labNonLocal.verificationLevel, "DEV_PARTIAL");
  assert.equal(labNonLocal.productionAirgapNetworkProof, "PENDING");
  assert.equal(labNonLocal.productionSecureNetworkProof, "PENDING");
});

test("HexDNS network readiness requires non-loopback and secure production proof", () => {
  const hostDockerClaimingAirgap = classifyHexDnsNetworkReadiness({
    network_readiness: {
      current_level: "L2",
      levels: {
        L2: {
          status: "PASS",
          endpoint: "http://host.docker.internal:18080",
          separate_network_namespace: true,
        },
      },
    },
  });
  assert.equal(hostDockerClaimingAirgap.highestLevel, "L1");
  assert.ok(hostDockerClaimingAirgap.issues.some((issue) => issue.code === "ga003_network_level_endpoint_too_weak"));

  const airgapNetwork = classifyHexDnsNetworkReadiness({
    network_readiness: {
      levels: {
        L2: {
          status: "PASS",
          endpoint: "http://10.20.0.15:18080",
          separate_network_namespace: true,
        },
      },
    },
  });
  assert.equal(airgapNetwork.highestLevel, "L2");
  assert.equal(airgapNetwork.productionAirgapNetworkProof, "PASS");
  assert.equal(airgapNetwork.productionSecureNetworkProof, "PENDING");

  const productionSecure = classifyHexDnsNetworkReadiness({
    network_readiness: {
      levels: {
        L3: {
          status: "PASS",
          endpoint: "https://hexdns-manager.ops.prod.infra.local",
          separate_network_namespace: true,
          transport: "mTLS",
        },
      },
    },
  });
  assert.equal(productionSecure.highestLevel, "L3");
  assert.equal(productionSecure.productionSecureNetworkProof, "PASS");
  assert.equal(productionSecure.fullE2eProof, "PENDING/BLOCKED");
});

test("HexDNS L4 requires actual step-ca certificate issuance", () => {
  const missingStepCa = classifyHexDnsNetworkReadiness({
    network_readiness: {
      current_level: "L4",
      levels: {
        L4: {
          status: "PASS",
          endpoint: "https://hexdns-manager.ops.prod.infra.local",
          separate_network_namespace: true,
          transport: "mTLS",
        },
      },
    },
    step_ca: {
      status: "MISSING_IN_HEXDNS_REPO",
    },
  });
  assert.equal(missingStepCa.highestLevel, "L3");
  assert.equal(missingStepCa.fullE2eProof, "PENDING/BLOCKED");
  assert.ok(missingStepCa.issues.some((issue) => issue.code === "ga003_l4_requires_step_ca"));

  const fullE2e = classifyHexDnsNetworkReadiness({
    network_readiness: {
      levels: {
        L4: {
          status: "PASS",
          endpoint: "https://hexdns-manager.ops.prod.infra.local",
          separate_network_namespace: true,
          transport: "mTLS",
          step_ca: {
            status: "PASS",
            certificate_issued: true,
          },
        },
      },
    },
  });
  assert.equal(fullE2e.highestLevel, "L4");
  assert.equal(fullE2e.fullE2eProof, "PASS");
  assert.equal(fullE2e.verificationLevel, "DEV_FULL");
});

test("GA readiness validation rejects GA-003 QA_FULL below L4", () => {
  const document = JSON.parse(readFileSync(templateFile, "utf8"));
  const ga003 = document.gates.find((gate) => gate.id === "GA-003");
  ga003.status = "QA_FULL";
  ga003.qa_signoff = { approver: "qa-owner", approved_at: "2026-06-19T00:00:00Z" };
  ga003.network_readiness = {
    levels: {
      L1: {
        status: "PASS",
        endpoint: "http://host.docker.internal:18080",
      },
    },
  };

  const result = validateGaReadinessDocument(document);

  assert.equal(result.ok, false);
  assert.ok(result.issues.some((issue) => issue.code === "ga003_qa_full_requires_l4"));
});
