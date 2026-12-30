import { test } from "node:test";
import assert from "node:assert/strict";

import {
  getProfilePolicy,
  listProfiles,
  profileAllowsPlainHttp,
  resolveEffectivePolicy,
} from "../internal/policy/profiles.js";

test("profile catalog includes S1 required profiles", () => {
  const profileNames = listProfiles().map((profile) => profile.profile);

  assert.deepEqual(profileNames, [
    "dev-local",
    "tls-server",
    "mtls-service",
    "mtls-device",
    "db-native-tls",
    "legacy-sidecar",
    "mesh-strict-mtls",
    "pq-tls-experimental",
  ]);
});

test("mTLS profiles require client certificates", () => {
  for (const profile of ["mtls-service", "mtls-device", "mesh-strict-mtls"]) {
    const policy = getProfilePolicy(profile);
    assert.equal(policy.mtlsRequired, true);
    assert.equal(policy.clientCertificateRequired, true);
    assert.equal(policy.minTlsVersion, "TLS1.3");
  }
});

test("plain HTTP is limited to dev-local in dev or lab", () => {
  assert.equal(profileAllowsPlainHttp("dev-local", "dev"), true);
  assert.equal(profileAllowsPlainHttp("dev-local", "lab"), true);
  assert.equal(profileAllowsPlainHttp("dev-local", "prod"), false);
  assert.equal(profileAllowsPlainHttp("tls-server", "dev"), false);
});

test("effective policy summarizes config intent", () => {
  const policy = resolveEffectivePolicy({
    environment: "prod",
    profile: "mtls-service",
    tls_policy: {
      min_version: "TLS1.3",
    },
    mtls: {
      enabled: true,
      client_auth: "required",
    },
  });

  assert.deepEqual(policy, {
    profile: "mtls-service",
    environment: "prod",
    minTlsVersion: "TLS1.3",
    httpsRequired: true,
    plainHttpAllowed: false,
    mtlsRequired: true,
    nativeTlsRequired: false,
    serverNameVerificationRequired: true,
    clientCertificateRequired: true,
    pqExperimental: false,
    tls12FallbackAllowed: false,
  });
});
