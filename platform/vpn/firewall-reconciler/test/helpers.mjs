import { generateKeyPairSync } from "node:crypto";
import { createSignedSnapshotEnvelope, validateKeyring } from "../src/index.mjs";

export const NOW = Date.parse("2026-07-23T06:00:00.000Z");

const { privateKey, publicKey } = generateKeyPairSync("ed25519");
export const PRIVATE_KEY_PEM = privateKey.export({
  type: "pkcs8",
  format: "pem",
});
export const PUBLIC_KEY_PEM = publicKey.export({
  type: "spki",
  format: "pem",
});

export const KEYRING = validateKeyring(
  {
    schemaVersion: 1,
    keys: [
      {
        keyId: "policy-2026-a",
        algorithm: "Ed25519",
        notBefore: "2026-01-01T00:00:00.000Z",
        notAfter: "2027-01-01T00:00:00.000Z",
        publicKeyPem: PUBLIC_KEY_PEM,
      },
    ],
  },
  NOW,
);

export function snapshot({
  generation = 1,
  policyEpoch = 1,
  issuedAt = "2026-07-23T05:59:00.000Z",
  expiresAt = "2026-07-23T06:09:00.000Z",
  tuples = [],
  gatewayId = "gateway-a",
} = {}) {
  return {
    schemaVersion: 1,
    gatewayId,
    generation,
    policyEpoch,
    issuedAt,
    expiresAt,
    tuples,
  };
}

export function signSnapshot(payload) {
  return createSignedSnapshotEnvelope(
    payload,
    "policy-2026-a",
    PRIVATE_KEY_PEM,
  );
}

export const TCP_TUPLE = Object.freeze({
  sourceIp: "10.64.0.10",
  destinationIp: "10.80.0.20",
  protocol: "tcp",
  destinationPort: 443,
});

export const UDP_TUPLE = Object.freeze({
  sourceIp: "10.64.0.11",
  destinationIp: "10.80.0.53",
  protocol: "udp",
  destinationPort: 53,
});
