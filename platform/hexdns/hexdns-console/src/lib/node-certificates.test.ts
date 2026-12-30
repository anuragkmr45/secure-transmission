import { describe, expect, test } from "bun:test";
import { nodeCertificateOverlapRevokePayload } from "./node-certificates";

const fingerprint = "A".repeat(64);

describe("nodeCertificateOverlapRevokePayload", () => {
  test("accepts a canonical uppercase SHA-256 fingerprint", () => {
    expect(nodeCertificateOverlapRevokePayload(fingerprint)).toEqual({
      payload: { fingerprint },
    });
  });

  test("rejects lowercase or padded fingerprint aliases", () => {
    expect(nodeCertificateOverlapRevokePayload(fingerprint.toLowerCase())).toHaveProperty("error");
    expect(nodeCertificateOverlapRevokePayload(`${fingerprint} `)).toHaveProperty("error");
  });

  test("rejects malformed fingerprint values", () => {
    expect(nodeCertificateOverlapRevokePayload("A".repeat(63))).toHaveProperty("error");
    expect(nodeCertificateOverlapRevokePayload(`${"A".repeat(63)}\uFFFD`)).toHaveProperty("error");
  });
});
