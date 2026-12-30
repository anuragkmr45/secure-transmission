export interface NodeCertificateOverlapRevokePayload {
  fingerprint: string;
}

const CANONICAL_SHA256_FINGERPRINT = /^[A-F0-9]{64}$/;

export function nodeCertificateOverlapRevokePayload(
  fingerprint: string,
): { payload: NodeCertificateOverlapRevokePayload } | { error: string } {
  const value = fingerprint;
  if (!CANONICAL_SHA256_FINGERPRINT.test(value)) {
    return { error: "Select a canonical retained certificate fingerprint to revoke." };
  }
  return { payload: { fingerprint: value } };
}
