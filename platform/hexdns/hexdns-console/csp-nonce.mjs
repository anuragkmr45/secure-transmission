export const INTERNAL_CSP_NONCE_HEADER = "x-hexdns-internal-csp-nonce";

// 32 random bytes encoded as padded standard Base64. Keeping one exact shape
// makes it safe to interpolate the value into both an HTML attribute and CSP.
const CSP_NONCE_PATTERN = /^[A-Za-z0-9+/]{43}=$/;

export function normalizeCspNonce(value) {
  return typeof value === "string" && CSP_NONCE_PATTERN.test(value) ? value : undefined;
}

export function requireCspNonce(value) {
  const nonce = normalizeCspNonce(value);
  if (!nonce) throw new Error("CSP nonce must be a 256-bit Base64 value");
  return nonce;
}
