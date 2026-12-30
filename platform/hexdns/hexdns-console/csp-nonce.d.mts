export const INTERNAL_CSP_NONCE_HEADER: "x-hexdns-internal-csp-nonce";
export function normalizeCspNonce(value: unknown): string | undefined;
export function requireCspNonce(value: unknown): string;
