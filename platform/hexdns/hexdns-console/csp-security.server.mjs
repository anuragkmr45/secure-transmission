import { randomBytes } from "node:crypto";

import { requireCspNonce } from "./csp-nonce.mjs";

export function createCspNonce() {
  return randomBytes(32).toString("base64");
}

export function buildContentSecurityPolicy(value) {
  const nonce = requireCspNonce(value);
  const nonceSource = `'nonce-${nonce}'`;

  return [
    "default-src 'self'",
    "base-uri 'none'",
    "object-src 'none'",
    "frame-ancestors 'none'",
    "frame-src 'none'",
    "form-action 'self'",
    "connect-src 'self'",
    "img-src 'self' data:",
    "font-src 'self'",
    "style-src 'self'",
    `style-src-elem 'self' ${nonceSource}`,
    // React, Radix, Recharts and existing HexDNS views require dynamic style
    // attributes. Keep this exception isolated from executable script policy.
    "style-src-attr 'unsafe-inline'",
    `script-src 'self' ${nonceSource}`,
    `script-src-elem 'self' ${nonceSource}`,
    "script-src-attr 'none'",
  ].join("; ");
}
