#!/usr/bin/env node
import { readFile } from "node:fs/promises";

const path = "docs/api/FRONTEND_API_HANDOFF.md";
const text = await readFile(path, "utf8");
const requiredSections = [
  "Current frontend shape",
  "Page-to-endpoint mapping",
  "Recommended onboarding request sequence",
  "Request rules",
  "State and next-action rendering",
  "Error handling",
  "Frontend QA questions answered",
  "Browser acceptance",
];
const requiredTerms = [
  "Idempotency-Key",
  "x-csrf-token",
  "manual DNS",
  "fixture",
  "live HexDNS",
  "server-rendered",
  "xDS",
  "SDS",
];
const missingSections = requiredSections.filter((section) => !text.includes(`## ${section}`));
const missingTerms = requiredTerms.filter((term) => !text.toLowerCase().includes(term.toLowerCase()));
const result = {
  ok: missingSections.length === 0 && missingTerms.length === 0,
  path,
  missing_sections: missingSections,
  missing_terms: missingTerms,
  browser_calls_internal_runtime: /browser\s+(?:calls|may call|directly calls)[^.\n]*(?:xds|sds|postgres|hexdns fixture)/is.test(text),
};
console.log(JSON.stringify(result, null, 2));
process.exitCode = result.ok && !result.browser_calls_internal_runtime ? 0 : 1;
