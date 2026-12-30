const UNAVAILABLE_MARKER = /\b(?:TOOLING[_ -]?UNAVAILABLE|UNAVAILABLE|NOT[_ -]?INSTALLED|COMMAND[_ -]?NOT[_ -]?FOUND|MISSING[_ -]?SCANNER|SCANNER[_ -]?MISSING)\b/i;
const PASS_MARKER = /\bPASS(?:ED)?(?=$|[\s_:/-])/i;
const NEGATED_PASS = /(?:\b(?:not|never|cannot|must not|is not|are not)\b.{0,40}\bpass(?:ed)?(?=$|[\s_:/-])|\bpass(?:ed)?(?=$|[\s_:/-]).{0,40}\b(?:not|never|cannot)\b)/i;
const FIXTURE_MARKER = /\b(?:TEST[_ -]?FIXTURE[_ -]?ONLY|FIXTURE[_ -]?ONLY|MOCK[_ -]?ONLY|fixture|mock)\b/i;
const RUNTIME_OR_LIVE_CLAIM = /\b(?:RUNTIME[_ -]?(?:EVIDENCE|PASS|PROOF|VERIFIED)|IMPLEMENTED[_ -]?AND[_ -]?RUNTIME[_ -]?VERIFIED|LIVE[_ -]?(?:EVIDENCE|HEXDNS|PASS|PROOF|VERIFIED)|CONTAINS[_ -]?LIVE[^\s]*[_ -]?TRUE|PRODUCTION[_ -]?(?:EVIDENCE|PROOF|VERIFIED)|QA_FULL)\b/i;
const NEGATED_RUNTIME_OR_LIVE = /(?:\b(?:not|never|no|without|cannot|is not|are not)\b.{0,60}\b(?:live|runtime|production|QA_FULL)\b|\b(?:live|runtime|production|QA_FULL)\b.{0,60}\b(?:not|false|pending|blocked)\b)/i;
const EXECUTED_NEGATIVE_RESULT = /\b(?:PASS(?:ED)?|SUCCEED(?:ED)?|COMPLET(?:E|ED)|REJECT(?:ED|ION)|DEN(?:Y|IED|IAL)|PREVENT(?:ED|ION)|FAIL(?:ED)?[_ -]?CLOSED|FAILED[_ -]?AS[_ -]?EXPECTED)\b/i;
const NON_EXECUTED_RESULT = /^(?:NOT[_ -]?RUN|SKIPPED|PENDING|TOOLING[_ -]?UNAVAILABLE|UNKNOWN)\b/i;

export const NEGATIVE_REGRESSION_PATTERN = /\b(?:negative|adversarial|exploit|attack|abuse|unauthori[sz]ed|forg(?:e|ed)|tamper(?:ed|ing)?|malformed|invalid|wrong|stale|replay|rollback|reject(?:ed|ion|s)?|den(?:y|ied|ial)|fail[-_ ]closed)\b/i;

export function containsUnavailablePassClaim(value) {
  const text = String(value ?? "");
  return UNAVAILABLE_MARKER.test(text) && PASS_MARKER.test(text) && !NEGATED_PASS.test(text);
}

export function containsFixtureRuntimeOrLiveClaim(value) {
  const text = String(value ?? "");
  return containsFixtureMarker(text) && containsRuntimeOrLiveClaim(text);
}

export function containsFixtureMarker(value) {
  return FIXTURE_MARKER.test(String(value ?? ""));
}

export function containsRuntimeOrLiveClaim(value) {
  const text = String(value ?? "");
  return RUNTIME_OR_LIVE_CLAIM.test(text) && !NEGATED_RUNTIME_OR_LIVE.test(text);
}

export function hasNegativeRegressionEvidence(value) {
  if (Array.isArray(value)) {
    return value.some((item) => NEGATIVE_REGRESSION_PATTERN.test(String(item ?? "")));
  }
  return NEGATIVE_REGRESSION_PATTERN.test(String(value ?? ""));
}

export function hasNegativeRegressionResult(value) {
  const values = Array.isArray(value) ? value : [value];
  return values.some((item) => {
    const text = String(item ?? "").trim();
    return NEGATIVE_REGRESSION_PATTERN.test(text) &&
      EXECUTED_NEGATIVE_RESULT.test(text) &&
      !NON_EXECUTED_RESULT.test(text);
  });
}

export function isDocumentationPath(value) {
  const path = String(value ?? "").trim().replaceAll("`", "");
  return path.startsWith("docs/") ||
    path === "README.md" ||
    path.endsWith("/README.md") ||
    path.endsWith(".md");
}

export function isImplementationOrTestPath(value) {
  const path = String(value ?? "").trim().replaceAll("`", "");
  return /^(?:browser-tests|cmd|deploy|internal|kubernetes|migrations|proto|schemas|scripts|services|test)\//.test(path) ||
    ["package.json", "Makefile"].includes(path);
}
