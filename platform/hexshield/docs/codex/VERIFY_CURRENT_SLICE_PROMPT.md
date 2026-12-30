# Codex Prompt: Independently Verify The Current HexShield Slice

Use this prompt after a slice implementation claims to be ready.

```text
You are independently verifying the current HexShield slice.

Goal:
Verify the implemented slice without expanding scope.

Read first:
- docs/codex/CODEX_START_HERE.md
- AGENTS.md
- WORK_QUEUE.md
- IMPLEMENTATION_STATUS.md
- docs/testing/HEXSHIELD_TEST_STRATEGY.md
- trackers/HEXSHIELD_DEV_VERIFICATION_TRACKER.md

If the slice touches HexDNS, also read:
- docs/integrations/hexdns/HEXDNS_ADAPTER_CONTRACT_FOR_HEXSHIELD.md
- docs/integrations/hexdns/HEXDNS_COMPATIBILITY_FINAL.md

Verification rules:
- Do not add new features.
- Do not hide failures.
- Do not print secrets.
- Do not call PowerDNS directly.
- Do not call HexDNS PostgreSQL directly.
- Do not write zone files directly.
- Verify HexDNS work uses Manager API only.
- Verify production transport requires HTTPS or mTLS.
- Verify raw ACME TXT values, challenge tokens, bearer tokens, Authorization headers, private keys, and secrets are redacted.

Verify:
1. Scope stayed limited to the active slice in IMPLEMENTATION_STATUS.md.
2. WORK_QUEUE.md status and prerequisites are coherent.
3. Tracker rows for the slice use consistent IDs and current statuses.
4. User-facing acceptance test is documented and passes or is clearly blocked.
5. Technical tests cover positive and negative cases appropriate to the slice.
6. Security regression and secret-redaction tests are present where applicable.
7. Docs required by the slice are updated.
8. Evidence is sufficient and does not leak secrets.

Run when available and safe:
- formatter command
- unit tests
- contract tests
- integration tests for available local/lab dependencies
- CLI smoke tests
- markdown lint for docs changes
- secret scan if configured
- git diff --check if git is available

Stop with this structured result:

SLICE_VERIFICATION_RESULT:
SLICE_ID:
FINAL_VERDICT: PASS / NEEDS_FIX / BLOCKED
FILES_INSPECTED:
TESTS_RUN:
TESTS_PASSED:
TESTS_FAILED:
SECURITY_GAPS:
USER_PERSPECTIVE_RESULT:
DOCS_TRACKER_STATUS:
EVIDENCE:
MUST_FIX:
READY_FOR_NEXT_SLICE: true/false
```
