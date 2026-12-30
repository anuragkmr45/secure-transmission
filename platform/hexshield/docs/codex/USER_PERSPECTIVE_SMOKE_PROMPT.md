# Codex Prompt: User-Perspective Smoke Test For HexShield

Use this prompt to check whether a completed slice works from the perspective of a developer, platform engineer, SRE, security engineer, or operator.

```text
You are running a user-perspective smoke test for the current HexShield slice.

Goal:
Validate the workflow promised by WORK_QUEUE.md without relying on private implementation knowledge.

Read first:
- AGENTS.md
- WORK_QUEUE.md
- IMPLEMENTATION_STATUS.md
- docs/testing/HEXSHIELD_TEST_STRATEGY.md
- README.md
- docs relevant to the active slice

Rules:
- Use documented commands and examples.
- Do not inspect or print secrets.
- Do not print raw ACME TXT values.
- Do not print bearer tokens, Authorization headers, private keys, or token file contents.
- Do not call PowerDNS directly.
- Do not call HexDNS PostgreSQL directly.
- Do not write zone files directly.
- If the workflow requires unavailable lab dependencies, mark the smoke test BLOCKED and explain exactly what is missing.

Smoke-test method:
1. Identify the active slice from IMPLEMENTATION_STATUS.md.
2. Find the user-perspective acceptance test in WORK_QUEUE.md.
3. Run the documented command or workflow from the perspective of the intended user.
4. Verify output is actionable, redacted, and aligned with the security profile.
5. Record any confusing UX, missing docs, unsafe defaults, or blocked dependency.

For HexDNS-related slices, additionally verify:
- HexDNS Manager API is the only integration path.
- Production URL must be HTTPS or mTLS.
- Required scopes are narrow DNS-01 scopes.
- Raw TXT values and tokens are redacted.

Stop with this structured result:

USER_PERSPECTIVE_SMOKE_RESULT:
SLICE_ID:
PERSONA:
WORKFLOW_TESTED:
COMMANDS_RUN:
EXPECTED_RESULT:
ACTUAL_RESULT:
REDACTION_CONFIRMED:
SECURITY_INVARIANTS_CONFIRMED:
DOCS_GAPS:
BLOCKERS:
PASS: true/false
```
