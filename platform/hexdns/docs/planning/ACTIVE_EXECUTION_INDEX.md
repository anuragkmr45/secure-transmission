# Active Execution Index

Generated from `docs/planning/HEXDNS_DELIVERY_TRACKER.csv`.

- Product: HexDNS
- Generated at: 2026-08-01T09:15:43Z
- Tracker SHA-256: `658bcc44c8dd354bef4de9d4734311e844b038e0c17629cb4685b5e10d8acb66`
- Git HEAD: `929e499e0bb589e5afaa20b2063ec1d28fb009bd`
- Active rows: 0
- In Progress: 0
- Blocked: 0

## Active Rows

| ID | Status | Classes | Priority | Risk | Updated | Title |
| --- | --- | --- | --- | --- | --- | --- |

## Blockers

- None

## External Gates

- `HDNS-T0065` `EXTERNAL_INFRASTRUCTURE`: Implement idempotency replay cache and retention policy.
- `HDNS-T0132` `EXTERNAL_INFRASTRUCTURE`: Add full idempotency replay response retention.
- `HDNS-T0398` `EXTERNAL_INFRASTRUCTURE`: Ops - Dockerized frontend build, lint, and test runner
- `HDNS-CODEX-M1` `HUMAN_SIGNOFF`: Governed DNS control-plane completion
- `HDNS-CODEX-M2` `EXTERNAL_INFRASTRUCTURE`: Runtime DNS publication and independent verification
- `HDNS-CODEX-M3` `HUMAN_SIGNOFF`: Console, BFF, identity, and operator workflows
- `HDNS-CODEX-M4` `EXTERNAL_INFRASTRUCTURE`: HexShield integration and release maturity
- `HUMAN-UAT` `HUMAN_SIGNOFF`: Human UAT, manual QA, legal/customer signoff, release and GA
- `PROD-INFRA` `EXTERNAL_INFRASTRUCTURE`: Production hardware, VIP and independent observer proof

## Next Capability

Execute HDNS-CODEX-M1 through HDNS-CODEX-M4 as feature macro-slices; keep clean-target Docker, human UAT, production infrastructure, legal/customer signoff, and manual QA as external gates.
