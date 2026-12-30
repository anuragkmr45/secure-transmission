# HexDNS Security Readiness Audit

Date: 2026-07-16 IST
Scope: local repository, Docker lab, bundle verification, frontend rendered no-secret evidence, and release documentation.

## Executive Verdict

Security posture is sufficient for controlled internal UAT/demo with disclosed limitations.

Security posture is not sufficient for production GA.

The current codebase has useful security foundations: guarded defaults, audit integrity checks, secret scans, sanitized support bundle checks, RBAC surfaces, password/session/token policy foundations, TLS/mTLS configuration paths, backup encryption smoke coverage, and local bundle verification. It does not yet have production-grade identity, MFA, key custody, restore execution, external audit anchoring, full secure DNS runtime proof, or production operational certification.

## Evidence Reviewed

| Evidence | Result |
|---|---:|
| `make rc-validate` | PASS |
| `make secret-scan` | PASS |
| `make bundle-secret-scan` | PASS |
| `make support-secret-scan` | PASS by skip; no local support bundle directory existed |
| Rendered frontend no-secret E2E | PASS via full E2E suite |
| Audit integrity smoke | PASS via RC validation |
| Security hardening smoke | PASS via RC validation |
| Compliance smoke | PASS via RC validation |
| Identity smoke | PASS via RC validation as foundation |
| Encrypted backup smoke | PASS via RC validation |
| Secure DNS smoke | PASS as planned/foundation state, not live GA proof |
| T0367 workflow-decision security | PASS at bounded scope: focused Manager/browser, live PostgreSQL ledger probe, 40/40 aggregate, independent review |

## Security Strengths

- Dangerous operations are disabled by default: direct DNS apply, workflow execution/rollback, restore execution, topology apply, DNSSEC, secure DNS transports, and enterprise identity integrations.
- Browser tests and strict contract tests prove API mode calls real `/api/v1` endpoints and mock mode does not silently call Manager APIs.
- High-risk UI actions are role-gated in the frontend, with backend RBAC remaining authoritative.
- Mutating browser actions include idempotency keys where exposed by current UI coverage.
- Support bundle smoke verifies sanitization.
- Repository and generated offline bundle secret scans pass.
- Audit integrity, audit anchoring foundation, compliance summary, and security hardening smokes pass.
- Local on-prem examples now use non-secret placeholder values instead of high-confidence `CHANGE_ME_*` secret strings in the checked example env and health-check defaults.

## Production Security Blockers

| Blocker | Severity | Current state | GA requirement |
|---|---:|---|---|
| Enterprise identity | High | Bounded OIDC code/tests and immutable migration-backed subject binding exist and remain disabled by default; LDAP/MFA are foundations. | Live Keycloak/lifecycle, accepted linking/recovery ceremony, shared session/revocation custody, MFA policy, role mapping, lockout/recovery, and independent audit coverage. |
| Restore execution and key custody | High | Restore planning and encrypted backup smoke exist; restore execution remains guarded. | Tested encrypted restore execution, custody ceremony, escrow, rotation, and recovery evidence. |
| TSIG/backup key custody | High | File/dev custody foundations exist. | KMS/HSM or documented offline custody model with operator ceremony and drills. |
| DNSSEC | High | Planning/control-plane foundation; lab reports not production signing. | Live signing, rollover, trust anchor management, validation, failure drills. |
| Secure DNS | High | DoT/DoH planned/foundation; DoQ unsupported. | Live listener proof, certificate lifecycle, client validation, rotation, downgrade/failure tests. |
| Production installer/reload | High | Installer and reload paths are dry-run/planning or lab-oriented. | Idempotent production execution, rollback, systemd/container reload proof, and operator acceptance. |
| Audit anchoring | Medium | Local/offline anchoring foundation. | WORM or external notarization option, signed anchor export, verifier tooling. |
| Idempotency replay semantics | Medium | Approval/rejection now reserve keys per principal transactionally and reject reuse; most other mutations only record keys, and no path retains/replays the original response. | Server-side canonical request hashing, retained response replay, timeout-after-commit recovery and conflict semantics for all mutating APIs. |
| Agent identity and anti-replay | High | B0013 source-tests pinned optional signing trust, bounded freshness/node scope, exact node CSR binding, validated per-file certificate replacement and previous-fingerprint overlap. Migrations 026-029 and the Agent atomic inbox provide bounded issuance, result retry, per-node generation/high-water, oldest-generation leases, stale-token denial and poison quarantine. Migration 030/commit `a1762f7` add Manager-authorized secret-free dead-letter inventory plus transactional retry/supersede with immutable actor/reason and redacted hash-chained audit. Commit `7a6a469` adds exact live node/task/token lease renewal, hash-only Manager retention and lease-aware Agent cancellation. Commit `ff01a66` adds Manager time to claim/renew responses and derives conservative Agent monotonic deadlines from the Manager-authored window, removing inter-host wall-clock comparison while rejecting invalid/transit-expired windows. Commits `9fc3efd`/`6b47480` purge acknowledged raw claim tokens and default-deny unleased GET plus identity-free/tokenless results; commit `0c95da6` removes the downgrade configuration so neither path can be restored. Commit `0c7a428` compacts only Manager-acknowledged terminal history at capacity, retains a count/time/chained digest, and fails closed on unresolved, unacknowledged, malformed or claim-bearing evidence. Commit `42353d0` adds a latched process-local Manager wall-versus-monotonic jump guard: divergence above five seconds denies claim/renewal before queue mutation, returns no-store `503`, emits a redacted audit, fails readiness, clears the safety metric and activates a critical alert. Commit `bf3f717` verifies one live claim remains unavailable to a competitor and renews with its original token through a scoped Manager restart against the same PostgreSQL primary. Commit `ec9bfa9` adds an explicit on-prem production runtime profile that fails closed unless HTTPS, mTLS, signed desired state, and expiry enforcement are enabled; the default lab profile remains compatibility-only. Fresh signed 30-migration PostgreSQL and service-health smokes pass. The guard is traffic-sampled and restart-resetting; live production mTLS/reconnect, key custody, external trusted time, multi-Manager clock agreement/database failover, per-zone epoch/writer fence, rollback-resistant or encrypted Agent state, general corrupt/unresolved/ambiguous Agent-inbox repair, independent activation proof, step-up/quorum, one-generation credential activation or supervised certificate renewal/revocation/rollover remain absent. | Live TLS loss/reconnect evidence, qualify external/restart-persistent Manager time and multi-instance behavior, per-zone inbox/fencing, identity-bearing cutover, safe observed-state recovery, corrupt/unresolved/ambiguous Agent inbox repair, atomic credential-set activation, reconnect-before-retirement, revocation/cleanup and custody/rollover drills. |
| Scale/chaos evidence | Medium | No production scale, soak, partition, or chaos evidence found. | Capacity targets, test runs, HA failure drills, and published limits. |
| SBOM/vulnerability/license attestation | Medium | Bundle verification exists; legal/security GA attestation remains incomplete. | Real SBOM, vulnerability scan, license review, and release sign-off. |

## Secret Handling Notes

The scanner was adjusted to ignore `deploy/onprem/.env` and `deploy/onprem/.local/*` because those paths are local machine/operator artifacts and should remain gitignored. This is appropriate for commit safety, but it is not a substitute for production secret governance.

Tracked examples must continue using non-secret placeholder values. Real passwords, API keys, private keys, cert private material, enrollment tokens, TSIG secrets, and backup keys must remain outside git and outside generated release docs.

## Security Recommendation

Proceed with internal UAT only when the presenter explicitly discloses the foundation/disabled security areas. Do not run a production pilot until identity, restore/key custody, production reload/apply, installer execution, and HA operational controls are closed or formally waived by the release owner.
