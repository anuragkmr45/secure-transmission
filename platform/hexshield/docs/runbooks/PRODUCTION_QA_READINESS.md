# Production QA Readiness Runbook

Status: AS_BUILT_PRODUCTION_QA_PREFLIGHT
Owner: HexShield engineering
Last verified date: 2026-12-23
Verification method: Compared production preflight inputs, current candidate checker and recorded contract and lab evidence. No production test was performed.

This runbook defines the software-side production QA preparation that Codex can complete. It does not approve production infrastructure, production credentials, production DNS, production identity governance, production operations, human QA, UAT, or production readiness. Human QA remains `QA_PENDING` until a real QA signer produces an acceptance artifact.

## Scope

Codex-owned preparation includes:

- Executable preflight checks for production readiness documents and evidence labels.
- Software interfaces and fail-closed behavior for key references.
- Local Keycloak and OPA runtime checks plus production setup evidence requirements.
- Local backup/restore, HA, telemetry, alerting, signing, provenance, and supply-chain gates plus production evidence requirements.
- Stable HexDNS candidate pin verification from the local HexDNS repository without live DNS mutation.

This runbook is for QA planning and production-readiness evidence collection. It is not a production deployment guide by itself.

## Production Key Custody

Current implemented software support:

- `development-protected-filesystem` for local/lab protected files.
- `docker-secret` for Docker runtime secret references.
- Production-only references for `pkcs11`, `tpm`, `hsm`, and `external-secret-store` are recognized and fail closed when the provider is not available.
- Secret resolution returns safe fingerprints and provider metadata only.
- No fallback from unavailable production providers to filesystem storage is allowed.
- Raw key material is not stored in PostgreSQL, logs, API responses, UI state, or evidence.

QA can verify the software behavior with:

```bash
npm run qa:key-custody
npm run cp3:nonroot-key-custody-smoke
npm run cp4:secret-rotation-smoke
npm run secret-scan
```

Production evidence still required:

- Approved HSM, TPM, PKCS#11, or external secret-store provider.
- Provider policy showing scoped key access and rotation authority.
- Runtime proof that HexShield can resolve only the approved provider reference.
- Proof that provider outage fails closed.
- Closure or formal accepted-risk disposition for remaining open P1 custody/security findings.
- Security-owner approval for key custody.

Status: `BLOCKED_EXTERNAL` for production key-custody approval.

## Production Identity And Policy

Current implemented software support:

- Local BFF session flow with secure cookies, CSRF, expiry, and revocation.
- Local OIDC Authorization Code with PKCE contract tests.
- Local Keycloak runtime smoke for the supported flow.
- Local signed policy bundle validation.
- Local OPA runtime and signed-bundle rollout smokes.
- Fail-closed behavior for stale, invalid, undefined, replayed, or retired-key policy states.

QA can verify the software behavior with:

```bash
npm run cp4:auth-smoke
npm run cp4:keycloak-runtime-smoke
npm run cp4:opa-runtime-smoke
npm run cp4:opa-bundle-rollout-smoke
npm run cp4:runtime-policy-smoke
```

Production evidence still required:

- Production Keycloak realm export review.
- Production redirect URI, issuer, audience, role mapping, MFA, and step-up policy approval.
- Production Keycloak TLS, HA, backup, restore, and signing-key rotation evidence.
- Production OPA topology, bundle distribution, signing-key custody, rollback guard, and fail-closed rollout evidence.
- Governance approval for roles, devices, break-glass, and maker/checker controls.

Status: `BLOCKED_EXTERNAL` for production Keycloak and production OPA approval.

## Production Operations

Current implemented software support:

- Local Prometheus, Grafana, Alertmanager, OpenTelemetry, backup/restore, HA, release integrity, failure regression, release regression, Docker hardening, supply-chain, and performance gates.
- Signed release attestation with anti-rollback checks.
- Restore anti-replay and forward-recovery checks.
- Evidence validators that keep local, fixture, live external, production, human QA, and UAT labels separate.

QA can verify the software behavior with:

```bash
npm run cp6:prometheus-runtime-smoke
npm run cp6:grafana-alerts-smoke
npm run cp6:alert-delivery-smoke
npm run cp6:otel-runtime-smoke
npm run cp6:telemetry-export-smoke
npm run cp6:backup-restore-smoke
npm run cp6:ha-runtime-smoke
npm run cp6:release-integrity-smoke
npm run cp6:failure-regression-smoke
npm run cp6:release-regression-smoke
npm run qa:docker:hardening
npm run qa:supply-chain
```

Production evidence still required:

- DR and PITR runbook approval plus successful production-like restore drill.
- Production paging and incident ownership approval.
- Production HA/failover proof for API, workers, gateways, database, telemetry, and policy services.
- Production telemetry retention and alert-routing approval.
- Production release signing authority, provenance, SBOM, anti-rollback, and offline verification approval.
- Product/SRE approval for performance targets and production-topology load evidence.

Status: `BLOCKED_EXTERNAL` for production operations approval.

## HexDNS Candidate Status

The [candidate checker](../../scripts/qa/hexdns-candidate-pin.mjs) and
[current contract snapshot](../integrations/hexdns/HEXDNS_CONTRACT_SNAPSHOT.md)
identify `675d90bd44f16c106faac2f15693cf8f5c0e46ed` as the compatibility
baseline. Review its [summary](../../evidence/contracts/hexdns/675d90bd44f16c106faac2f15693cf8f5c0e46ed/contract-summary.json)
and [diff](../../evidence/contracts/hexdns/675d90bd44f16c106faac2f15693cf8f5c0e46ed/contract-diff.json).

The [production preflight](../../scripts/qa/production-readiness-preflight.mjs)
also checks retained evidence for the earlier `75d9b59` candidate. A passing
preflight alone cannot establish compatibility with the current candidate.
Use the [read-only contract checks](LIVE_HEXDNS_QA.md#local-contract-compatibility)
with the correct local HexDNS checkout and record the revision under test.

The pinned candidate package reports:

- Product: `HexDNS`.
- Product version: `0.22.0-rc3`.
- Contract semantic version: `1.0.0`.
- API version: `hexdns-hexshield-application-record-v1`.
- Application-record routes for request, change, desired state, observed state, and authoritative verification.
- DNS-01 routes for present, status, check, cleanup, and cleanup-stale.

The candidate check has status `STABLE_CONTRACT_PIN_VERIFIED_READ_ONLY`.
The separate [Docker lab record](../../evidence/live-hexdns/full.json) covers
read-only observation of previously published DNS-01 and application records.
The released contract still needs to include the removal and tombstone
operations. Site execution, end-to-end activation and approval remain
`BLOCKED_EXTERNAL`.

## Transport checks before site acceptance

Compare each deployed listener with the [security requirements](../security/SECURITY_INVARIANTS.md#transport-and-identity).
The production default is TLS 1.3. TLS 1.2 requires an approved exception and
evidence. At `f5ccf3f` the native TLS settings in the [API](../../services/api/server.js)
and [snapshot provider](../../services/secure-transmission-provider/server.js)
set a TLS 1.2 minimum. The [xDS](../../services/xds/server.js) and
[SDS](../../services/sds/server.js) services set a TLS 1.3 minimum. Verify the
effective policy and mutual authentication on each required connection.
Record the exception or resolve the discrepancy before accepting a deployment.

## Execution Sequence

Run this preflight before production QA planning:

```bash
npm run qa:production:preflight
```

Then run the local human-QA entry checks:

```bash
npm run qa:human:readiness
npm run tracker:validate
npm run secret-scan
git diff --check
```

For full software-side QA, continue with `docs/ga/HUMAN_QA_EXECUTION_RUNBOOK.md`.

## Evidence Package

Retain a redacted package with:

- Repository branch and commit.
- `npm run qa:production:preflight` output.
- Key-custody command results.
- Identity and policy command results.
- Operations command results.
- HexDNS candidate pin summary.
- Explicit external gates and human signoff status.

Do not include production credentials, bearer tokens, session cookies, raw DNS-01 TXT values, ACME account keys, private keys, HSM PINs, Keycloak client secrets, OPA signing keys, or production application data.

## External Gates

The following gates remain outside Codex:

- `production_key_custody_approval`
- `production_key_provider_runtime`
- `production_keycloak_realm_approval`
- `production_keycloak_tls_ha_governance`
- `production_opa_rollout_approval`
- `production_dr_pitr_approval`
- `production_paging_approval`
- `production_ha_failover_approval`
- `production_release_signing_authority`
- `production_provenance_approval`
- `live_hexdns_endpoint_credentials`
- `live_hexdns_safe_domains`
- `human_qa_signoff`
- `human_uat_signoff`

## Acceptance Criteria

Software-side production QA preparation is complete when:

- `npm run qa:production:preflight` passes.
- Local key-reference fail-closed tests pass.
- `npm run qa:key-custody` passes as a local software gate without claiming production approval.
- Local Keycloak and OPA smokes pass.
- Local operations, release, Docker, and supply-chain gates pass or report explicit tool gaps.
- HexDNS candidate pin status is recorded without claiming live evidence.
- Tracker and evidence files keep production gates, human QA, and UAT separate.

HexShield is production-ready only after the external gates above have evidence and authorized signoff.
