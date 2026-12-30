# Agent Signed Activation Probes Implementation

## Scope and status

Commit `00901ab7cba941565673d51d231f17dcfd4abf36` moves the polled Agent's activation expectations from an unsigned node-local file into the Manager-issued desired-state envelope. The Manager validates and persists `activationProbes`, includes them in Ed25519 signing, and delivers the exact signed probes to the Agent. Real apply, restart recovery, and active-version no-op acknowledgement use those delivered probes before last-known-good or terminal success.

Classification: `VERIFIED_CODE`, `VERIFIED_TEST`, `VERIFIED_POSTGRESQL`, `VERIFIED_LAB`, `VERIFIED_RUNTIME`, `PARTIAL`.

`HDNS-B0011` remains **In Progress**. This checkpoint binds expectations to an issued envelope; it does not derive them from an approved RRset mutation, establish an independent observer, prove fleet convergence, implement production service reload, or provide newer-generation forward recovery.

## Test-first defect reproduction

The bounded slice began with expected-red tests:

1. Agent tests failed because `dnsprobe.ValidateActivationProbes` and the signed desired-state execution path did not exist.
2. Manager tests failed because desired state had no `ActivationProbes` contract and could not prove validation, persistence, claim delivery, or signature binding.
3. Migration tests failed because migration 031 was absent.

One pre-existing lease-clock test also failed after its fixed July 2026 wall-clock fixture moved into the past. Commit `3e8597a` changed only the fixture origin to `time.Now().UTC().Add(time.Second)` while preserving the ten-minute wall jump, one-second monotonic movement, fail-closed response, and no-mutation assertions.

Evidence:

- `services/agent/internal/dnsprobe/dnsprobe_test.go:13`
- `services/agent/cmd/hexdns-agent/main_test.go:513`
- `services/manager-api/internal/api/node_activation_observation_test.go:20`
- `services/manager-api/internal/migrate/migrations_test.go`
- `services/manager-api/internal/api/agent_apply_result_idempotency_test.go`

## Implemented behavior

- The node desired-state API accepts `activationProbes`. The Manager rejects invalid supplied lists with `400 ACTIVATION_PROBES_INVALID` before generation allocation or storage.
- A non-empty list is bounded to 64 probes and must contain at least one required probe. Names are trimmed, case-insensitively unique, and at most 64 characters. Servers must be literal IP addresses; ports, protocols, absolute query names, query types, RCODEs, timeouts, and expected answers are bounded and type checked.
- An empty list remains valid at the Manager boundary so topology/planning paths can exist without inventing observation expectations. A real Agent apply with the default strict policy rejects that envelope before activation.
- Migration 031 adds `node_desired_states.activation_probes jsonb NOT NULL DEFAULT '[]'` with an array constraint. The latest desired-state projection, immutable issued delivery JSON, PostgreSQL reads, and in-memory store preserve the probes.
- The Manager clones the probes into the desired-state model before computing the payload hash and Ed25519 signature. Mutation of an expected answer changes signature verification.
- The Agent validates the signed delivered probes before mutation and runs those exact probes after promotion/service action. It repeats them for restart recovery and an active-version no-op terminal acknowledgement.
- `dnsProbesFile` remains available for manual apply and periodic diagnostics, but the polled real-apply decision no longer depends on that unsigned local file.
- `requireDNSProbeSuccess=false` remains an explicit bounded transport/render-lab opt-out and is not activation evidence.

Evidence:

- `services/manager-api/internal/api/node.go:333-437`
- `services/manager-api/internal/api/node_activation_probes.go:12-143`
- `services/manager-api/internal/models/node.go:68-95`
- `services/manager-api/internal/store/node_postgres.go:953-1076`
- `services/manager-api/migrations/031_node_desired_state_activation_probes.sql:1-15`
- `services/manager-api/openapi/openapi.yaml`
- `services/agent/internal/enrollment/enrollment.go:50-69`
- `services/agent/internal/dnsprobe/dnsprobe.go:46-134`
- `services/agent/cmd/hexdns-agent/main.go:470-727`
- `services/agent/cmd/hexdns-agent/main.go:1565-1632`

## Verification

The following current-source checks passed:

- focused Agent DNS-probe and apply tests;
- focused Manager API, migration, and store tests;
- complete Manager and Agent suites through `make test`;
- Manager and Agent vet/lint;
- fixed OpenAPI route/method parity `186/186`;
- source/version parity `13/13` and maintained Compose rendering `11/11`;
- all 18 maintained API contract fixtures;
- `make lab-service-health-smoke` against all 31 migrations.

The exact-source service-health lab embedded the same required UDP A, TCP A, and strict-air-gap `REFUSED` expectations into two Manager desired-state generations. The Agent verified the signed delivery, promoted the configuration, repeated the observation after Manager restart, retained idempotent replacement behavior, and rejected unissued or mismatched reports. Scoped teardown removed the lab containers and network; the intentionally persistent `lab_manager-db-data` and `lab_pdns-db-data` volumes remain.

Exact immutable source `00901ab7cba941565673d51d231f17dcfd4abf36` also passed:

```text
make frontend-quality-image frontend-quality-all
```

Run `t0395-00901ab7-71320` passed all 31 migrations, client and SSR builds, lint across 181 files with zero errors and 16 warnings, artifact/browser scans, and 142/142 API/mock browser contracts with zero skipped, flaky, or unexpected outcomes. The opaque BFF-session and Keycloak browser-bearer-free contracts remained green. Duration was 363 seconds. Built-in cleanup reported zero project containers, networks, volumes, or runner containers, removed the transient run root, and verified unchanged source.

Evidence identities:

- retained local evidence: `.hexdns-airgap-work/frontend-quality-evidence/t0395-00901ab7-71320.json` (`0600`)
- retained JSON SHA-256: `568b8bbc000d126e0d81322fc7614e915c4a43fffab6e0528c526a4843cd9dca`
- source fingerprint: `3535bc5c45213822046d50551a2173402d570d930307599c86873c164c3ad930`
- Manager image: `sha256:a94fa55ffbc9d2d3196f82abc2e8bc781e3a254267ce0744dd82bd5cba02399f`
- quality image: `sha256:08ce2cff9575d339752300583c6e6c7571889ec87bb9f0008daa1ad028587d28`
- PostgreSQL image: `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`

## Explicit limitations

The expectations are supplied by an operator or API caller. The Manager does not derive the query name, type, RCODE, answers, desired hash, SOA serial, or deployment identity from the approved DNS record mutation. A stale or unrelated expected answer can therefore be signed and pass while the intended record change did not activate.

The Agent remains both mutating controller and observer. There is no read-only primary projection, independent secondary, resolver/client quorum, fleet convergence policy, or external observer. Expected answers have subset semantics: every configured answer must be present, but additional answers do not fail the probe.

There is no per-zone generation, recovery epoch, or PowerDNS-enforced writer fence. Direct provider, ACME DNS-01, manual Agent, and rollback paths do not all use a single governed writer protocol. The default service controller remains `noop`; no production reload gateway is proven.

Automatic rollback remains disabled by default. A post-promotion failure can remain uncertain if rollback is disabled or fails. The Agent inbox and high-water state are mode `0600` but not encrypted, independently anchored, or rollback resistant, and corrupt/ambiguous state has no general repair path. Target recovery still requires a newer fenced generation based on independently verified last-known-good content.

Therefore this checkpoint narrows `HDNS-B0011` but does not satisfy independent observed-state, production activation, per-zone fencing, or forward-recovery exit criteria. Product, release, and GA remain **NO-GO / UNVERIFIED**.
