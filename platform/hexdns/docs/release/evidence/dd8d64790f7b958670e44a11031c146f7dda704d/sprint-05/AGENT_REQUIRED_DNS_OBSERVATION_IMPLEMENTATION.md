# Agent Required DNS Observation Implementation

## Scope and status

Commit `747e3a32e82b35cd5156e0c5fc9b398064f3a447` closes one bounded false-success path in the Agent. A real Agent apply now requires a usable required DNS-probe definition before local activation and a successful required DNS observation before last-known-good or terminal success. Restart recovery and active-version no-op delivery repeat that observation instead of deriving success only from local file markers.

Classification: `VERIFIED_CODE`, `VERIFIED_TEST`, `VERIFIED_RUNTIME`, `PARTIAL`.

`HDNS-B0011` remains **In Progress**. This checkpoint is not independent observed-state, Agent-only writer cutover, a production activation gateway, or forward recovery.

## Test-first defect reproduction

The implementation followed three expected-red checkpoints:

1. Focused tests initially failed to compile because `requireDNSProbeSuccess` and the required-observation helper did not exist.
2. After the first test scaffold, a missing-probe apply failed only after staged files had already been promoted. This reproduced the missing pre-activation guard; staged rendering is allowed, but active-file promotion and service action must not begin.
3. The first strict implementation also rejected safe dry-run mode. The dry-run regression remained red until dry runs reported DNS probing as `skipped` and stayed non-mutating without probe configuration.

The final focused tests cover configuration loading, missing and optional-only probe definitions, rejection before active-file promotion/service action, manual apply, safe dry run, restart recovery, active-version no-op delivery, required-result aggregation, and diagnostics.

Evidence:

- `services/agent/internal/config/config_test.go:52`
- `services/agent/cmd/hexdns-agent/main_test.go:341`
- `services/agent/cmd/hexdns-agent/main_test.go:456`
- `services/agent/cmd/hexdns-agent/main_test.go:480`
- `services/agent/cmd/hexdns-agent/main_test.go:511`
- `services/agent/cmd/hexdns-agent/main_test.go:533`
- `services/agent/internal/diagnostics/diagnostics_test.go`

## Implemented behavior

- `requireDNSProbeSuccess` defaults to `true`; `HEXDNS_AGENT_REQUIRE_DNS_PROBE_SUCCESS` is its strict boolean environment override.
- Startup rejects `allowApply=true` with required observation when the health gate is disabled, DNS probes are disabled, or `dnsProbesFile` is empty.
- After staged rendering but before active-file promotion or service action, the Agent loads the probe file and requires at least one probe marked `required`. Missing, unreadable, malformed, empty, or optional-only definitions fail before activation.
- After promotion and configured service actions, every required probe must pass and at least one required result must exist. Only then may the Agent mark last-known-good and report terminal success.
- Manual apply returns a non-zero error when the health gate fails.
- Restart recovery and active-version no-op delivery rerun the same required observation before reporting success.
- Safe dry-run remains available without a probe file and reports the DNS-probe phase as `skipped`.
- Metrics and the diagnostic snapshot expose `hexdns_agent_require_dns_probe_success` / `requireDNSProbeSuccess` without exposing probe answers as secrets.

Evidence:

- `services/agent/internal/config/config.go:55-58`
- `services/agent/internal/config/config.go:66-90`
- `services/agent/internal/config/config.go:202-263`
- `services/agent/cmd/hexdns-agent/main.go:464-505`
- `services/agent/cmd/hexdns-agent/main.go:544-603`
- `services/agent/cmd/hexdns-agent/main.go:643-694`
- `services/agent/cmd/hexdns-agent/main.go:983-1044`
- `services/agent/cmd/hexdns-agent/main.go:1543-1662`
- `services/agent/internal/diagnostics/diagnostics.go:15-20`
- `services/agent/internal/diagnostics/diagnostics.go:80-91`

## Runtime verification

The following committed-source checks passed:

- `make fmt-check test-agent`
- full Manager tests and Manager/Agent vet checks
- `make lab-agent-smoke`
- `make lab-agent-secure-smoke`
- `make lab-service-health-smoke`

The basic and signed Agent labs set `requireDNSProbeSuccess=false` because they test enrollment, delivery, signature, rendering and transport rather than serving observation. Their health-gate result must not be cited as DNS publication evidence. The service-health lab keeps the default strict behavior and configures three required probes: an exact internal A answer over UDP, the same answer over TCP through dnsdist, and an external-name `REFUSED` result. It passed signed leased apply, Manager recording of the passed probe gate, and its existing Manager-restart journey.

After the lab, scoped teardown removed its containers and networks. The intentionally persistent `lab_manager-db-data` and `lab_pdns-db-data` volumes remain; no zero-resource claim is made for that lab run.

Exact immutable source `747e3a32e82b35cd5156e0c5fc9b398064f3a447` then passed:

```text
make frontend-quality-image frontend-quality-all
```

Run `t0395-747e3a32-60211` passed all 30 migrations, client and SSR builds, lint across 181 files with zero errors and 16 warnings, artifact/browser scans, and 142/142 API/mock browser contracts with zero skipped, flaky, or unexpected outcomes. The opaque BFF-session and Keycloak browser-bearer-free contracts remained green. Duration was 417 seconds and the built-in cleanup reported zero project containers, networks, volumes, or runner containers with unchanged source.

Evidence identities:

- retained local evidence: `.hexdns-airgap-work/frontend-quality-evidence/t0395-747e3a32-60211.json` (`0600`)
- retained JSON SHA-256: `9e896864083caf4256959e9867721bea211a0d687635653a660b7ea125ec32b4`
- source fingerprint: `fb9bb983c7b798b5e6f8446b7fe3576f56d0d4004efa30fdb859041835f4e065`
- Manager image: `sha256:33c2832931d48defe55ed70bd91e8b778d479df6959183276edd8aa4b2f2d975`
- quality image: `sha256:31f36646599ec5f558b9f9d1b8cb2ae657ada123ee34d103e7304967425462e2`
- PostgreSQL image: `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`

## Explicit limitations

The required probes are static Agent-local configuration. They are not derived from the desired RRset or expected desired hash, are not executed by an independent non-writer observer, and do not prove primary read-back through a read-only projection, secondary quorum, resolver/cache convergence, external reachability, fleet convergence, or dnsdist/Unbound behavior except where the configured probe happens to traverse those components.

A static probe can pass while newly desired content was not activated. The service controller remains `noop` and reload/restart remain disabled by default, so this checkpoint does not prove a production daemon reload gateway. PowerDNS does not validate a per-zone fence, the Manager compatibility provider path still exists, and target Agent-only ownership is not established.

Automatic rollback remains disabled by default. When a post-promotion probe fails and rollback is disabled or fails, the local state is reported failed/uncertain but may already contain promoted files. Target recovery still requires a newer fenced generation based on independently verified last-known-good content; old-generation activation or inverse provider rollback is not accepted as complete recovery.

Therefore this checkpoint narrows `HDNS-B0011` but does not satisfy ADR-0025 observation, ADR-0026 forward recovery, ADR-0027 production activation, or the Sprint-06/07 canary and independent-observer exits. Product, release, and GA remain **NO-GO / UNVERIFIED**.
