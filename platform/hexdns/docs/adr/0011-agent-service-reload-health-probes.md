# ADR 0011: Agent Service Reload, DNS Probes, and Health-Gated Apply

## Status

Accepted for Slice 13.

## Context

The agent can already enroll, fetch signed desired state, render configs, promote staged files, and report health. Production operation needs a safer live-apply path: validate staged files, reload only relevant DNS services when explicitly enabled, run service/DNS health checks, mark last-known-good only after health passes, and optionally roll back after health failure.

## Decision

- The default service controller is `noop`. It never mutates services and reports reloads as skipped.
- `command` controller mode executes only explicitly configured argv-style commands. It does not invoke a shell and redacts command output before reporting.
- A configured `command` controller status action is successful only when its trimmed, case-insensitive stdout is exactly `active`; any other successful output is treated as an inactive service and fails the health gate. This keeps custom command mode from turning an exit-code-only or contradictory status into an activation claim.
- `systemd` and `container` are kept behind explicit controller selection. Systemd service names are normalized to known DNS services; container mode uses the command controller foundation rather than implicit Docker calls.
- Real reload remains disabled by default through `HEXDNS_AGENT_ALLOW_SERVICE_RELOAD=false`.
- Restart remains disabled by default through `HEXDNS_AGENT_ALLOW_SERVICE_RESTART=false`.
- Staged config validation is enabled by default and checks manifest presence, role-required files, non-empty files, and manifest checksums.
- DNS probes are local agent checks. They support UDP/TCP A, AAAA, CNAME, TXT response parsing, expected RCODE, expected answers, and required/optional probe behavior.
- `requireDNSProbeSuccess` defaults to `true`. When `allowApply=true`, the polled path requires the health gate and DNS probes unless an operator explicitly opts out with `HEXDNS_AGENT_REQUIRE_DNS_PROBE_SUCCESS=false`.
- The Manager validates, persists and Ed25519-signs `activationProbes` with each desired-state generation. Before active-file promotion or service action, strict polled apply requires that signed list to contain at least one valid required probe; missing, malformed, empty and optional-only lists fail before activation.
- After promotion, all required signed probes must pass and at least one required result must exist before terminal success or last-known-good marking. Restart recovery and an active-version no-op delivery rerun the delivered observation rather than deriving success only from disk markers.
- The node-local probe file remains a separate input for manual apply and periodic diagnostics; it is not the polled desired-state activation contract.
- Safe dry-run remains non-mutating and reports probing as `skipped`; it does not require a probe file.
- Last-known-good is marked only after staged promotion and health gate success.
- Automatic rollback is disabled by default and only runs when both `HEXDNS_AGENT_AUTO_ROLLBACK_ON_HEALTH_FAILURE=true` and rollback are enabled.
- Manager stores validation, reload, DNS probe, health-gate, and rollback summaries in node config-apply records and detailed JSON payloads.

## Consequences

- A single node can now prove production-like safe apply without requiring host systemd in the lab.
- Operators can rehearse reload behavior with no-op and command controllers before enabling production service control.
- Command-controller activation reports now require an explicit active status token, so a successful reload command cannot by itself claim that the daemon is serving the promoted files.
- DNS probes can validate internal answers and strict air-gap refusal without using external network dependencies.
- A real apply no longer reports success merely because probes were disabled, absent, optional-only, or skipped. The same check protects restart recovery and an otherwise-no-op terminal acknowledgement.
- Multi-node HA reload orchestration, production container-controller policy, and complete systemd hardening remain future work.

## Known Limitations

- The command parser intentionally supports simple argv splitting only; complex shell syntax is not supported.
- The systemd controller is still conservative and disabled by policy unless explicitly configured.
- Container reload is a command-controller foundation, not a full Docker Compose orchestration layer.
- DNS probe parsing covers common MVP record types and is not a full DNS library.
- Probe definitions are Manager-issued and signature-bound, but are supplied by the API caller rather than derived from an approved RRset/hash/serial and are still observed by the mutating Agent. A passing probe does not prove that the newly requested RRset was activated, that no extra answers exist, secondary/resolver convergence, fleet convergence, external reachability, or per-zone writer fencing.
- The explicit `requireDNSProbeSuccess=false` escape hatch is retained for bounded non-serving transport/render laboratories and must not be cited as DNS activation evidence.
- Automatic rollback reload of previous config is only as strong as the selected service controller and remains disabled by default.

Implementation evidence: `services/manager-api/internal/api/node_activation_probes.go`, `services/manager-api/migrations/031_node_desired_state_activation_probes.sql`, `services/agent/internal/dnsprobe/dnsprobe.go`, `services/agent/cmd/hexdns-agent/main.go`, and `docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-05/AGENT_SIGNED_ACTIVATION_PROBES_IMPLEMENTATION.md` at commit `00901ab`.
