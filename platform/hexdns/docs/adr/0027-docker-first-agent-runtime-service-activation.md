---
title: Docker-First Agent Runtime and Service Activation
status: proposed
scope: HexDNS Version 1 Agent packaging and activation
owner_role: Platform Engineer and Tech Lead
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-12
supersedes: [ADR-0006 one-shot runtime clauses, ADR-0007 runtime clauses, ADR-0011 activation clauses]
related_requirements: [BRD-MAT-008, PRD-MAT-008, FRD-MAT-008, NFR-MAT-008, TRD-MAT-008, GA-MAT-008]
related_adrs: [ADR-0020, ADR-0023, ADR-0024]
---

# ADR 0027: Docker-First Agent Runtime and Service Activation

## Status

Proposed. Cross-role content review completed on 2026-07-12; human decision acceptance and implementation evidence remain pending.

## Context

The immutable baseline Agent has enrollment, rendering, validation, promotion, controller and probe foundations, but desired processing is `poll-once`. The B0012 current-worktree candidate adds a supervised jittered loop, cancellation, atomic local state persistence and version-based restart/duplicate guards. No Agent Dockerfile, production Compose service or systemd unit exists. Promotion remains under the state directory and effective daemon-path activation is unproven.

## Decision

- Container is the first supported production Agent packaging model; optional systemd may follow.
- The Agent runs a continuous jittered polling loop with bounded backoff, graceful shutdown and durable claim recovery.
- Record deployment and DNS service configuration are separate modules and evidence streams.
- Runtime is non-root with read-only root filesystem, dropped capabilities, no-new-privileges, bounded writable state/tmpfs, health/readiness and resource/log limits where compatible.
- Each DNS service has a versioned named configuration volume mounted read-write only by the Agent and read-only by the daemon container. Fixed UID/GID and a service-specific shared group constrain access. The Agent writes a new sibling file/directory, fsyncs content and parent metadata, validates it, and promotes it with atomic rename; it never edits the live file in place.
- Each daemon exposes a service-local, non-root activation broker over a service-specific Unix socket volume. The broker is not a shell and accepts only typed, allowlisted `validate`, `reload`, `status` and, where the daemon cannot safely reload, `restart-child` requests. It owns only its daemon child/process signal and fixed validation command; it cannot access Docker, another service, host PID namespaces or arbitrary paths.
- PowerDNS RRset work uses the fenced node-local writer gateway to call the HTTP API on loopback; the Agent never receives the raw PowerDNS API key. PowerDNS service configuration uses its fixed control/child boundary. Unbound activation uses authenticated `unbound-control` on the isolated service-local channel. dnsdist uses its authenticated control interface for supported reloads; a full configuration change uses the broker-owned child restart only after offline config validation.
- Activation order is stage -> native offline validation -> atomic promotion -> typed reload/restart -> effective configuration read-back -> service/DNS probes -> evidence. An unsupported operation, validation failure, broker timeout, reload error or failed health probe fails closed, preserves the currently running configuration where possible, and atomically restores the previous bootable/LKG configuration followed by the same constrained activation. DNS governance then reconciles through a newer generation; the local file restore is not an old deployment replay.
- No Docker socket mount or privileged container is permitted.

## Migration and recovery

Retain existing CLI commands for diagnostics and compatibility. Introduce a Compose Agent profile in shadow mode before mutation. A failed Agent upgrade leaves DNS services and LKG data serving independently.

## Verification required

- Clean container startup, non-root/file-permission checks.
- Continuous polling jitter/backoff and safe shutdown.
- Crash/restart during claim, staging and activation.
- Effective daemon configuration read-back.
- Broker allowlist, socket UID/GID, path traversal/symlink, arbitrary-command and cross-service denial tests.
- PowerDNS API key non-disclosure; Agent and central Manager cannot bypass the local writer gateway.
- Unbound reload, dnsdist supported reload/full child restart and PowerDNS control failures preserve the prior bootable configuration and emit bounded evidence.
- Manager outage while DNS keeps serving.

## Current implementation note

B0012 implements and unit/integration-tests the process-level loop, retry/jitter bounds, graceful cancellation, atomic `state.json` replacement, pending-apply checkpoint and version-based restart decisions. B0013 adds a pinned optional signing trust key, bounded optional freshness/node scope and fail-closed explicit mTLS client construction. Migration 028 and commit `304b7ec` add a monotonic per-node issuance generation and Agent highest-seen state before local mutation. Migration 029 and commit `fe8ea40` move continuous reconciliation to a leased claim: HTTP `204` is an idle result, incomplete claim metadata fails closed, and the opaque token is retained with the mode-`0600` pending terminal result so response-loss retry can acknowledge the same task. There is no claim heartbeat or renewal, and the raw token is protected by file permissions rather than encryption or hardware custody. The default `lab` profile remains bearer-compatible, while commit `ec9bfa9` adds an explicit on-prem `production` profile that fails closed unless HTTPS, mTLS, signed desired state, and expiry enforcement are selected. There is still no rollback-resistant, per-zone epoch/lease/fencing protocol. These candidates do not satisfy this ADR as a whole: no accepted production Agent image, non-root volume contract, typed activation broker, effective daemon read-back, live production mTLS/reconnect, or independent serving-continuity run exists. The ADR remains Proposed and both tasks remain In Progress.
