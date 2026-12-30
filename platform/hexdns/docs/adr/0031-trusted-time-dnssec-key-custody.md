---
title: Trusted Time, DNSSEC Signing Separation and Production Key Custody
status: proposed
scope: HexDNS Version 1 time, DNSSEC and key custody
owner_role: Security Engineer and DNS Engineer
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-12
supersedes: [ADR-0014 key-custody clauses, ADR-0018 production DNSSEC clauses]
related_requirements: [BRD-MAT-012, PRD-MAT-012, FRD-MAT-012, NFR-MAT-012, TRD-MAT-012, GA-MAT-012]
related_adrs: [ADR-0024, ADR-0026, ADR-0030]
---

# ADR 0031: Trusted Time, DNSSEC Signing Separation and Production Key Custody

## Status

Proposed. Cross-role content review completed on 2026-07-12; human decision acceptance and implementation evidence remain pending.

## Context

Agent time synchronization is an explicit placeholder. DNSSEC schema stores public/status/rollover planning and intentionally no private key, while Manager directly asks PowerDNS for DNSSEC operations. Rollover execution and HSM integration are absent; current CA/signing/encryption keys are local-file or development modes.

## Decision

- Deployments define approved internal time sources and measure offset, source age/quality and uncertainty.
- Excessive skew, backward movement or unavailable trusted time blocks new signed mutation, lease acquisition and rollover while last valid DNS serving continues.
- DNSSEC/deployment/software signing roles are separated from normal Manager runtime.
- The HexDNS V1 candidate authoritative path uses PowerDNS online signing on the hidden primary. Production DNSSEC private keys must remain non-exportable behind a production-approved HSM interface; plaintext database/file/dev keys are lab-only and rejected by the production profile. Native PowerDNS PKCS#11 is only a candidate because the official PowerDNS documentation labels it experimental. It is not production-eligible until the exact pinned build/profile passes supportability, custody, security, restart, load, rollover, backup/recovery and hardware-integration qualification.
- Manager stores approved DNSSEC policy, lifecycle intent, public key/DS metadata and evidence references only. DNSSEC intent is delivered through the normal signed outbox/inbox protocol, and the fenced Agent is the sole normal caller of the local writer gateway for PowerDNS DNSSEC mutation commands. Neither desired-state payloads nor Agent durable state contain private key bytes or exportable key material.
- Signed zone data propagates from the hidden primary to read-only secondaries through the normal authenticated transfer path. An external offline signer or pre-signed-zone import is outside V1 and requires a later ADR because it changes serial, transfer, custody and writer ownership.
- DNSSEC defines KSK/ZSK/CSK prepublish, activate, retire, revoke and emergency forward-rollover states with trust-anchor sequencing and signature-expiry monitoring.
- APIs, backups, logs and support evidence contain public metadata and references, never private key material.
- Agent node-identity renewal is a supervised CSR lifecycle. Manager binds CSR Subject/SAN/extended usage to the authenticated node and authorized inventory rather than trusting requester-supplied identity fields. Agent stages and validates certificate plus CA as one atomic credential set; Manager accepts a bounded old/new fingerprint overlap until the Agent proves mTLS reconnect with the new identity, then retires/revokes the old fingerprint. Failure preserves the old usable identity and alerts. Key reuse versus rotation is an explicit policy. The current manual `cert-renew` command is a foundation, not automatic production rotation.
- Manager, console and DNS-transport server certificates are issued by the approved site CA/custody plane and rotated through validated atomic file replacement plus the supported Manager/console `SIGHUP` reload. The Manager client-CA trust pool, Manager outbound PowerDNS HTTPS bundle, and BFF outbound client bundle also reload on `SIGHUP` after validation; production CA rollover and rolling acceptance remain separate gates. ACME DNS-01 may be used by an external controller, but HexDNS does not become owner of the resulting workload or transport private key.

## Migration and recovery

Inventory existing key references, deploy time-health observation, and qualify the exact PowerDNS/HSM candidate before any production canary. Qualification covers build provenance/support status, non-exportability, authentication/PIN handling, restart/crash and HSM outage, signing capacity, planned/emergency rollover, backup/restore and representative hardware. Only then may noncritical zones enter reviewed rollover ceremonies. Rollover intent is approved in Manager, executed only by the fenced local Agent/gateway, read back as public DNSSEC metadata, transferred to secondaries and independently verified through DNSKEY/DS/RRSIG queries. On time/custody failure, suspend new signing/rollover and preserve still-valid serving state. Emergency recovery is a governed forward rollover using the custody system's recovery ceremony, not plaintext key export. A lost/unavailable HSM key must not trigger unsigned serving or silent key regeneration. If native PKCS#11 cannot pass qualification, production DNSSEC remains blocked and a later accepted ADR must choose a different signer/custody boundary; the system does not silently fall back to software keys.

## Verification required

- Clock skew/backward/forward tests.
- Signing refusal with unhealthy time while DNS continues.
- Interrupted normal and emergency rollover.
- Signature-expiry alerting.
- Production profile rejects file/dev key modes.
- Agent-only DNSSEC mutation, Manager/API-key denial, pinned PowerDNS PKCS#11 candidate build/support and HSM handle/non-exportability qualification, no-private-key payload/log/backup, restart/outage/load/rollover/recovery, signed transfer and independent DNSKEY/DS/RRSIG tests.
- Agent renewal-window, wrong Subject/SAN/scope denial, atomic cert/CA storage failure, old/new overlap, reconnect-before-retirement, expired/revoked identity and key reuse/rotation policy tests.
- Manager/console/BFF DNS-transport certificate overlap, trust-chain change, reload failure and forward-recovery tests, including Manager client-CA trust-pool reload and invalid-replacement retention.

## Current implementation note

B0013 is a bounded current-worktree candidate, not acceptance of this ADR. Manager source-tests exact enrollment/renewal Common Name and DNS SAN binding to node hostname and a configurable bounded old-fingerprint overlap. Agent source-tests local key/CA/client-usage validation, symlink-safe per-file atomic replacement, and an opt-in bounded renewal check/retry loop. The certificate and CA are not one crash-consistent generation, and there is no live migration/TLS reconnect evidence, reconnect-before-retirement, revocation/cleanup, key reuse/rotation policy, CA rollover or production custody profile. Trusted time and DNSSEC custody requirements remain wholly open.
