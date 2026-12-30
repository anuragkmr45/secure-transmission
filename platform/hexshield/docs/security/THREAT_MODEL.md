# HexShield Adversarial Threat Model

Version: 1.0
Baseline commit: `63cc2bd6de13a992ab2117f65a7d5d8d0a26f5e6`
Status: SEC-M1 developer-reviewed; independent security review pending

This is the canonical full-product threat model. `docs/ga/THREAT_MODEL.md` remains
the narrower historical S17B GA review and must not be used as current proof.
Assets and detailed boundaries are in `TRUST_BOUNDARIES.md`; reachable interfaces
are in `ATTACK_SURFACE.md`.

## Authorized scope and actors

Assessment scope is this repository, its `hexshield-*` local Docker resources,
disposable local databases, local test identities/certificates, fixture DNS, and
reserved `.test` names. Production/customer/public Internet systems, unrelated
local services and Docker projects, real credentials, and real keys/data are out
of scope.

Threat actors considered:

- unauthenticated external or local caller reaching an exposed interface;
- authenticated viewer/operator attempting horizontal or vertical escalation;
- compromised browser/session/device/workload/backend/container;
- malicious or compromised IdP, CA, DNS, policy, build, backup, or release input;
- network-positioned attacker between trust boundaries;
- mistaken or malicious administrator with narrower-than-root authority;
- crash, race, stale replica, rollback, or resource-exhaustion condition that
  recreates insecure state.

## STRIDE register

| ID | STRIDE | Threat and affected boundary | Required control/evidence |
| --- | --- | --- | --- |
| TM-001 | Spoofing | OIDC response, session, device, gateway, controller, or backend identity is forged/replayed. | Complete OIDC validation, secure/revocable sessions, mTLS, exact SAN/SPIFFE/node mapping, replay tests. |
| TM-002 | Spoofing | xDS/SDS ACK/NACK or probe evidence is attributed to the wrong node/request/version. | Issued nonce/version/digest binding, scoped identity, freshness, durable ACK evidence. |
| TM-003 | Tampering | DNS mutation affects a non-ACME record/zone or cleanup removes a manual value. | Manager API only, dns01-only scopes, TXT/name/zone restrictions, idempotency, exact-value cleanup. |
| TM-004 | Tampering | Policy, trust, certificate, xDS/SDS, backup, release, or artifact state is changed or rolled back. | Signed complete content, high-water marks, ACK-gated LKG, full artifact hashing, forward recovery. |
| TM-005 | Repudiation | Request/approval/activation/issuance/restore cannot be tied to exact actor/content/generation. | Append-only/tamper-evident audit, content digest, correlation, requester/approver, ordered checkpoint. |
| TM-006 | Information disclosure | Token, password, private key, DNS-01 value, database credential, session, or sensitive evidence leaks. | Least-privilege mounts/roles, central redaction, bounded error output, secret/image/history scans. |
| TM-007 | Information disclosure | A compromised service reads another service's private key or control credential. | Per-service custody path and identity, negative cross-read runtime test, no shared broad mount. |
| TM-008 | Denial of service | Oversized/slow API, IdP, probe, xDS, alert, policy, worker, DB, or artifact input exhausts resources. | Body/header/time limits, rate/concurrency limits, backpressure, bounded queues/retries/storage. |
| TM-009 | Denial of service | CA/DNS/OPA/Keycloak/xDS/SDS/backend/database outage destroys active service or causes a storm. | Fail closed for change, preserve valid data plane, jitter/backoff, circuit limits, LKG and recovery drills. |
| TM-010 | Elevation of privilege | BOLA/BFLA, missing resource/route policy, mass assignment, or stale approval enables a forbidden mutation. | Route/resource/action authorization, strict fields, maker/checker binding, generation/content digest. |
| TM-011 | Elevation of privilege | TLS/DB/OPA/admin or container setting weakens verification/isolation. | Secure schema/defaults, runtime inspection, management isolation, non-root/capability/network controls. |
| TM-012 | Supply chain | Vulnerable/mutable dependency or incomplete SBOM/provenance permits compromised release/import. | Current advisory triage, digest pins, standard SBOM/provenance, signature and byte-complete verification. |

## Principal abuse cases and attack trees

### Serve or activate attacker-controlled traffic

Goal -> bypass exact application identity:

1. confuse SNI/Host/`:authority` or path normalization;
2. inject/replay/spoof xDS generation or ACK;
3. supply a wrong backend certificate/identity or forge an identity header;
4. bypass OPA or omit route/resource/device/MFA context;
5. forge or replay probe evidence to mark the generation active.

Every branch requires negative HTTP/1.1, HTTP/2, TLS, xDS/SDS, OPA, backend mTLS,
and activation tests. Sent control-plane data is not success; Envoy ACK plus
independent served-path verification is required.

### Obtain or misuse private key material

Goal -> access a key outside the intended identity:

1. read a shared volume/mount as a sibling service;
2. request another node/application SDS secret;
3. substitute path/symlink/hardlink or exploit temporary/partial publication;
4. recover it from logs, API/UI, metrics, traces, Git/image layer, backup, or
   evidence;
5. force fallback from required external custody.

Required outcome is negative cross-service read/request evidence, atomic validated
publication, strict filesystem/custody checks, and comprehensive redaction scans.

### Recreate stale or unauthorized security state

Goal -> make a revoked/expired/retired generation effective:

1. replay outbox, xDS, SDS, policy, approval, or release version;
2. restore an older database/checkpoint while newer external state exists;
3. exploit crash-after-side-effect or lease expiry to duplicate issuance/DNS;
4. mark unACKed/rejected state as last-known-good;
5. exploit incomplete backup/import verification.

Processing stays blocked until a signed checkpoint is verified and a new forward
generation is independently observed. Old generations remain auditable only.

## Initial risk decision

The baseline is `NOT_MATURE`. Existing SP-M1 through SP-M4 developer evidence
passed when rerun at the starting commit. The unmodified Docker start was blocked
by a fixed-port collision with an unrelated running project; a temporary
port-only override then ran and inspected the complete current-HEAD local stack
and cleaned it without touching the owner. That inventory is not the broader
SEC-M2/SEC-M4 black-box qualification. Current confirmed and suspected findings
require SEC-M2 reproduction and SEC-M3 remediation.
External live HexDNS, production custody, independent QA/penetration test, UAT,
SRE/release/network approvals, and human risk acceptance remain separate gates.
