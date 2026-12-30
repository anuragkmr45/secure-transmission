# Certificate Material And Rotation Runbook

S10 defines the HexShield model for local certificate material inspection, renewal metadata, trust bundles, and targeted denylist status.

This is not live certificate issuance. `hexshield cert inspect` does not contact step-ca, HexDNS, PowerDNS, PostgreSQL, zone files, or any network service.

## Security Rules

- Private-key material must never be logged, printed, copied into evidence, or stored in tracker notes.
- Private-key files are inspected with filesystem metadata only.
- Private-key files must be owner-readable and must not be group-readable, world-readable, group-writable, or world-writable.
- Certificate, chain, and trust bundle files may be public-readable, but must not be group-writable or world-writable.
- Public certificate, chain, and trust bundle files must not contain private-key material.
- Production traffic that uses these files must still require HTTPS/TLS or mTLS.
- Plain HTTP remains allowed only in an explicit dev/lab profile.
- HexDNS integration remains Manager API-only; S10 does not add DNS writes.

## Operator Inspection Flow

Run a local material inspection with explicit identity and expiry metadata:

```bash
node cmd/hexshield/hexshield.js cert inspect \
  --cert-file /etc/hexshield/certs/service.crt \
  --key-file /etc/hexshield/private/service.key \
  --trust-bundle /etc/hexshield/trust/internal-ca.pem \
  --identity service:signage-api.prod.infra.local \
  --not-before 2026-01-01T00:00:00.000Z \
  --not-after 2026-04-01T00:00:00.000Z \
  --json
```

The JSON result includes:

- certificate and trust bundle file presence
- private-key permission status with the key path redacted
- expiry health
- renewal due timestamp
- denylist status
- actionable issue codes when checks fail

The JSON result does not include private-key bytes, raw DNS-01 values, challenge tokens, bearer tokens, passwords, or Authorization headers.

## Renewal Metadata

HexShield computes renewal metadata from `notBefore`, `notAfter`, and the current time.

Default policy:

- renew before 70 percent of certificate lifetime is consumed
- renew at least 30 days before expiry
- mark near expiry within 14 days of expiry

When both lifetime percentage and days-before-expiry are configured, HexShield selects the earlier renewal threshold because earlier renewal is safer for air-gapped operations.

Possible health values:

- `healthy`: certificate is valid and not yet due for renewal
- `renewal_due`: renewal threshold has been reached
- `near_expiry`: certificate is close to expiry
- `expired`: certificate is already expired

## CP5 Renewal Scheduler

```text
npm run cp5:renewal-scheduler-smoke
```

The CP5 renewal scheduler core computes deterministic renewal jitter, selects due jobs, prevents duplicate renewal work for the same certificate, applies per-scope rate limits, prioritizes expired certificates for emergency replacement, and builds renewal work that requires a new private key plus overlap with the previous certificate. When enabled for the worker, the scheduler enqueues `certificate.renewal.requested` outbox events and marks selected renewal jobs as `REQUESTED`.

The renewal issuance handler consumes `certificate.renewal.requested`, validates that `force_new_private_key` and `overlap_required` are both true, creates an idempotent replacement certificate request, invokes the configured issuer, marks the renewal job `COMPLETED` after issuance, and marks retryable issuer failures `FAILED_RETRYABLE`. Worker startup fails closed if the renewal scheduler is enabled without a renewal issuance handler.

Current CP5 scheduler/request/handler evidence proves local renewal workflow behavior. Renewal requests expose certificate identity, serial, fingerprint, and timing metadata only. They do not expose previous key references, private-key material, raw DNS-01 values, Authorization headers, bearer tokens, or client secrets.

The SDS renewal rotation bridge accepts a persisted `ISSUED` certificate version, requires a file-backed key reference, derives a deterministic SDS version from the renewed certificate ID, pushes the new SDS secret to connected gateway streams, and records the last renewed certificate ID and serial in SDS state. The normal rotation response returns certificate ID, serial number, SDS version, and safety flags only; it does not return the key reference, key path, or private-key material.

Runtime renewal verification:

```text
npm run cp5:renewed-sds-runtime-smoke
```

This Docker runtime smoke uses the local HexDNS DNS-01 fixture and local `step-ca` development CA to prove that Envoy serves the renewed gateway certificate serial through SDS, that the served serial changes after the renewed certificate is pushed, and that a deliberately invalid renewed SDS update is NACKed while the last-known-good renewed certificate remains served. It is local Docker runtime evidence only. It is not live HexDNS evidence, production key-custody approval, independent QA signoff, UAT signoff, `QA_FULL`, or production readiness.

## Trust Bundle Handling

Trust bundles are modeled as public CA material:

- path must exist
- file must be non-empty
- file must be a regular file
- group/world write bits are rejected
- private-key material in a trust bundle is rejected

S10 does not install trust bundles into an OS trust store. Later packaging and platform slices can render or install bundles using this model.

## Denylist And Revocation Pattern

S10 models targeted revocation with a denylist. Entries may match:

- `identity`
- `serial`
- `fingerprint`

Example denylist JSON:

```json
{
  "entries": [
    {
      "type": "identity",
      "value": "device:player-17.prod.infra.local",
      "reason": "incident-response",
      "addedAt": "2026-06-19T00:00:00.000Z"
    }
  ]
}
```

Run inspection with denylist evaluation:

```bash
node cmd/hexshield/hexshield.js cert inspect \
  --cert-file /etc/hexshield/certs/device.crt \
  --key-file /etc/hexshield/private/device.key \
  --trust-bundle /etc/hexshield/trust/internal-ca.pem \
  --identity device:player-17.prod.infra.local \
  --denylist-file /etc/hexshield/policy/cert-denylist.json \
  --not-before 2026-01-01T00:00:00.000Z \
  --not-after 2026-04-01T00:00:00.000Z \
  --json
```

A denylist hit blocks that identity or identifier without requiring global certificate rotation.

CP5 revocation planning creates targeted denylist entries for the affected certificate ID and any available serial, fingerprint, and identity. Activation checks fail closed when a candidate certificate is expired or matches the denylist. Revocation evidence must record only safe identifiers, reason, correlation ID, and whether global rotation is required. It must not include private-key material, key references, raw DNS-01 values, Authorization headers, bearer tokens, or client secrets.

## Trust Bundle Transitions

Trust-bundle transitions use an overlap window. During overlap, HexShield accepts the current and next trust-bundle versions. After overlap, only the next version remains accepted. The transition gate blocks unknown served trust bundles and blocks stale overlap configuration after the overlap deadline. Evidence records version identifiers and deadlines only; it must not include CA PEM bytes, private-key material, or secret references.

## Activation Saga Recovery

Activation recovery is forward-only after unsafe material failures such as certificate issuance failure, SDS NACK, trust-bundle rejection, or external probe failure. The recovery plan uses persisted event shapes for DNS, certificate, SDS, trust-bundle, probe, and active states. Safe evidence contains only state, certificate ID and serial, SDS version, trust-bundle version, probe result, and failure code. It must not carry key references, private-key material, raw DNS-01 values, bearer tokens, or CA bytes.

## Evidence Handling

Evidence may include:

- command name
- exit status
- issue codes
- renewal health
- whether private-key permissions were safe
- whether a denylist entry matched

Evidence must not include:

- private-key bytes
- raw DNS-01 TXT values
- challenge tokens
- bearer tokens
- Authorization headers
- passwords
- unredacted private-key paths when avoidable
