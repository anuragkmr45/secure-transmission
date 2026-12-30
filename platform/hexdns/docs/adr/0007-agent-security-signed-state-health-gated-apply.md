# ADR 0007: Agent Security, Signed State, and Health-Gated Apply

## Status

Accepted for Slice 9 foundation.

## Context

Slice 8 introduced node enrollment, bearer node credentials, desired-state polling, config rendering, guarded file promotion, heartbeat, and last-known-good file rollback. Before installer and production packaging work, the Manager-to-Agent trust boundary needs stronger foundations:

- agents must generate private keys locally;
- Manager must not create or know node private keys;
- desired state must be signable and verifiable;
- apply must not mark last-known-good before a health gate passes;
- real service reload must remain disabled until production policy is finalized.

## Decision

- Manager PKI is optional and disabled by default with `HEXDNS_PKI_MODE=disabled`.
- `HEXDNS_PKI_MODE=dev-local-ca` is allowed for lab/dev only and creates a CA only when `HEXDNS_PKI_DEV_AUTO_CREATE=true`.
- Agents generate ECDSA private keys locally and submit CSRs during enrollment or renewal.
- Manager signs CSRs when PKI is enabled and stores only certificate metadata: fingerprint, subject, expiry, and bounded previous-fingerprint overlap metadata. Enrollment and renewal CSRs are bound to the requested or authenticated node hostname; extra Subject/SAN identities are denied.
- Bearer node credentials remain available for dev/lab compatibility unless future production config disables them.
- Desired-state signing uses Ed25519 and is disabled by default with `HEXDNS_DESIRED_STATE_SIGNING_ENABLED=false`.
- Dev signing keys are created only when `HEXDNS_DESIRED_STATE_SIGNING_DEV_AUTO_CREATE=true`.
- Agents fail closed when `verifyDesiredStateSignature=true` unless a local Ed25519 trust-key file is configured and matches embedded metadata. Expiry enforcement requires a nonce, bounded-fresh issue time, future expiry, and exact local-node scope before activation.
- Agent apply separates staged promotion from last-known-good marking. Last-known-good is updated only after the health gate passes.
- Service reload is disabled by default. The lab records reload as skipped and does not call `systemctl`.
- Certificate renewal is available through `POST /api/v1/agent/certificates/renew` and `hexdns-agent cert-renew`. The current B0013 candidate validates certificate/private-key/CA consistency, replaces each local certificate path atomically, and permits a bounded previous-fingerprint retry window after Manager commit.

## Consequences

- The product has a production-oriented trust boundary without requiring production PKI policy to be settled in this slice.
- Lab/dev can prove CSR signing and desired-state verification without storing private keys in Manager.
- Existing Slice 8 bearer-node lab smoke continues to work.
- Production mTLS enforcement, CA custody/rollover, automatic renewal, reconnect-before-retirement, revocation, and service reload modes remain explicit decisions.
- The lab health gate proves file/config consistency only. DNS probes and service-specific validation hooks are future work.

## Known Limitations

- No production CA lifecycle or HSM/key-custody design is implemented.
- TLS listener and client-cert auth are config-ready but not required by the default lab smoke. Explicit Agent `mtls` mode now fails closed on non-HTTPS Manager URLs or missing/invalid CA, certificate, or key files; `auto` over HTTP remains lab compatibility and is not mTLS.
- Loaded Agent configuration no longer treats an embedded desired-state key as a trust root: signature verification requires a pinned local public-key file. Managed trust-bundle rotation remains future work.
- The default Agent identity now stages a validated certificate-plus-CA generation and atomically switches a mode-0600 pointer without following generation symlinks; older direct-file paths remain journaled compatibility behavior. HTTPS `mtls`/`auto` renewal performs a bounded authenticated heartbeat with the new identity and restores the prior identity if that probe fails. This closes local certificate/CA activation tearing and adds source-level reconnect protection for the current identity, but it is not live production reconnect evidence or a CA-rollover, retirement or revocation protocol.
- Service reload and post-reload DNS probes remain disabled by default.
- Auto-rollback after live service health failure remains disabled by default and needs production policy approval.
