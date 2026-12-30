# Secure Transmission nftables firewall reconciler

This directory is an independently deployable Linux gateway firewall vertical
slice. It accepts only a signed, canonical, full policy snapshot and turns that
snapshot into one atomic, default-drop `nftables` transaction.

It is deliberately separate from the browser demo and the control-plane HTTP
server. There is no endpoint that accepts nftables expressions, shell
fragments, incremental rules, or an "allow all" instruction.

## Implemented security properties

- Ed25519 verification with an explicit signature context, trusted-keyring
  shape validation, and a reconciler-local snapshot of root-managed signing
  trust material.
- Closed JSON schemas: unknown properties, duplicate tuples, noncanonical IPs,
  mixed address families, arbitrary protocols, unsafe ports, and noncanonical
  signed JSON are rejected. The nftables compiler repeats tuple validation at
  the final interpolation boundary so future direct callers also fail closed
  before command text is emitted.
- Gateway targeting, signed policy epoch, issue time, expiry, maximum lifetime,
  maximum tuple count, clock skew, IPv6 enablement, and trusted-key validity are
  type-checked and range-checked before reconciliation.
- A durable, strictly increasing high-water generation rejects rollback and
  replay. The state directory is verified as private, state files are read only
  through opened handles with `O_NOFOLLOW`, private-file metadata revalidation,
  exact size/text checks, canonical JSON enforcement, and byte-for-byte
  final-file verification after atomic replacement. Reconciliation locks are
  read through opened handles too; stale malformed private locks can be
  recovered, while a lock owned by a live PID blocks a second reconciler.
- A configured `minimumPolicyEpoch` rejects otherwise valid signed snapshots
  from an older administrator-policy epoch. Startup and watchdog enforcement
  also reject persisted grants below that epoch, above a reduced tuple limit,
  or using IPv6 after it has been disabled. Policy expiry is rechecked after
  kernel and conntrack work before enforcement is reported or acknowledged.
- Successful kernel application is coupled back to the unprivileged gateway
  agent through a gateway-local Ed25519-signed acknowledgement. Before signing,
  the publisher requires exact schema-v3 canonical state keys, then binds the
  exact gateway, high-water generation, signed administrator-policy epoch,
  SHA-256 of the verified policy payload, snapshot expiry, kernel-apply time, and
  applied/degraded/fail-closed state. The publisher refuses unsafe kernel apply
  timestamps and refuses to sign an applied acknowledgement for a policy already
  expired at that apply time. Publication is atomic and fsync'd only after
  kernel commit and durable state save, and the final acknowledgement file is
  reopened through a protected handle to verify safe metadata and byte-for-byte
  signed-envelope contents before directory fsync; every watchdog enforcement
  refreshes liveness.
- A generation is fsync'd as `reserved` before the checked transaction changes
  the kernel. A crash in that phase recovers to deny-all instead of guessing
  which policy reached the kernel.
- Only exact `(tunnel source IP, application VIP, TCP/UDP, destination port)`
  request and reverse-response rules are accepted. There is no broad
  `established` shortcut.
- IPv6 tuple parsing stays available for future sites, but runtime application
  is disabled by default and the production configuration guard rejects
  `allowIpv6Tuples: true` until IPv6 no-bypass evidence is commissioned.
- The dedicated forward chain has `policy drop`, drops invalid conntrack state,
  and ends with an explicit counted drop.
- The same generated script is passed to `nft --check --file -` and then to
  `nft --file -`. The second invocation is one nftables netlink transaction.
- Removed tuples are denied by the new rules immediately. Matching conntrack
  entries are then deleted; failures are durably retained and retried.
- Expired policies, interrupted updates, absent state, and corrupt state result
  in a confirmed deny-all transaction. Corrupt state is not overwritten,
  because resetting an unknown high-water mark would permit rollback.
- Programs are executed directly with fixed argument vectors, `shell: false`,
  normalized absolute Linux executable paths, root working directory, and a
  deterministic low-influence environment (`LANG=C`, `LC_ALL=C`, `TZ=UTC`, and
  a fixed system `PATH`) instead of inheriting service loader/proxy overrides.
- Runtime configuration paths must be normalized absolute POSIX paths before
  the runtime is built, and nftables table/interface plus kernel binary fields
  are validated at the configuration boundary as well as by the compiler and
  adapters.

An invalid or replayed candidate never replaces a still-valid known policy.
Keeping that signed, unexpired policy prevents an attacker from causing an
outage merely by replaying an old file. If no valid active policy exists, the
enforced baseline is deny-all.

## What this component does not prove

This is a production-oriented implementation slice, not production acceptance:

- It has not yet been benchmarked with the project's final application,
  throughput, flow-count, rekey, and failover profile.
- It does not implement eBPF, NAT, VPN packet encryption, identity login,
  certificate enrollment, DNS, or Kubernetes orchestration.
- It protects forwarding on one dedicated gateway between exactly two
  interfaces. Host input/output policy and the on-premises network's no-bypass
  ACLs remain separate controls.
- It assumes the application VIP is visible at the forward hook (normally a
  routed `/32` or `/128`). If DNAT is introduced, the policy model and rules
  must be deliberately changed and retested.
- It intentionally does not allow ICMP through the protected forwarding path.
  The VPN MTU must avoid fragmentation/PMTU dependence, or a separately
  specified and reviewed ICMP policy must be added.

Do not call this production-ready until Linux-kernel interoperability,
performance, failover, soak, and security tests in `docs/OPERATIONS.md` pass on
the target environment.

## Repository layout

- `src/signed-snapshot.mjs` — trust and signature boundary
- `src/schema.mjs` — closed snapshot and tuple validation
- `src/nft-compiler.mjs` — deterministic nftables compiler
- `src/state-store.mjs` — atomic persistent state and process lock
- `src/reconciler.mjs` — crash-safe state machine and expiry handling
- `src/kernel-adapters.mjs` — shell-free nft/conntrack adapters
- `bin/firewall-reconciler.mjs` — apply, enforce, and watchdog commands
- `docs/SNAPSHOT-FORMAT.md` — byte-level producer contract
- `docs/APPLY-ACKNOWLEDGEMENT-FORMAT.md` — authenticated local kernel-apply
  proof and consumer contract
- `docs/OPERATIONS.md` — installation, ordering, HA, and acceptance guidance
- `examples/` — configuration templates; not live credentials

The runtime has no npm dependencies. Node.js 22 or later is required.

## Develop and test

```text
cd firewall-reconciler
npm test
npm run check
```

From the repository root, collect local tuple-removal latency evidence:

```text
node scripts/assurance/run-firewall-tuple-removal-gate.mjs
```

The gate creates 300 in-memory session/application pairs by default, applies a
600-tuple policy, removes one application tuple per session, requires the
reduced 300-tuple policy to be durably applied within the five-second target,
and requires exactly the 300 removed tuples to be deleted from conntrack with
no pending cleanup. It writes machine-readable JSON under
`firewall-reconciler/test-evidence/`. This is reconciler path evidence only;
target nftables, conntrack, kernel, interface, packet, and integrated gateway
evidence remain separate acceptance gates.

Also collect the production-configuration guard evidence:

```text
node scripts/assurance/run-firewall-production-config-guard.mjs
```

The guard proves production-shaped configuration requires SignedEnvelopeV2
apply acknowledgements with Ed25519 plus ML-DSA-65 provider configuration, a
watchdog interval of at most one second, a pinned minimum signed policy epoch,
an acknowledgement key ID not present in the policy-signing keyring, disabled
IPv6 tuple application until commissioned, and an acknowledgement private key
path distinct from the policy keyring. The default run uses temporary
self-contained fixtures and writes machine-readable JSON under
`firewall-reconciler/test-evidence/`.

Also collect the cross-component acknowledgement-key rotation evidence:

```text
node scripts/assurance/run-firewall-gateway-ack-rotation-gate.mjs
```

The gate uses the real firewall acknowledgement publisher and gateway
acknowledgement reader with generated Ed25519 old/new keys. It proves old and
new ACK keys both verify during the planned overlap window, then proves retired
old-key material fails closed as an invalid firewall apply acknowledgement. This
is local component evidence only; target key distribution, service reload, DAC,
systemd, and live kernel acknowledgement rotation remain separate acceptance
evidence.

Also collect the static systemd/DAC packaging guard:

```text
node scripts/assurance/run-systemd-dac-guard.mjs
```

The guard checks the shipped firewall unit plus gateway/OpenVPN drop-ins for
fail-closed ordering, least-capability firewall execution, protected
runtime/state directories, and read-only policy inbox sharing. Target
`systemd-analyze verify`, real ownership/mode, restart/failure, and kernel
packet-path evidence remain separate acceptance gates.

The test suite uses fake kernel adapters and needs no administrator privileges.
It covers signatures, trusted-keyring validation, trust-material
snapshotting, verifier/startup policy-option validation, exact bounded signed-policy envelope digest binding, opened-handle acknowledgement private-key metadata validation, final acknowledgement-file opened-handle metadata and byte verification, opened-handle private firewall-state metadata plus canonical representation validation, stale malformed reconciliation-lock recovery with live-PID blocking, schema rejection including schema-v3 applied-state policy
epoch/payload digest binding and ACK-publisher malformed/duplicate/contradictory state plus unsafe/expired applied-ACK rejection, default drop, exact rules, replay,
durable high-water state, interrupted updates, expiry, corrupt state, removal,
conntrack cleanup failure, exact epoch/digest acknowledgement publication,
state upgrade, stale policy-epoch rejection, IPv6 tuple default rejection,
explicit IPv6 opt-in, normalized absolute kernel-command paths, deterministic
process-runner environment scrubbing, and acknowledgement-publication failure
coupling. A real Linux namespace test using the target `nft` and `conntrack`
versions is still an acceptance gate.

## Command summary

```text
node bin/firewall-reconciler.mjs enforce \
  --config /etc/secure-transmission/firewall.json

node bin/firewall-reconciler.mjs apply \
  --config /etc/secure-transmission/firewall.json \
  --snapshot /run/secure-transmission/gateway-policy.json

node bin/firewall-reconciler.mjs watch \
  --config /etc/secure-transmission/firewall.json \
  --snapshot /run/secure-transmission/gateway-policy.json
```

`watch` enforces the persisted baseline at startup, consumes a changed full
snapshot, and periodically reasserts the policy so expiry is enforced even
when the control plane is unavailable. The shipped example checks the atomic
inbox every second; paired with the gateway agent's three-second conditional
poll, this targets application-tuple removal within five seconds without
rewriting unchanged snapshots. Validate that end-to-end objective on the
production kernel and storage rather than treating timer configuration as
proof.

The `acknowledgement` configuration block is optional only for a staged
firewall-first upgrade. Production gateway agents require it and the
`acknowledgement.signedEnvelopeV2` child block so the firewall publishes dual
Ed25519 plus ML-DSA-65 ACK envelopes. If its signing key, ML-DSA provider
command or output cannot be validated safely, the reconciler exits rather than
claiming a healthy kernel apply.

See [docs/OPERATIONS.md](docs/OPERATIONS.md) before running this on a gateway.
