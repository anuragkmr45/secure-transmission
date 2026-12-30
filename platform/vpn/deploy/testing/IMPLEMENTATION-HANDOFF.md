# Cross platform client implementation and testing handoff

**24 October 2026. Scope: source for an isolated functional acceptance release.**
The repository now includes Linux and macOS client implementations alongside the
existing Windows client. Testers should start with the
[customer simulation runbook](CUSTOMER-SIMULATION-RUNBOOK.md), which covers clean
machines, provider setup, authenticated offline artifacts, installation,
user/device/application registration, approved policies, endpoint workflows,
network enforcement, 300-session HA/load, outages, restore and handover.

The [inventory contains 115 test cases](test-cases.json), each with procedure
and expected outcome. Prepare a separate result for every applicable endpoint
and environment case. Preserve failing evidence. A missing prerequisite or
unfinished implementation is `BLOCKED`; an observed failure is `FAIL`.

The [OS coverage plan](OS-COMPATIBILITY-MATRIX.md) expands testing to recent
macOS families on eligible Apple Silicon/Intel hardware and major desktop and
enterprise Linux releases. Every OS/build/architecture/network profile needs
its own native result. These are candidate targets until tested, not certified
support inherited from shared source tests.

## Implemented source

| Component | Delivered behavior |
| --- | --- |
| [Shared Unix client](../../client/portable/README.md) | Protected configuration, browser OIDC/PKCE, current MFA/token validation, certificate-bound broker sessions, posture, application catalog, signed assertions, exact gateway admission, deferred application activation, monitoring/failover, renewal/revocation and recovery. |
| [Linux adapter](../../client/linux/README.md) | Distribution/ownership preflight, dedicated strongSwan/VICI credential and chain loading, XFRM owned routes, nftables default deny and kernel-expiring application/DNS permissions, resolver readback, local CSR/key/certificate handling, guarded installer and systemd baseline dependencies/monitor. |
| [macOS adapter](../../client/macos/README.md) | Swift keychain/CSR/mTLS/IKEv2 helper, signed app/package build sources, PF containment/readback, verified dynamic tunnel-interface discovery, exact route/DNS checks, launchd baseline/monitor and bounded native requests. |
| Server integration | Windows/nftables/PF posture contracts, platform-change quarantine and an audited, device-bound bootstrap issuance CLI. Existing Windows reports remain supported. |
| Protocol consistency | 32 KiB signed-assertion contract and 64 KiB admission-body boundary across the server, gateway and client consumers; tested with a real ML-DSA-65 signature. This signing support does not establish a PQ-capable IKE tunnel. |
| Recovery | Validated issued certificates and complete public chains survive interrupted activation/restart; exact retries avoid bootstrap replay. Revocation is durable. Native transitions publish session state under the same lock; monitoring reads current ownership/leases and closes expired/stalled state. Initial admin MFA is durably staged before transaction commit. |
| Tester tools | 55 baseline OS/architecture/profile rows, machine/provider inventories, API examples, result preparation, catalog/plan/release binding, evidence hashes and case completeness. Missing targets and approved deferrals stay visible. Signer authentication and witnessed execution remain separate responsibilities. |

The Unix clients currently provide a privileged command-line flow. The user
opens the printed login URL in their ordinary browser. No Unix desktop UI or
unprivileged per-user control agent is supplied. User session tokens remain in
memory and are excluded from persisted state and ordinary diagnostics.

## Required target work and current limitations

| Area | Required work before production acceptance |
| --- | --- |
| macOS native artifacts | Compile on the approved Mac/Xcode runner, sign with the real publisher/entitlements, complete the consent/management workflow, and run both supported architectures/builds. No native Mac binary was compiled or signed in this Windows workspace. |
| Linux native execution | Test the selected distribution/kernel, strongSwan plugins, real VICI/XFRM routes, strict revocation publication, nftables timeout semantics, local UIDs, resolver integration and systemd ordering on actual targets. |
| Unix hardware identity | Linux acceptance uses a root-protected locally generated file key; macOS acceptance uses nonexportable System-keychain RSA. Production hardware-key providers/user-key-agent and real remote-attestation integration remain implementation work. Neither path claims TPM/Secure Enclave attestation. |
| Application/user isolation | Linux currently restricts commissioned UIDs and exact traffic tuples; macOS PF restricts host traffic tuples. Per-executable/cgroup or signed-app enforcement and multi-user agent parity remain implementation work. |
| Boot and process failure | Test service/watch/helper death, stalled operations, boot, clock changes, filter loss and privileged tamper with independent captures. Linux uses kernel timeouts; macOS PF has no kernel permit TTL and depends on its monitor/boot policy. A gap remains a production blocker. |
| macOS supported containment API | The supplied PF adapter is for isolated acceptance. Apple [TN3165](https://developer.apple.com/documentation/technotes/tn3165-packet-filter-is-not-api) directs distributed products toward supported Network Extension APIs; a supported containment provider still needs implementation and native acceptance. |
| Windows | The existing real-attestation, early-boot and publisher-signed lifecycle gates remain. New assertion-size C# regressions were written but could not run without the missing .NET toolchain. |
| Customer services and HA | Supply and commission IdP/MFA, CA/RA/revocation, HA PostgreSQL, DNS/time, CNI/LBs, HexDNS/HexShield, registry, logging and backup. Run real database, no-bypass, load/failover, soak and restore acceptance. |
| Release/incident custody | Complete real signing/SBOM/provenance/license/security approvals and the previously recorded secret rotation/history cleanup. Source checks do not close those obligations. |

`acceptanceMode` is explicit and production mode is denied by the shared Unix
flow. Do not enable acceptance settings on customer production machines to
work around a blocker. Select supported OS versions and architectures from the
actual target results rather than assuming every macOS or Linux variant works.

## Verification completed in this workspace

| Check | Result |
| --- | --- |
| Server type check and production build | Passed using existing dependencies. |
| Full server suite | 567 passed; 25 PostgreSQL/capacity tests skipped because no test database was supplied. |
| Shared endpoint, Linux/macOS adapter, transition-lock and tester-tool suites | 205 passed, zero skipped on the existing Node 26.3.0 runtime. Native commands were injected for platform orchestration tests; cryptographic tests used actual keys, signatures and certificates, including a real loopback intermediate-issued mTLS exchange. |
| Gateway suite after the assertion-size correction | 162 passed. |
| Focused release/readiness/offline regression group | 41 passed. |
| Source hygiene and package lock guard | Passed; the new client has no external npm runtime dependencies. |
| Native script/plist and whitespace checks | Passed for the reviewed scripts/configurations. Native Swift compilation and .NET changes require their target build environments. |

Nothing was installed on the review PC. No native VPN/firewall changes,
customer deployment or live HA/database test ran here. Build and native target
results must be attached to the exact reviewed source and artifact hashes.

## Tester execution order

1. Freeze/sign the candidate and complete the machine/provider inventories and
   numeric acceptance thresholds. Retain approved installation/failure/restore
   procedures for each external provider.
2. Build the Mac/Windows artifacts on their platform runners, run locked source
   checks and provision approved Linux prerequisites. Authenticate media and
   bootstrap local trust before executing package code.
3. Follow the functional runbook through administration, registry/policy,
   platform installation, enrollment, MFA, catalog, connection and disconnect.
   Record the exact outcome of every platform limitation and negative case.
4. Run database/race tests, independent packet captures, revocation, outages,
   interrupted enrollment, process/filter/route failures and recovery.
5. Use the full three-failure-domain topology for real 300-session HA, sustained
   load, rekey/reconnect, soak and restore. A small lab cannot approve that scope.
6. Validate evidence completeness, review defects, retest affected cases after
   fixes and obtain the named customer/security/operations acceptance.

The native build/installation and functional tests establish the next review
point. Production completion requires the implementation work and target
acceptance listed above.
