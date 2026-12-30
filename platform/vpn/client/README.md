# Secure Transmission endpoint clients

| Platform | Implemented client | Current release boundary |
| --- | --- | --- |
| Windows | Privileged .NET service, JavaFX UI, native IKEv2, WFP/DNS, enrollment and broker integration. | Existing acceptance foundation; production attestation, early-boot and signed-release acceptance remain incomplete. |
| Linux | [Portable CLI](portable/README.md) with [strongSwan/XFRM, nftables and systemd-resolved adapter](linux/README.md), installer and boot/monitor units. | Functional acceptance source; actual distro/kernel execution is required. A production hardware-key/attestation provider and per-executable enforcement still need implementation. |
| macOS | [Portable CLI](portable/README.md) with [native Swift keychain/mTLS/IKEv2 helper, PF adapter and signed-package/launchd sources](macos/README.md). | Functional acceptance source; build/sign/entitlement/consent and native execution require a Mac. A hardware identity agent, remote attestation, supported Network Extension containment and per-user/process enforcement still need implementation; boot containment needs engineering and target proof. |

The shared Unix flow implements browser OIDC/PKCE with fresh MFA, one-use CSR
enrollment, certificate-bound posture/catalog, signed gateway assertions,
deferred application activation after exact gateway IKE evidence, native
monitoring, bounded leases, fresh failover attempts, renewal/revocation and
interrupted local enrollment recovery. No external npm runtime package is needed.

The server accepts platform-specific posture: Windows reports WFP, Linux reports
nftables and macOS reports PF. An enrolled operating-system-family change causes
quarantine and requires governed re-enrollment. Telemetry remains a report of
observations rather than remote attestation.

Use the [customer simulation runbook](../deploy/testing/CUSTOMER-SIMULATION-RUNBOOK.md)
and [OS coverage plan](../deploy/testing/OS-COMPATIBILITY-MATRIX.md) for the
requested recent macOS and major Linux release families. Use the
[test inventory](../deploy/testing/test-cases.json) for exact build/setup,
installation, device/user/application registration, failure, HA and recovery
procedures. Native source and mocked test success do not establish production
acceptance. All three platforms retain their stated target gates.
