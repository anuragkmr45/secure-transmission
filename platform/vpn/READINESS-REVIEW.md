# Secure Transmission readiness review

**Subsequent cross-platform work:** the repository now includes Linux and macOS
functional acceptance client sources, shared protocol tests and a
[comprehensive tester package](deploy/testing/CUSTOMER-SIMULATION-RUNBOOK.md).
See the [current endpoint matrix](client/README.md) for implemented behavior and
native/production limits. The original review and counts below describe the
earlier baseline; the new clients are not production accepted. The
[implementation handoff](deploy/testing/IMPLEMENTATION-HANDOFF.md) records
current checks and remaining work; the
[OS coverage plan](deploy/testing/OS-COMPATIBILITY-MATRIX.md) defines the broader
recent macOS and major Linux family test scope.

**Review date: 24 October 2026. Decision: not ready for production installation of the complete VPN product.** The repository contains a substantial control plane, enforcement services and deployment tooling. The Windows security lifecycle, production integrations and commissioned system evidence remain incomplete. Use an isolated acceptance environment until the release conditions below are satisfied.

No software or dependencies were installed on this PC. Verification used the existing Node toolchain and dependencies. No customer deployment, container, VPN connection, installer, Git history rewrite or credential rotation was performed. This review preserves the work that was already modified in the workspace.

## Capability and operation

The software controls which approved person and device may reach a specific internal application. Administrators register applications, users, devices and access rules. After authentication and device validation, the broker issues a short-lived, single-use authorization. The gateway binds it to a tunnel and publishes a signed policy containing the exact permitted traffic. The firewall applies that policy; expired, revoked or untrusted state must remove access.

```mermaid
flowchart LR
    A[Administrator portal] --> B[API and PostgreSQL]
    C[Windows macOS Linux client] --> D[On premises IdP and CA]
    C --> B
    B --> E[Signed tunnel authorization]
    E --> F[strongSwan IKEv2 gateway]
    F --> G[nftables firewall]
    G --> H[Protected application]
    B --> I[Audit and monitoring]
    J[HexDNS and HexShield] --> B
```

The intended Windows client uses TPM-backed keys, a privileged .NET service and an unprivileged JavaFX UI. Windows Filtering Platform controls local traffic and protected DNS. Production enrollment uses certificate requests rather than distributing private keys in PFX files. The actual TPM attestation provider still needs implementation and integration.

| Capability | Assessment |
| --- | --- |
| Registry, access policy and approvals | Implemented, including user/device/application lifecycle, deny precedence, posture/source/MFA conditions and controlled publication. |
| Administration and identity | Named sessions, RBAC, CSRF controls, service tokens, TOTP and OIDC validation exist. Production IdP/device claim contracts still need acceptance. |
| Persistence and audit | PostgreSQL, 32 ordered migrations, transactional mutations and chained audit events exist. Database concurrency, recovery and immutable off-box audit retention need live acceptance. |
| Tunnel broker and gateway | One-use assertions, leases, revocation, capacity limits, strongSwan/VICI integration and signed exact-flow policy exist. Actual IKE/XFRM traffic and failover need target proof. |
| Firewall | Signed full snapshots, rollback protection, atomic nftables application, conntrack cleanup and authenticated acknowledgements exist. Kernel behavior and physical no-bypass routing need commissioning. |
| Windows client | Native IKEv2, key/CSR handling, WFP, DNS and protected IPC foundations exist. Attestation, early-boot containment and publisher-signed install/update/repair/rollback/uninstall acceptance remain blockers. |
| Linux/macOS clients | Shared browser OIDC/PKCE, enrollment/certificates, posture/catalog, broker admission, real native adapter sources and recovery exist for functional acceptance. Native builds/execution, hardware identity, per-process isolation and production containment remain incomplete; macOS also requires a supported Network Extension containment provider. |
| HexDNS and HexShield | Signed integration contracts and reconciliation code exist. Provider releases, signer trust and joint operational evidence remain required. |
| Offline operations | Release signing/checksums, image export, SBOM/scanning, preflight, backup/recovery, rollback and support tooling exist. The complete signed site bundle has not been commissioned here. |
| Support assistant | Deterministic local help and an optional inference interface exist. Keep it disabled in production until caller identity, isolation and operational acceptance are resolved. |

## Technologies used

The server uses TypeScript, Node.js, Fastify, TypeBox, `pg`, JOSE, PostgreSQL, Prometheus metrics and structured logs. The portal uses static HTML, CSS and JavaScript behind NGINX. Gateway, firewall and support services use Node.js. The data plane uses Linux XFRM/IPsec, strongSwan/VICI, nftables and conntrack; the client uses .NET/C#, Windows CNG/TPM, native IKEv2, WFP, named pipes and Java/JavaFX.

The added Unix clients use dependency-free Node.js modules. Linux invokes
strongSwan/VICI, XFRM, nftables and systemd-resolved with fixed native command
arguments. macOS adds Swift, Security keychain, URLSession, NetworkExtension
IKEv2, an acceptance PF adapter and launchd. Both have an explicit functional
acceptance boundary and reject unsupported production mode.

Packaging includes Docker/Compose for the control-plane lab and a Helm/kubeadm/systemd production foundation. Repository pins include .NET SDK 10.0.302, Java 25, Gradle 9.6.1, JavaFX 25.0.4, Kubernetes 1.36.3 and Helm 4.2.3. These are source configuration values, not a current supplier-support or vulnerability assessment. The release process must authenticate and assess the exact staged binaries and image digests.

Cryptographic mechanisms include TLS/mTLS, Ed25519 signed artifacts, HMAC, encrypted fields, certificate revocation and `age`-encrypted operational archives. External ML-DSA provider interfaces and hybrid PQ profiles are present. **An interface or configured profile does not establish a working post-quantum VPN.** The governed first transport is classical IKEv2/IPsec; strict RFC 9370/ML-KEM support remains blocked on a compatible client, actual negotiation and downgrade-rejection proof. OpenVPN is retired from the production path.

## Defects corrected in this review

| Area | Failure addressed |
| --- | --- |
| Enrollment authorization | Equivalent noncanonical base64url encodings could produce a different redemption hash for the same valid HMAC. Canonical validation now preserves the single-use token boundary. |
| OIDC MFA freshness | A recent token issue time could stand in for missing authentication time. Explicit, matching authentication-time claims are now required; refreshed tokens cannot manufacture fresh MFA evidence. |
| Certificate lifecycle | Added issuer validity/backdating checks and safe malformed-CSR handling. CRL generation now uses one bounded database snapshot instead of offset pages that could omit/duplicate revocations during concurrent changes. |
| Firewall recovery | Persisted grants are revalidated against newly commissioned policy epochs, IPv6/capacity restrictions and current time. Expiry during slow kernel/conntrack work removes stale access. |
| Gateway lifecycle | Termination targets the configured VICI socket, command execution filters inherited loader/config settings, and XFRM binding is checked before admission is consumed. |
| Offline release source | Removed a missing-directory dependency and included runtime/shared/governance/support sources needed by the packaged tooling. Replaced a PEM-header-only scan that rejected legitimate validation code with complete-key detection. |
| Offline Kubernetes artifacts | Validate the final lock row without a trailing newline, complete hex digests, image references, directory-link escape and the optional support image binding. |
| Readiness evidence | Reject empty/truncated/duplicate approval trackers, missing approval metadata, invalid dates, expired exceptions, incomplete secret-remediation closure, contradictory run results and capacity below 300 sessions. Resolve filesystem aliases when enforcing evidence outside the source tree. |
| Database evidence command | Reject invalid capacity and source-tree output before running any database tests. |
| Support service | Expired signed knowledge stops being served. Inference receives cancellation, returns a bounded timeout response, and retains concurrency reservations until the inference adapter promise settles, including adapters that ignore cancellation. |

Existing HTTP status/error-redaction changes in the workspace were included in verification. Tests address the specific failures above; they do not establish that every possible edge case has been eliminated.

## Remaining release blockers

| Priority | Required work | Owner or environment |
| --- | --- | --- |
| P0 | Implement and review actual TPM/AIK attestation, bind it to fresh challenge/CSR/device identity, and integrate the production RA verifier. The service currently registers `UnavailableTpmAttestationProvider`. | Windows/PKI engineering and supported TPM hardware. |
| P0 | Prove containment through boot, BFE/service failure, filter loss, adapter changes, IPv4/IPv6 and direct-IP/DNS bypass. Persistent WFP filters alone do not close the recorded early-boot gap. | Windows security engineering and independent target tests. |
| P0 | Finish signed Windows release/promotion and installer/update/repair/rollback/uninstall acceptance. | Publisher signing pipeline and representative client machines. |
| P0 | Complete Unix hardware identity/attestation and per-process/user isolation; replace Mac acceptance PF containment with a supported Network Extension provider, then prove native build, boot, failure and release lifecycle across the declared OS matrix. | Linux/macOS security engineering, Apple entitlements/signing and representative targets. |
| P0 | Close the recorded runtime-secret exposure: rotate/reissue affected credentials, remove compromised trust and perform coordinated Git/ref/mirror/archive cleanup with custody evidence. | Security authority and repository maintainers. |
| P0 | Supply approved site values and live HA IdP, CA/RA/revocation, database, DNS/time, network/LB/CNI, logging, backup and HexDNS/HexShield services. | Customer infrastructure and integration teams. |
| P0 | Execute real PostgreSQL integration/capacity, packet-path/no-bypass, revocation/rekey, gateway failure, 300-session N+1, restore/rollback and soak acceptance. | Equipped acceptance environment and customer witnesses. |
| P1 | Approve purchaser requirements, exact governed components, licenses/support/SBOM/provenance and classical/PQ scope; resolve optional support-service disposition. | Purchaser/security/product authorities. |

The tracker currently records **13 production items: 4 DEV_VERIFIED, 7 NOT_STARTED, 2 BLOCKED_EXTERNAL and 0 ACCEPTED**. The incident tracker remains `BLOCKS_PRODUCTION`; changing its labels is not remediation. See [current status and closure responsibilities](Docs/STATUS.md) and [runtime secret remediation](trackers/runtime-secret-exposure-remediation.md).

The Kubernetes design expects at least three control-plane nodes, three control-workload workers and four gateway/firewall workers across independent failure domains. Two physical hosts or two API containers on one host do not satisfy that production HA design. The Compose bundle contains API/web/PostgreSQL images and does not install the complete production VPN system.

## Verification and practical limits

| Verification on 24 October 2026 | Result |
| --- | --- |
| Server type check and production build | Passed using existing dependencies. |
| Full server tests | 549 passed; 25 PostgreSQL/capacity tests skipped, with the test database URL unset. |
| Web portal tests | 93 passed. |
| Support service tests | 15 passed. |
| Gateway tests | 162 passed. |
| Firewall tests | 87 passed. |
| Readiness, evidence-path, repository, tracker and documentation regression group | 48 passed. |
| Offline source/scanner, artifact-verifier and supply-chain regression group | 11 passed. |
| Repository preflight | Passed. This checks source hygiene/accountability rather than production acceptance. |
| Production readiness blocker gate | Expected failure: production approvals, incident closure and PostgreSQL evidence remain incomplete. |
| Deployment script syntax and Git whitespace checks | Passed for the reviewed changes. |

Database integration and capacity require a separately supplied disposable PostgreSQL instance. Native Windows, Java packaging, Helm rendering, container builds and hardware/network commissioning require their approved toolchains and target environment; no missing tooling was installed here. Node tests ran on the existing Node 26.3.0 installation; the pinned release-runtime build must also pass in the controlled build environment.

The coverage includes authentication/token/CSR failures, revocation consistency, persisted-policy upgrades, expiry during apply, image-lock integrity and invalid acceptance evidence. The site matrix must additionally exercise clock jumps, stale CRLs and signer rollover, backend/DNS/IdP/database outages, simultaneous revocation/redemption, partitions, disk full, process/power loss, MTU/fragmentation, NAT/rekey, gateway/node loss, dual-stack/adapter changes and interrupted install/restore. A release needs measured outcomes for the supported configurations; a code review cannot certify all imaginable inputs and hardware states.

For installation, media movement, imports/exports, updates and recovery, use the [air-gapped installation guide](deploy/AIR-GAPPED-INSTALLATION.md). Production installation remains on hold until the product gaps are completed and the signed acceptance dossier is approved.
