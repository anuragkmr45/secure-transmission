# Secure Transmission Windows VPN Client Foundation

This directory contains the initial production-oriented Windows client
foundation defined by
[`Docs/ARCHITECTURE.md#ref-demo-28-vpn-firewall-client-product-charter`](../../Docs/ARCHITECTURE.md#ref-demo-28-vpn-firewall-client-product-charter).

It establishes the client trust boundaries and executable security invariants.
The repository can now build an installable, explicitly time-bounded
**PQC-grade architecture validation client** for a commissioned strongSwan
gateway. Normal service
startup validates an installer-commissioned configuration, applies persistent
WFP policy before reporting readiness, hosts protected IPC, enrolls a
TPM-backed machine certificate through a CSR-only API, drives Windows native
IKEv2/IPsec, and enables protected DNS only after tunnel evidence is accepted.
Hybrid capability and active-connection labels are enabled only by fresh,
independently verified X25519 + ML-KEM-768 evidence and exact live telemetry.
Production promotion remains blocked on the acceptance work below.

The tunnel assertion wire limit is 32 KiB across the broker, coordinator and
native IKE admission process, with a 64 KiB gateway admission body limit. This
allows full ML-DSA-65/Ed25519 signed envelopes rather than short digest fixtures.
Commission a sufficient broker response allowance (64 KiB for the complete
wire contract). Real ML-DSA signing/verifying regression coverage does not
establish post-quantum IKE negotiation or Windows native acceptance.

## Architecture

```text
unprivileged JavaFX UI with a self-contained runtime
  - no elevation
  - no password, OTP, PFX, private key, route, or raw driver input
  - opens system browser for OIDC
           |
           | versioned, length-prefixed named pipe
           | local-only + protected DACL + kernel-derived SID/session
           v
privileged per-machine service
  - owns PKCE verifier/state/nonce
  - owns TPM/CNG key handles and certificate enrollment
  - is the only shipping assembly allowed to mutate WFP
  - applies persistent WFP policy before starting a tunnel
  - validates the exact approved tunnel profile/gateway evidence
           |
           +-- Microsoft Platform Crypto Provider (implemented)
           +-- direct WFP policy adapter (implemented, integration-gated)
           +-- pinned OIDC protocol/token adapters (implemented and composed)
           +-- mTLS tunnel-assertion broker adapter (composed behind deny-by-default dependencies)
           +-- Windows native IKEv2/IPsec adapter (implemented; acceptance-gated)
           +-- TPM RSA key/CSR enrollment (implemented)
           +-- TPM attestation/AIK adapter (production blocker)
           +-- OIDC-to-current-session bridge (implemented for the demo provider/session exchange; production IdP commissioning gated)
           +-- enrollment/renewal/revocation HTTP adapters (implemented)
```

The service and UI are separate binaries. The UI manifest uses
`requestedExecutionLevel="asInvoker"`. Administrative installation,
certificate-store access, WFP changes, driver changes, and updates belong only
to the signed per-machine installer/service.

Production Windows releases require RSA Authenticode signatures rooted in the
Microsoft Trusted Root Program so Smart App Control can establish publisher
trust. The local builder's self-signed certificate is only for controlled
validation and cannot satisfy that production boundary. Never disable Smart App
Control to run a local build; use the production signing pipeline.

## Implemented and tested

- A runnable Windows-service composition root that:
  - loads one strict, duplicate-free JSON commissioning file with unknown
    members rejected;
  - requires a non-reparse configuration file owned by SYSTEM or local
    Administrators, a protected DACL, and no mutating allow ACE for any other
    principal;
  - validates exact gateway inventory, security-profile, TLS-pin, OIDC, broker, WFP,
    expected-user/session, and service-executable bindings;
  - atomically applies persistent fail-closed WFP policy before service
    readiness or the first IPC accept;
  - keeps serving after a malformed or unauthorized IPC peer without removing
    WFP protection;
  - cancels in-flight IPC and tears down DNS/tunnel state on service stop while
    leaving persistent WFP filters installed.
- A composed, in-memory interactive authentication lifecycle. The service
  obtains discovery, owns PKCE/state/nonce, listens on the exact loopback
  callback, exchanges and validates the token pair, proves an approved MFA
  `amr`, and binds the short-lived validated session to the kernel-derived
  Windows SID and session that initiated sign-in. Administrators may inspect
  status and disconnect, but cannot start or reuse another user's sign-in.
- A composed tunnel-plan path from the validated OIDC session through the
  OIDC-to-server-session bridge, TPM certificate selection, mTLS assertion
  broker, one-use assertion redemption, exact policy-generation check, and
  `TunnelCoordinator`. Shipping dependency placeholders fail closed before
  connection; no fake or cleartext tunnel is substituted.
- OIDC Authorization Code flow state with PKCE S256, nonce, exact loopback
  redirect matching, five-minute default lifetime, one-use state, replay
  rejection, and no Resource Owner Password flow.
- A service-owned, single-callback HTTP listener bound to a literal loopback
  address. It accepts only the registered HTTP/1.1 `GET` path/host, rejects
  duplicate or folded headers and request bodies, completes state exactly
  once, and returns only fixed redacted browser messages.
- Pinned OIDC protocol and token adapters:
  - bounded discovery, JWKS, and token responses over TLS 1.3 only with no
    proxy, redirects, ambient credentials, decompression, or cookie jar;
  - an exact DNS server name, installer-supplied CA pins, custom-root chain
    building, server-authentication EKU, and online/offline revocation checks;
  - system-browser Authorization Code plus PKCE only, with exact issuer,
    client ID, redirect URI, and discovered endpoint binding;
  - no `offline_access`, refresh-token acceptance, password grant, or embedded
    login form;
  - strict duplicate-free JSON/JWK parsing and only RS256 or Ed25519/EdDSA
    signatures, rejecting unknown/duplicate `kid`, key/algorithm confusion,
    remote key URLs, and unsupported critical JWT headers;
  - bounded `exp`, `iat`, `nbf`, and `auth_time`, exact issuer/audiences,
    ID-token nonce, approved `acr`, MFA `amr`, UUID subject, and matching
    security epoch across the ID/access token pair.
- A versioned IPC operation allowlist. The protocol cannot transport raw
  commands, routes, firewall rules, tunnel directives, or private keys.
- A Windows message-mode named-pipe server created with:
  - one protected pipe per commissioned interactive SID/session pair;
  - a replaceable authorized-session source that is snapshotted on each serve
    loop, including a Windows WTS-backed mode that discovers active local
    sessions at runtime and filters them to admin-commissioned user SIDs
    without changing pipe ACL or caller-authentication logic;
  - a protected DACL granting SYSTEM, local administrators, and only that
    pipe's expected interactive SID;
  - `PIPE_REJECT_REMOTE_CLIENTS`;
  - caller SID obtained under pipe impersonation;
  - caller Windows session obtained from `GetNamedPipeClientSessionId`;
  - token `AuthenticationId` LUID obtained from the impersonated token and
    bound to the OIDC session together with SID and Windows session;
  - per-logon OIDC state keyed by SID, Windows session, and logon LUID so one
    authorized user cannot inherit another user's session;
  - 64 KiB message limits and strict JSON member rejection.
- TPM/CNG device key and CSR support:
  - `Microsoft Platform Crypto Provider`;
  - persisted machine key;
  - RSA 2048 signing key for Windows native IKEv2 machine-certificate
    interoperability;
  - `CngExportPolicies.None`;
  - canonical persisted key names bound to the exact commissioned device ID
    (`SecureTransmission.Device.<device-guid-n>.<16 hex>`);
  - client-authentication EKU and device URI/DNS SANs;
  - issued leaf public-key matching before association with the key;
  - installation into the local-machine certificate store without PFX;
  - a target-host `--tpm-key-self-check` that creates a throwaway Platform
    Crypto Provider machine key, proves CSR signing, verifies the non-exportable
    descriptor contract, and deletes the temporary key.
- Enrollment orchestration that rejects software/exportable/user-scope keys,
  requires attestation when policy requests it, deletes a newly generated key
  after failed enrollment or renewal, and accepts only public
  CSR/certificate data.
- A pinned-HTTPS device certificate lifecycle adapter for enrollment, renewal,
  and revocation:
  - is registered from the signed service configuration, with one exact
    `/api/v1/` issuer host, installer-pinned TLS anchors, issuing trust
    anchors, and issued-certificate revocation mode;
  - bounds request time and response size;
  - sends a bootstrap bearer only on first enrollment and never on renewal or
    revocation;
  - serializes only public CSR, public TPM-attestation evidence, device ID, and
    certificate thumbprints, with production renewal expected to use a rotated
    attested CSR key;
  - parses strict JSON certificate-chain responses using canonical base64url
    DER and rejects unexpected members;
  - validates the returned leaf plus issuer chain against commissioned custom
    root trust, configured revocation mode, client-auth EKU, digital-signature
    key usage, CA=false leaf constraints, exact device DNS SAN, and exact
    device URI SAN;
  - accepts revocation only as HTTP 204 with an empty body.
- Tunnel orchestration seams that apply the disconnected fail-closed WFP
  policy before the tunnel, verify the exact approved driver security profile,
  authenticated gateway identity, and nonzero Windows interface index, then
  atomically replace the policy with permits bound to that exact interface
  before protected DNS is enabled. Health reconciliation follows the active
  policy, and teardown restores and verifies the disconnected policy before
  the tunnel interface is removed.
- Bounded recovery after an unexpected established tunnel-helper exit. The
  service keeps WFP fail closed and retries the same application only while the
  approved network, exact current user session, and posture are current. Every
  attempt repeats broker discovery and obtains a fresh one-use assertion and
  tunnel-instance ID, so a healthy gateway may be selected without reusing the
  failed tunnel assertion or tunnel instance. Explicit disconnect/sign-out,
  link loss, and containment
  suppress recovery; exhaustion remains protected and is reported to the UI as
  an explicit application-selection retry.
- A native Windows Filtering Platform kill-switch adapter:
  - calls the supported `Fwpm*` APIs directly through pinned, build-time
    generated C# bindings; it does not create Defender Firewall shell rules;
  - is internal to the platform assembly and friend-visible only to the
    service and test assemblies;
  - verifies LocalSystem, administrator membership, and Windows session zero
    before opening a writable BFE session;
  - creates a persistent provider and maximum-priority persistent sublayer,
    and refuses pre-existing objects whose identity/persistence/linkage shape does
    not match;
  - replaces every managed filter in one explicit WFP transaction, so a
    cancellation or failed add aborts without exposing a partial generation;
  - assigns deterministic filter identities and records the positive policy
    generation in versioned provider data while leaving classification context
    empty, rejecting an attempt to replace a coherent installed set with an
    older generation;
  - uses a typed tunnel-gateway list separate from role-tagged physical
    control/trust endpoints. Every exact gateway tuple carries one logical
    `gateway_id`; one tuple cannot be assigned to multiple IDs, and a TCP
    gateway cannot share its IP/port tuple with a control endpoint;
  - requires bounded exact TCP IP/port declarations for policy control,
    OIDC back-channel, interactive-browser OIDC, tunnel broker, enrollment,
    renewal, and certificate-trust (CA/AIA/OCSP/CRL) roles; it never converts
    those declarations into a subnet or arbitrary Internet permit;
  - permits only exact signed-policy bootstrap DNS resolver IPs over TCP/UDP
    port 53 before protected DNS exists. Once the protected-resolver phase is
    established, those physical DNS permits disappear and exact protected DNS
    IPs are allowed only on the managed tunnel interface;
  - emits explicit canonical IPv4/IPv6 CIDR blocks for every protected
    application network on physical paths. Higher-priority permits are limited
    to the managed tunnel interface and exact gateway/control/bootstrap-DNS
    exceptions;
  - permits loopback, the managed tunnel interface, and minimal DHCP/NDP
    bootstrap traffic;
  - places a higher-priority block over every unapproved port-53 path;
  - adds named outbound blocks for unapproved encrypted DNS and QUIC paths
    over TCP/UDP 443, 853, and 8853. Exact tunnel/control permits remain
    higher priority, while fallback/bootstrap network permits remain lower
    priority;
  - requires the one-use assertion `gateway_id`, selected exact WFP gateway
    declaration, expected gateway identity, and negotiated driver endpoint/
    identity to agree before protected DNS is enabled. Selecting a different
    failover gateway requires a fresh assertion bound to that selection;
  - ends each IPv4/IPv6 outbound-transport rule set with an unconditional hard
    block. There are no unconditional permit filters.
- A pre-start WFP transaction/rollback check submits both the disconnected and
  synthetic connected-interface filter inventories to BFE in one transaction,
  verifies that every native filter is accepted, and requires a successful
  abort before the installer may start the service. No validation filter is
  committed.
- A non-mutating WFP inspection command that opens BFE read-only and reports
  provider, sublayer, filter-count, policy-generation, and process-identity
  state. It never installs, replaces, or removes a filter.
- A tunnel-assertion broker HTTP adapter matching the repository's current
  `/api/v1/tunnel/assertions` contract:
  - first calls the mTLS/MFA `/api/v1/tunnel/endpoints` contract and accepts
    only fresh, device-bound, capacity-available leases with strict JSON,
    unique gateway IDs/tuples, and bounded timestamps;
  - retains the server's health/load order but intersects every returned tuple
    with the already-applied exact WFP gateway inventory and policy generation,
    so discovery cannot expand local network permission;
  - if a selected gateway drains between discovery and assertion issue, makes
    at most three health-ordered attempts, with a fresh tunnel instance, nonce,
    and gateway-bound assertion for every attempt;
  - sends exactly `tunnel_instance_id`, `client_nonce`, and `gateway_id`;
  - uses the current exact `st_session` cookie, CSRF token, and Origin contract
    and never sends an OIDC token as the server's service-token bearer;
  - rejects expired validated OIDC sessions before posting tokens to the
    OIDC-to-session bridge and validates bridge response timestamps against the
    injected client clock;
  - selects an attestation-proven, non-exportable local-machine RSA 2048
    certificate key in Microsoft Platform Crypto Provider and gives the
    certificate/key handle directly to .NET TLS for mutual authentication;
  - validates the pinned broker TLS name/CA, requires exact TLS 1.3 and
    per-request HTTP/2 without protocol fallback, disables proxies and ambient
    credentials, and bounds request time and response size;
  - binds the returned one-use secret to the mTLS device/certificate, tunnel
    instance, client nonce, and requested gateway. Assertion bytes transfer
    once to a disposable redemption object and are zeroed on disposal;
  - has no PFX/PKCS#12 import, private-key export, bundle password, or
    certificate-password prompt.
- An IKEv2/IPsec transport gate that validates the commissioned
  `SecureTransmission.IpsecClient.exe` executable against the signed WFP
  tunnel-transport role, carries no tunnel assertion on the process command
  line, binds the machine certificate and requested gateway/profile exactly,
  permits only the required IKEv2/NAT-T UDP 500/4500 transport path, and fails
  closed when the transport evidence does not match the broker assertion,
  policy generation, or gateway identity.
- An unprivileged JavaFX desktop client that obtains an authorization URL from
  the service and opens it in the system browser. It authenticates the named
  pipe as session-zero LocalSystem before sending requests and contains no
  username, password, OTP, certificate-bundle, or administrative input. Its
  self-contained runtime is built from [`../windows-java`](../windows-java).

Test doubles exist only in the test project and are not compiled into either
shipping binary.

## Explicit production blockers

The following work remains mandatory before a package may be promoted as a
production release. It does not prevent the labeled local classical validation
MSI from being built and installed for same-LAN acceptance:

1. Complete WFP deployment and independent bypass testing. The current
   adapter's committed filters are persistent across UI, tunnel, and service
   process loss, and normal startup now applies its commissioned generation
   before readiness. Remaining work includes authenticated/signed dynamic
   endpoint and CIDR policy
   intake, a verified atomic bootstrap-DNS/protected-resolver phase transition,
   an installer-maintained executable inventory for the ALE application
   identities plus target-host Authenticode/publisher evidence (or a dedicated brokered browser design),
   service-start and BFE recovery,
   early-boot/boot-time coverage, independent target WFP object ACL repair/readback evidence,
   signed-installer-only recovery/uninstall, adapter-index churn, IPv4/IPv6
   packet tests, DoH/DoT/DoQ/QUIC target-host leak tests, coexistence with
   enterprise firewalls, and performance/soak validation.
2. Complete independent target review and packet-level acceptance of the
   implemented Windows native IKEv2/IPsec adapter. Production evidence must
   cover the exact strongSwan proposal, certificate identity, NAT-T, rekey,
   revocation, route confinement, protected DNS, and profile/gateway downgrade
   rejection. Strict PQC remains blocked until a Windows client proves RFC
   9370 additional key exchange with ML-KEM and downgrade rejection.
3. Implement TPM key-attestation evidence through reviewed NCrypt/AIK code.
   `UnavailableTpmAttestationProvider` deliberately causes attestation-required
   enrollment to fail. The current `--tpm-key-self-check` proves target-host
   Platform Crypto Provider key lifecycle and CSR signing, but it is not a
   substitute for AIK/claim attestation accepted by the CA/RA.
4. Integrate the implemented OIDC adapters with a real on-prem IdP and
   installer-delivered issuer/CA configuration, then complete browser,
   revocation, key-rollover, clock-skew, and hostile-provider integration
   tests. The demo-only OIDC provider, browser flow, and current-server session
   exchange are implemented and wired into normal service startup. A
   production IdP, issuer/JWKS contract, and production session-exchange
   configuration are not commissioned in this repository.
5. Promote the implemented server authentication composition. In demo mode,
   `/auth/oidc/session` validates the bound ID/access-token pair and fresh MFA,
   then issues the named `st_session`/CSRF material required by the assertion
   endpoint. The Windows `OidcBrokerSessionBridge` performs that exchange over
   the machine-certificate-bound transport and caches it only for the current
   validated OIDC session. `UnavailableOidcBrokerSessionBridge` remains the
   fail-closed sentinel when no reviewed session-exchange configuration is
   composed; it is not the active demo path. For production, the broker TLS/API
   base must agree exactly with the server's distinct
   `TUNNEL_BROKER_PUBLIC_ORIGIN`, and only the commissioned exchange/assertion
   routes may receive session or CSRF material. The client must never collect a
   password/TOTP or call the password-login route. Also commission the real
   TPM-attested local-machine certificate selector, lifecycle endpoints,
   mutually authenticated renewal/revocation transport, target evidence for
   installer trust-anchor loading into the implemented chain validator, and
   end-to-end gateway redemption tests.
6. Enable and validate the Windows WTS-backed authorized-session source on
   commissioned target hosts, including session-change lifecycle, service
   privilege, RDP/console switching, disconnect/reconnect/logoff, and
   concurrent-user load evidence.
7. Complete redacted Windows Event Log/ETW diagnostics beyond the current
   stable-code host logging, signed update verification, rollback protection,
   and support-bundle filtering.
8. Complete the commissioned production WiX packaging workstream. The
   repository can issue the explicitly labeled local classical validation MSI,
   but before an MSI may be production-signed or installed outside that
   time-bounded same-LAN validation the release team must sign every
   executable/MSI/driver and update manifest, generate an SBOM and hashes,
   validate the installer evidence manifest against the commissioned service
   configuration, retain target evidence for installer trust-anchor loading,
   retain TPM key-attestation
   evidence, and test install, upgrade, rollback, repair, and uninstall on
   every supported Windows/TPM
   model.
9. Complete the explicit target Windows hardware bypass matrix on every
   supported build, device model, adapter profile, standard-user profile,
   local-administrator profile, and WTS/multi-session profile. The retained
   evidence must cover early boot/BFE-down, IPv4 and IPv6 leak denial,
   bootstrap DNS to protected-DNS transition, DoH/DoT/DoQ/QUIC denial unless
   explicitly allowed by policy, route-table tamper, adapter enable/disable,
   sleep/resume, service process kill/restart, local-admin bypass attempts,
   hostile-driver or unsupported-kernel tamper handling, IKEv2/IPsec exact
   gateway binding, revocation, SIEM/WORM correlation, and signed
   customer/security owner acceptance.
10. Pass the product charter's bypass, key-rotation, failover, revocation,
   300-session, throughput, reconnect-storm, and soak acceptance gates.

There is no software-key fallback in shipping code. There is no PFX importer
or bundle password. Installer-delivered issuer/CA trust anchors are public
certificates only; the signed installer and service must never request a PFX,
certificate password, private key, seed, OTP, or directory credential. There is no custom cryptography and no code claiming that
the current scaffold provides a quantum-resistant tunnel.

## Reproducible toolchain

The repository pins .NET SDK `10.0.302` in `global.json`. On a build machine
without a system SDK, install it per-user with Microsoft's official installer,
or install it into the repository-local `.dotnet` directory for an isolated
workspace test run:

```powershell
$installRoot = Join-Path (Resolve-Path ..\..).Path '.dotnet'
$script = Join-Path (Resolve-Path ..\..).Path '.dotnet-install.ps1'
Invoke-WebRequest -UseBasicParsing 'https://dot.net/v1/dotnet-install.ps1' -OutFile $script
powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script `
  -Version '10.0.302' -InstallDir $installRoot -Architecture x64 -NoPath
```

Build and test:

```powershell
cd client\windows
$dotnet = Join-Path (Resolve-Path ..\..).Path '.dotnet\dotnet.exe'
& $dotnet restore SecureTransmission.Client.slnx
& $dotnet build SecureTransmission.Client.slnx --no-restore --configuration Release
& $dotnet test SecureTransmission.Client.slnx --no-build --configuration Release
```

Run the non-mutating prerequisite check:

```powershell
& $dotnet run --project src\SecureTransmission.Client.Service `
  --configuration Release -- --self-check
```

Inspect BFE and the exact commissioned WFP inventory without changing machine
state:

```powershell
& $dotnet run --project src\SecureTransmission.Client.Service `
  --configuration Release -- --wfp-self-check
```

This command loads the commissioned configuration, exits successfully only
when the provider, sublayer, and exact enabled persistent
key/count/generation inventory are active, and exits 78 when configuration or
policy health is absent. There is intentionally no command-line switch that
installs or removes WFP policy. Do not add an elevated demo shortcut;
production mutation must originate in the LocalSystem service, and final
removal belongs to the authenticated signed uninstaller.

Validate the read-only managed-filter enumeration API independently of an
installed policy:

```powershell
& $dotnet run --project src\SecureTransmission.Client.Service `
  --configuration Release -- --wfp-enumeration-self-check
```

This preflight enumerates all four managed layers with the commissioned
provider selector and every WFP action type. It does not add, delete, or alter
WFP objects and requires an identity with WFP enumeration access.

Validate every compiled native filter against BFE without committing policy:

```powershell
& $dotnet run --project src\SecureTransmission.Client.Service `
  --configuration Release -- `
  --wfp-policy-transaction-self-check `
  'C:\ProgramData\Secure Transmission\client-service.json'
```

This elevated preflight creates random validation provider and sublayer keys,
submits the complete commissioned filter set inside one explicit WFP
transaction, and then requires a successful rollback. The transaction is never
committed; closing the engine also aborts it if the process terminates. This
checks native layer, condition, action, application-ID, weight, and metadata
compatibility before SCM starts the LocalSystem service without exposing a
general policy-install command.

Inspect live Windows interactive-session discovery without opening IPC or
starting the tunnel:

```powershell
& 'C:\Program Files\Secure Transmission\SecureTransmission.VpnClient.Service.exe' `
  --wts-session-self-check `
  'C:\ProgramData\Secure Transmission\client-service.json'
```

This command loads the commissioned configuration, enumerates active local
Windows sessions through WTS, filters them to admin-commissioned user SIDs,
emits non-secret JSON counts plus the protected pipe names that would be
opened, and exits 0 only when `localIpc.sessionDiscoveryMode` is
`windowsWtsActiveSessions` and at least one authorized active session is
present. It exits 78 if WTS discovery is unavailable or no authorized active
session is logged on. Retain this output after console/RDP logon, disconnect,
reconnect, and logoff tests. Release installers must not downgrade to
`commissionedStatic`; a captured session ID is not stable across those
transitions.

Prove that the running service owns the pipe and completes a real IPC request:

```powershell
& 'C:\Program Files\Secure Transmission\SecureTransmission.VpnClient.Service.exe' `
  --ipc-readiness-self-check `
  ([Diagnostics.Process]::GetCurrentProcess().SessionId)
```

Do not use `Test-Path` against `\\.\pipe\...` as a readiness probe. PowerShell
opens the pipe as a client, so an existence check becomes a protocol connection
that sends no request.

## Commissioned service startup

Normal service startup reads:

```text
%ProgramData%\Secure Transmission\client-service.json
```

An administrator-controlled SCM image path may instead pass
`--config <absolute-path>`. The file contract is represented by
[`ClientServiceConfiguration.cs`](src/SecureTransmission.Client.Service/ClientServiceConfiguration.cs).
It contains the device UUID, a bounded list of expected interactive
SID/session pairs, the full exact `FailClosedNetworkPolicy`, digest-bound
executable inventory whose paths must already be canonical fully qualified
local-drive `.exe` paths without UNC/device roots, traversal, wildcards, or
alternate data streams, approved security profile, independent
OIDC/broker/certificate-lifecycle CA pins, OIDC relying-party policy, broker
API bounds, certificate-lifecycle API bounds, issuing trust anchors and
revocation mode for returned device certificates, plus bounded local IPC
rejection policy. CA certificates are canonical base64 DER public certificates;
no PFX or private key is accepted. The loader also scans property names and
marker string values recursively before deserialization and rejects
PFX/PKCS#12/private-key, password/passphrase, client/certificate/secret bundle,
exported/raw key, dummy/QRNG seed, PEM private-key, legacy OpenVPN static-key, and
bundle-password material with `configuration_forbidden_secret_material`, so
these do not slip through as generic unknown configuration or innocently named
string values. The installer evidence manifest uses the same scan and reports
`installer_manifest_forbidden_secret_material` before the manifest can be used
as release evidence.

The signed installer must create the file with inheritance disabled, owner
SYSTEM or local Administrators, and write/change-permission/take-ownership
access limited to SYSTEM and local Administrators. It must also make the
`ClientService` executable inventory entry equal the installed service image
path and include exact SHA-256 digests plus approved publisher-certificate
SHA-256 thumbprints for every WFP application role/path tuple. Startup refuses
to compose the service if any inventory path is not a canonical local `.exe`,
any on-disk digest differs, or any executable fails Authenticode
trust/publisher allow-list verification.

Before using a target host as production evidence, copy and complete the
commissioning contract:

```powershell
Copy-Item `
  .\commissioning\windows-client-target-commissioning.example.json `
  .\commissioning\windows-client-target-commissioning.site.json
node ..\..\scripts\windows\run-windows-client-commissioning-guard.mjs `
  --contract .\commissioning\windows-client-target-commissioning.site.json `
  --require-no-sentinels

node ..\..\scripts\windows\collect-windows-client-target-evidence.mjs `
  --output-directory .\commissioning\evidence\client-pc-01 `
  --site-id "$env:SITE_ID" `
  --device-id client-pc-01 `
  --require-self-checks `
  --service-executable "C:\Program Files\Secure Transmission\SecureTransmission.VpnClient.Service.exe" `
  --ui-executable "C:\Program Files\Secure Transmission\SecureTransmission.VpnClient.Ui.exe" `
  --tunnel-transport-executable "C:\Program Files\Secure Transmission\SecureTransmission.IpsecClient.exe" `
  --dns-resolver-executable "C:\Program Files\Secure Transmission\SecureTransmission.ProtectedDns.exe" `
  --configuration-file "C:\ProgramData\Secure Transmission\client-service.json" `
  --installer-manifest "C:\ProgramData\Secure Transmission\installer-evidence.json"
```

The guard validates the site copy still requires the non-mutating self-checks,
WFP/no-bypass evidence, executable inventory, service-context, WTS session,
TPM/CNG lifecycle, installer-manifest validation, no-PFX/no-password behavior,
IKEv2/IPsec identity proof, protected DNS sequencing, signed update/uninstall,
and rollback-fail-closed evidence. It is static evidence only; retain the
collector's `windows-target-host-inventory.json`,
`windows-client-self-check-report.json`, `windows-network-wfp-dns-report.json`,
`windows-certificate-executable-report.json`, and
`windows-client-target-evidence-summary.json` with the production dossier. The
collector is read-only and stores command hashes/exit codes instead of raw
payloads; packet/leak tests, signed MSI/driver execution, real TPM AIK
attestation, production IdP evidence, and IKEv2/IPsec execution evidence remain
separate live acceptance artifacts.

Before distributing an MSI to users, copy and complete the release-acceptance
contract:

```powershell
Copy-Item `
  .\commissioning\windows-client-release-acceptance.example.json `
  .\commissioning\windows-client-release-acceptance.site.json
node ..\..\scripts\windows\run-windows-client-release-acceptance-guard.mjs `
  --contract .\commissioning\windows-client-release-acceptance.site.json `
  --require-no-sentinels
```

This static release gate preserves the production blockers for signed
MSI/update/uninstall execution, no-PFX/no-certificate-password behavior, TPM
AIK attestation through the CA/RA, production OIDC/MFA-to-broker claims,
early-boot and BFE-down WFP coverage, IPv4/IPv6/DNS/DoH/DoT/DoQ/QUIC leak
tests, adapter churn/sleep/resume/process-kill bypass attempts, and reviewed
IKEv2/IPsec packet-path, failover, rekey, reconnect-storm, and revocation
evidence. Keep the signed package outputs and target-machine reports as
retained release artifacts; the guard only proves the acceptance contract has
not been weakened.

Before production sign-off, also copy and complete the dedicated Windows
client hardware/bypass acceptance contract:

```powershell
Copy-Item `
  .\commissioning\windows-client-app-guard-dns-acceptance.example.json `
  .\commissioning\windows-client-app-guard-dns-acceptance.site.json
node ..\..\scripts\windows\run-windows-client-app-guard-dns-acceptance-guard.mjs `
  --contract .\commissioning\windows-client-app-guard-dns-acceptance.site.json `
  --require-no-sentinels
```

This static app-guard/DNS gate is narrower than the hardware matrix. It
requires the signed installer-maintained final inventory for the service,
tunnel, browser, and DNS resolver binaries; SHA-256 digest and Authenticode
publisher approval for every executable; runtime digest recheck; installer
manifest parity; exact `ALE_AUTH_CONNECT` application-ID permits followed by
an all-process block; WFP filter shape and protected-DACL readback/repair
evidence; any-authenticated and selected-user device modes; unauthorized-user
denial on an authorized device; WTS/multi-session isolation; admin
grant/revoke/user-scope epoch proof; exact bootstrap DNS to protected-DNS
transition; spoofing, denial, and exfiltration negative tests; DoH/DoT/DoQ/
QUIC denial; route/adapter/local-admin tamper proof; SIEM/WORM correlation;
and signed Windows app-guard/DNS acceptance.

```powershell
Copy-Item `
  .\commissioning\windows-client-bypass-acceptance.example.json `
  .\commissioning\windows-client-bypass-acceptance.site.json
node ..\..\scripts\windows\run-windows-client-bypass-acceptance-guard.mjs `
  --contract .\commissioning\windows-client-bypass-acceptance.site.json `
  --require-no-sentinels
```

This static guard keeps the target Windows hardware matrix and bypass vectors
separate from the broader release checklist. It requires supported Windows
build and hardware inventory, TPM/Secure Boot posture, standard-user and
local-administrator coverage, WTS/multi-session coverage, wireless/wired/dock
adapter coverage, early-boot/BFE-down fail-closed proof, IPv4/IPv6 leak denial,
bootstrap DNS to protected-DNS transition proof, DoH/DoT/DoQ/QUIC denial,
route/adapter tamper denial, sleep/resume and process-kill fail-closed proof,
local-admin and hostile-driver bypass evidence, no-PFX/no-password enrollment,
IKEv2/IPsec exact gateway binding, signed executable inventory parity with WFP
rules, SIEM/WORM correlation, and signed customer/security acceptance.

Before promoting any Windows client package for production, copy and complete
the final client handoff gate:

```powershell
Copy-Item `
  .\commissioning\windows-client-production-promotion.example.json `
  .\commissioning\windows-client-production-promotion.site.json
node ..\..\scripts\windows\run-windows-client-production-promotion-guard.mjs `
  --contract .\commissioning\windows-client-production-promotion.site.json `
  --require-no-sentinels
```

The Windows client production promotion guard is the final client handoff gate.
It ties together the release, installer/enrollment, application-guard/DNS, and
hardware/bypass contracts before any signed MSI is treated as production-ready.
It requires production IdP/MFA, no-PFX/no-password TPM-backed enrollment,
IKEv2/IPsec target packet-path evidence, protected DNS, WFP fail-closed
no-bypass evidence, signed package lifecycle evidence, SIEM/WORM lifecycle
correlation, and operator/customer acceptance. The guard also source-locks the
commissioned runtime configuration loader, installer evidence manifest,
certificate lifecycle client, and TPM key store so production promotion keeps
public trust anchors, CSR/attestation-only enrollment, exact machine-certificate
selection, bodyless HTTP 204 revocation, non-exportable LocalMachine TPM keys,
and no PFX/password schema fields. It is still static local evidence; retain
the signed target-PC evidence and independent bypass reports in the production
dossier.

Validate the commissioned file without mutating WFP:

```powershell
& $dotnet run --project src\SecureTransmission.Client.Service `
  --configuration Release -- --validate-config `
  'C:\ProgramData\Secure Transmission\client-service.json'
```

On a commissioned target host, collect non-secret executable inventory evidence
from the installed service image without starting the tunnel:

```powershell
& 'C:\Program Files\Secure Transmission\SecureTransmission.VpnClient.Service.exe' `
  --executable-inventory-self-check `
  'C:\ProgramData\Secure Transmission\client-service.json'
```

The command fails unless the running image path is the commissioned
`ClientService` path and every WFP application role/path tuple has the expected
SHA-256 digest, a trusted Authenticode signature, and an approved publisher
certificate thumbprint.

Collect installed service-context evidence from the same commissioned image:

```powershell
& 'C:\Program Files\Secure Transmission\SecureTransmission.VpnClient.Service.exe' `
  --service-context-self-check `
  'C:\ProgramData\Secure Transmission\client-service.json'
```

This emits non-secret JSON and exits 0 only when the commissioned
configuration loads through the protected file loader, the process is 64-bit on
Windows, the identity is LocalSystem, elevated administrator, and session zero,
and the current executable path exactly matches the commissioned
`ClientService` path. It exits 78 for an interactive administrator shell,
wrong image path, missing process path, unsafe configuration ACL/path, or any
other commissioned-file failure.

Collect TPM key-lifecycle evidence from the target host without enrolling a
certificate or exporting private key material:

```powershell
& 'C:\Program Files\Secure Transmission\SecureTransmission.VpnClient.Service.exe' `
  --tpm-key-self-check `
  'C:\ProgramData\Secure Transmission\client-service.json'
```

This creates a throwaway Microsoft Platform Crypto Provider machine key for
the commissioned device ID, validates that the descriptor is hardware-backed,
machine-scoped, RSA 2048, and non-exportable, creates a client-auth CSR with
device URI/DNS SANs, then deletes the temporary key in a `finally` path. It
emits non-secret JSON and exits 0 only when the descriptor, CSR, and cleanup
all succeed. This proves the target host can perform the TPM-backed key/CSR
part of enrollment; it does not prove AIK/NCrypt attestation acceptance by the
CA/RA.

Validate the installer evidence manifest and signed package lifecycle evidence
before accepting an installer candidate:

```powershell
& 'C:\Program Files\Secure Transmission\SecureTransmission.VpnClient.Service.exe' `
  --validate-installer-manifest `
  'D:\release-media\windows-client\installer-manifest.json' `
  'C:\ProgramData\Secure Transmission\client-service.json'
```

The manifest must match the commissioned executable inventory exactly and must
declare LocalSystem/session-zero SCM installation, protected configuration ACLs,
protected WFP lifecycle, signed/admin-approved update, rollback-fail-closed, and
signed elevated uninstall behavior. This command is not a substitute for
signing the MSI or testing install/upgrade/repair/uninstall on the target
Windows/TPM hardware; it is the target-host evidence gate that those workflows
must satisfy.
The help desk and release team must validate the installer evidence manifest
before trusting any installer candidate.

The SCM service must run as LocalSystem in session zero. At startup it applies
the validated WFP generation before accepting IPC. A production configuration
uses the OIDC/broker path. The separately labeled local classical validation
configuration uses a short-lived local authentication/plan source only after
CSR enrollment and then invokes the same native IKEv2 driver, certificate,
WFP, protected-DNS, IPC, and evidence checks. The service never substitutes a
fake or cleartext tunnel.

## Security review notes

- The locally installed .NET SDK is build tooling only; no repository script
  modifies execution policy or requests elevation.
- `Microsoft.Windows.CsWin32` `0.3.298` is pinned as a private build-time
  source generator. It does not add a runtime firewall management dependency.
- The current WFP adapter proves rule compilation, native BFE inspection,
  service-only mutation authorization, persistent transactional replacement,
  failure rollback, native managed-filter layer/action/weight/condition-count
  shape matching, deterministic numeric/address/network condition-value
  fingerprinting, exact application-ID blob fingerprints resolved from
  digest-bound commissioned executable paths, canonical protected-network masks, and exact
  role-separated gateway/control/trust/DNS tuples. It does **not** prove tunnel
  packet forwarding, target-machine Authenticode/publisher evidence for the
  commissioned binaries, kernel-driver correctness or signing, early-boot
  enforcement, throughput, or resistance to a local administrator/kernel
  attacker.
- The compiler retains universal fail-closed rules at WFP outbound-transport
  layers and adds endpoint-specific guards at `ALE_AUTH_CONNECT_V4/V6`.
  Higher-weight permits contain the exact application ID returned by
  `FwpmGetAppIdFromFileName0`; a lower-weight block for the same
  address/protocol/port applies to every other process. The service frees each
  native application-ID blob after the filter transaction. This closes the
  prior arbitrary-process endpoint exception, but production still requires
  independent target-machine publisher evidence, independent target-host WFP ACL
  repair/readback evidence, and packet-level bypass testing.
- Each commissioned executable path may belong to exactly one WFP network role.
  If the same binary is accidentally declared as service, tunnel transport,
  DNS resolver, or interactive browser at the same time, the compiler rejects
  the policy before any filter is installed.
- The system-browser OIDC exception is an especially deliberate tradeoff. An
  on-prem IdP should use stable dedicated VIPs, self-host all login/MFA assets,
  and avoid redirects to third-party hosts. Every required address must be an
  exact `OidcInteractiveBrowser` declaration. If two logical roles share one
  IP/port, WFP cannot distinguish their HTTPS paths and the effective network
  permission is their union.
- Exact bootstrap DNS permits are necessary for the browser and TLS clients to
  resolve names before the tunnel. They are restricted to listed resolver IPs
  and disappear in the protected-DNS phase. Their ALE permits are scoped to
  the exact configured DNS-resolver executable identities, followed by an
  all-process endpoint block. TLS server-name/CA pinningâ€”not unauthenticated
  DNSâ€”is the endpoint-authentication boundary. Resolver signature/path
  inventory, DNS exfiltration, spoofing/DoS, resolver failover, and atomic
  phase-transition tests remain release gates.
- The compiler emits explicit named blocks for undeclared encrypted-DNS and
  QUIC transports on TCP/UDP 443, 853, and 8853. Approved gateway/control
  tuples remain exact higher-priority permits; generic fallback/bootstrap
  network rules remain lower priority.
- The WFP provider, sublayer, and filters are created with a protected DACL
  granting SYSTEM full control and Administrators read-only access. Health
  inspection reads those security descriptors back and fails inactive if a
  managed object no longer matches the commissioned descriptor. Apply repairs
  existing managed provider/sublayer ACLs before opening the transactional
  filter replacement; new filters are recreated with the protected descriptor.
  Independent target-host commissioning evidence remains a release gate.
- The current filters use `FWPM_FILTER_FLAG_PERSISTENT`, not boot-time
  filters. Initial transactional apply is verified before readiness, followed
  by a 5-second inspect/reconcile loop; health becomes inactive after 15
  seconds, network-producing commands reverify it, and repair publishes
  inactive before bounded reapplication. Exact provider/sublayer shape,
  managed key/count/enabled/persistent/generation inventory, native
  layer/action/weight/condition-count shape, deterministic condition values,
  exact application-ID blob fingerprints, and WFP object security descriptors
  are checked. WFP controller mutation/inspection serialization is bounded:
  if a prior native operation retains the controller lock, health inspection
  reports inactive with `wfp_controller_lock_unavailable` instead of waiting
  indefinitely, allowing the service recovery path to contain the tunnel.
  There is still no gap-free early-boot/BFE-down enforcement or BFE event
  subscription. A timed-out native RPC still cannot be killed safely by the
  managed service; inspection does not byte-compare every native
  action/condition; an active tunnel still needs adapter-level emergency
  interface containment after unrecoverable WFP loss.
- `AuthorizationCodeGrant` and `BootstrapAuthorization` redact `ToString()`,
  and OIDC/session/nonce/assertion wrappers also redact their string forms.
  Some short-lived OAuth values are still managed-memory strings; the service
  must never persist them or place them in structured logging.
- `BouncyCastle.Cryptography` `2.6.2` is pinned solely for standards-based
  Ed25519 verification because the platform JWT stack does not expose the
  required strict EdDSA verifier. JWT framing, claim policy, key selection,
  and algorithm allowlisting remain local and fail closed.
- CNG key creation and local-machine certificate installation require the
  privileged service and a compatible TPM. Automated unit tests verify the
  orchestration contract without generating persistent keys. Hardware
  integration tests remain a release gate.
- Certificate installation currently validates client-auth EKU, validity, and
  public-key equality. The lifecycle HTTP client bounds and strictly parses the
  returned DER chain, and the chain validator builds that leaf plus returned
  issuers to commissioned custom roots with configured revocation policy and
  exact device SAN checks. Real CA/revocation endpoint integration and
  retained target evidence for installer-delivered trust-anchor commissioning
  remain release blockers above.
