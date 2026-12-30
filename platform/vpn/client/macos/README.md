# Secure Transmission macOS client

This directory implements the macOS adapter for the [portable endpoint client](../portable/README.md). It contains executable PF orchestration, a native Swift Security/NetworkExtension helper, signed universal-app/package build scripts and a launchd watchdog entrypoint. Native macOS compilation, signing, consent and live packet-path validation must be performed on the target Macs; the Windows review machine cannot provide that evidence.

The functional acceptance lane uses a locally created, nonexportable **System-keychain RSA key**, a public CSR, the existing certificate enrollment API, pinned-site-CA HTTPS/mTLS, browser OIDC through the portable client, broker assertions and native certificate-authenticated IKEv2. No private key is distributed in a PFX bundle. PF permits only commissioned bootstrap endpoints, the exact gateway and approved application/DNS traffic on the selected tunnel interface. Other outgoing traffic, including IPv6, is denied while containment is active.

The portable core stages IKE negotiation with `deferApplicationAccess: true`. A native connected indication leaves application and protected-resolver PF permissions closed. Only after the core validates the gateway's certificate-bound admission evidence does `refresh` activate those permissions with the short authorization lease. The adapter reports `applicationsBlocked` separately from native IKE readiness.

IKE uses protected split routes rather than capturing control-plane traffic in an application-only tunnel. The adapter verifies that application/resolver routes use the exact commissioned `utunN` and that broker/admission/control peers remain outside it. The gateway must supply the protected routes and DNS configuration through its accepted IKE profile. PF supplies the host-wide deny baseline; bootstrap DNS permits are withdrawn when application access activates.

## Production boundary

Production enrollment deliberately fails with `macos_user_hardware_key_agent_not_commissioned`. A root launchd daemon uses the file-based System keychain. Apple documents that the data-protection keychain, including Secure Enclave support, requires a user login context. A separate signed user key agent or accepted managed hardware-identity integration and remote attestation must be commissioned before this daemon can claim hardware-bound production identity. The acceptance key is not hardware-backed and never reports `attested: true`. See [Apple TN3137](https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains).

The helper opens `/Library/Keychains/System.keychain` explicitly, scopes certificate and identity queries/additions to it, and verifies that the current default keychain is that same System keychain before creating a key. It fails with `system_default_keychain_required` in another context rather than placing a machine credential in a user's login keychain. Every helper invocation verifies root ownership and protected ancestors plus the expected signed app identifier/publisher before executing native code.

Enrollment retains the exact public leaf/intermediate/root chain with the protected credential. The portable flow separately pins its final device CA; native installation validates the complete ordered path before adding the leaf and public intermediates to the System keychain. It adds no root trust setting. HTTPS rechecks the chain against the exact keychain identity and supplies only its intermediate certificates to the TLS credential, so a verifier holding the root alone can authenticate an intermediate-issued device. IKE can find the same public intermediates in the keychain. [Apple's client-credential API](https://developer.apple.com/documentation/foundation/urlcredential/init(identity:certificates:persistence:)) describes the intermediate array.

Interrupted local installation can retry the same retained `pending-issued.json` after root/publisher validation; exact existing public certificates are accepted, conflicting issuer/serial bytes are rejected. Test both direct-root and intermediate-issued enrollment, restart before the first mTLS call, renewal, and interruption after an intermediate or leaf is added. Verify actual TLS and IKE certificate chains against a server provisioned with only the root. Do not preload intermediates on that verifier to conceal a missing client chain. An older credential without `certificateChainPem` fails closed for mTLS; recover the exact retained validated issuance through the approved enrollment-recovery procedure before testing it. Do not substitute another root or replay a consumed bootstrap bearer.

The native VPN helper requires the authorized Personal VPN entitlement and first-use operating-system authorization. A signature cannot replace the entitlement or consent. Personal VPN uses the macOS IKEv2 stack; it does not provide the iOS Always-On guarantee. The helper disables on-demand reconnect so each connection attempt must be preceded by a fresh broker authorization. See [Personal VPN](https://developer.apple.com/documentation/networkextension/personal-vpn) and [NEVPNProtocol identity references](https://developer.apple.com/documentation/networkextension/nevpnprotocol/identityreference).

The source explicitly requests positive revocation results for production HTTPS and IKE server trust. Commission internal OCSP and the necessary network routes; air-gapped public OCSP URLs will fail. Acceptance mode omits this claim so the local test CA lane can be exercised, and that result cannot close revocation acceptance. An expired/untrusted/wrong-host HTTPS certificate is still rejected. [Apple revocation policies](https://developer.apple.com/documentation/security/revocation-policy-constants) describe the explicit policy flags.

PF rule changes and native status are read back, but PF application permits do not have a kernel TTL. The portable `watch` process is mandatory and expires application permissions when the owner or authorization lease dies. Process stalls, disabled PF, early boot, privileged tamper and kernel failure still require independently captured target evidence. Do not claim zero-gap or malicious-kernel containment from this adapter alone. The gateway and application network must separately enforce no-bypass routing.

## macOS compatibility candidates

The intended test scope covers the latest release family and earlier customer fleets. Every combination remains a **candidate awaiting native target execution**. Freeze the exact update/build, Mac model, CPU architecture, firmware, Node binary, signed package and evidence hashes for each run. Recheck Apple's release/security and hardware lists when freezing that run; the update numbers below are the official Apple snapshot checked on **24 October 2026**. Apple's [version list](https://support.apple.com/en-us/109033) and [security releases](https://support.apple.com/en-us/100100) currently identify Golden Gate 27.0.1 as latest.

| Release family | Snapshot update | Architectures and test priority |
| --- | --- | --- |
| macOS 27 Golden Gate | 27.0.1 | Primary current-family candidate, native Apple Silicon `arm64`. Apple's [compatible hardware](https://support.apple.com/en-us/127255) lists Apple Silicon Macs; no Intel target is included. |
| macOS Tahoe 26 | 26.7.1 | Primary previous-family candidate on Apple Silicon `arm64` and the specific Intel `x64` models in [Apple's list](https://support.apple.com/en-us/122867). Intel eligibility is limited to the listed 2019 16-inch MacBook Pro, 2020 four-port 13-inch MacBook Pro, 2020 27-inch iMac and 2019 Mac Pro. |
| macOS Sequoia 15 | 15.8.1 | Earlier-fleet candidate, separately testing Apple Silicon `arm64` and compatible Intel `x64` [models](https://support.apple.com/en-us/120282). Reconfirm current security maintenance. |
| macOS Sonoma 14 | 14.8.9 | Extended compatibility lane and source runtime floor, separately testing compatible Apple Silicon/Intel [models](https://support.apple.com/en-us/105113). Customer security approval must cover its actual patch/support status. |

macOS 13 and earlier are excluded by the present runtime/deployment floor. A historical update appearing on Apple's version list does not establish ongoing maintenance. Native Intel execution requires an Intel Mac eligible for that OS; running an Intel process under translation on Apple Silicon does not validate the Intel hardware row. Actual customer inventory determines how much of their fleet these rows cover; no adoption percentage is assumed.

The PF containment adapter is suitable only for this scoped acceptance work. Apple identifies PF as an administrative mechanism rather than a supported product API and directs software products toward Network Extension providers. Broad production compatibility therefore also requires the supported native containment implementation and its acceptance; a passing PF lab row cannot close that engineering requirement. Include AirDrop/Continuity, Internet Sharing, Mac Virtual Display, Xcode USB/network device communication and other installed security products in coexistence testing. See [Apple TN3165](https://developer.apple.com/documentation/technotes/tn3165-packet-filter-is-not-api).

Use the [unified operating-system matrix](../../deploy/testing/OS-COMPATIBILITY-MATRIX.md) and [customer simulation runbook](../../deploy/testing/CUSTOMER-SIMULATION-RUNBOOK.md) for the complete execution and evidence sequence.

## Build on the controlled Mac

Use a build host compatible with the exact pinned Xcode release, a reviewed Node runtime for each target architecture, the organization's Apple publisher account/entitlements and Developer ID signing identities. For the current-family matrix, select an approved stable Xcode 27 release with the macOS 27 SDK; Apple's [Xcode requirements](https://developer.apple.com/xcode/system-requirements/) list macOS Tahoe 26.6 or later as its build-host minimum. A release candidate toolchain requires its own explicit acceptance and is not selected automatically.

The source build floor is the macOS 14 SDK with Swift 5.9-or-newer tooling (Xcode 15 generation), while the executable deployment target and native runtime guard remain macOS 14.0. The builder rejects an SDK below 14. The current helper uses established Security, Foundation, CryptoKit and certificate-IKEv2 APIs; it does not depend on the newer post-quantum APIs. Each release must still compile with the chosen SDK without unguarded availability errors and run on every claimed OS/build/architecture. Deprecated file-based keychain behavior and PF are explicitly part of the production migration/target-validation boundary. These scripts do not download tooling.

```sh
export CODE_SIGN_IDENTITY='Developer ID Application: Approved Publisher (TEAMID)'
export RELEASE_VERSION=0.1.0
export RELEASE_BUILD_NUMBER=1
# Set PROVISIONING_PROFILE and ENTITLEMENTS_FILE if the signing authority requires them.
bash client/macos/scripts/build-native.sh /approved-build/macos-0.1.0

export INSTALLER_SIGN_IDENTITY='Developer ID Installer: Approved Publisher (TEAMID)'
export NODE_BINARY=/approved-tools/node
export RELEASE_VERSION=0.1.0
bash client/macos/scripts/build-package.sh /approved-build/macos-0.1.0
```

`NODE_BINARY` must run on the target architecture; a universal native helper does not make a single-architecture Node executable universal. Retain separate complete artifact locks and acceptance records if distributing separate Intel/Apple-Silicon packages. The builder creates the installed layout under `/Library/Application Support/SecureTransmission` with `client/portable`, `client/macos`, `shared`, the native `.app` and the pinned `runtime/node` binary.

Follow the publisher's connected signing/notarization process, verify the exact package, then transfer signed hashes and the package through approved media. Typical publisher-side commands are:

```sh
xcrun notarytool submit /approved-build/macos-0.1.0/SecureTransmission-0.1.0.pkg \
  --keychain-profile APPROVED_NOTARY_PROFILE --wait
xcrun stapler staple /approved-build/macos-0.1.0/SecureTransmission-0.1.0.pkg
pkgutil --check-signature /approved-build/macos-0.1.0/SecureTransmission-0.1.0.pkg
spctl --assess --type install --verbose /approved-build/macos-0.1.0/SecureTransmission-0.1.0.pkg
```

No signing password or private signing key belongs in source, command arguments or test evidence. The native helper rejects non-root execution, uses bounded stdin/stdout, never exports the key, rejects HTTP redirects, restricts TLS anchors to the commissioned CA and receives bearer/session material through stdin instead of process arguments.

## Install on an isolated target Mac

Use local console or approved out-of-band access: enforcing the default-drop PF baseline can interrupt existing network sessions. Authenticate the transport archive and package using independently trusted tools before executing it.

```sh
pkgutil --check-signature /approved-media/SecureTransmission-0.1.0.pkg
sudo installer -pkg /approved-media/SecureTransmission-0.1.0.pkg -target /
```

The installer stages files and a root-owned launchd plist. It creates the deny-only anchor file and protected state directory but intentionally does not rewrite `/etc/pf.conf` or start an uncommissioned client. Preserve the site's existing PF policy. The operator must review and place this **first filter anchor** before the other filter rules:

```text
anchor "secure-transmission" quick
load anchor "secure-transmission" from "/private/etc/pf.anchors/secure-transmission"
```

Syntax-check the completed host policy and load it through the site's approved PF change procedure. Verify that `/sbin/pfctl -sr` shows the quick anchor first and that PF is enabled. A later or non-quick anchor is rejected because another host rule could override it. The boot anchor file is root-owned mode `0600` and deliberately restores no prior application grants.

Commission root-owned, mode-`0600` `/private/etc/secure-transmission/client.json` using the portable client's configuration schema. Use `/private/etc/secure-transmission/` for its CA/bootstrap paths and `/private/var/db/secure-transmission/client` for state. The portable path validator rejects symlink ancestors; `/etc` and `/var` are standard macOS symlinks and must not be used as these input paths. Set the macOS native helper path to:

```text
/Library/Application Support/SecureTransmission/SecureTransmission.app/Contents/MacOS/SecureTransmissionMac
```

Set the pinned CA path, exact HTTPS origins, per-gateway address/identity, `tunnelInterface: "auto"`, internal bootstrap DNS/control IPs and protected resolver/domain values. An explicit `utunN` remains available for an intentionally fixed site profile. The adapter rejects arbitrary hostnames in firewall endpoints, IPv6 endpoint substitution, unproven hybrid profiles and expired leases. Auto discovery selects one actual `utunN` only after verifying the native gateway/certificate and all protected/control routes, then keeps application permissions closed until gateway admission proof is accepted. Interface churn closes the active session; a fresh attempt with a new broker assertion can discover the next interface. Rules are never broadened to all interfaces.

macOS URLSession uses the operating-system resolver. Commission actual internal DNS or protected `/etc/hosts` entries for the HTTPS names. A Node `tlsHosts` lookup override is not available to the native keychain transport and must not be treated as a DNS configuration on macOS.

Provision the gateway's approved public issuing-CA trust through the site's MDM/System-keychain trust ceremony as well. The TLS `caPath` file pins URLSession trust but does not install a trust anchor for the native IKEv2 subsystem. Verify the gateway's exact remote identity and the approved CA fingerprints before enrollment/connection.

Complete enrollment, browser login and the initial VPN configuration authorization at the console, following [the portable CLI guide](../portable/README.md). Then enable the watchdog:

```sh
sudo launchctl bootstrap system /Library/LaunchDaemons/com.hexmon.securetransmission.watch.plist
sudo launchctl print system/com.hexmon.securetransmission.watch
```

The watchdog entrypoint applies the deny baseline before running `watch`. Normal disconnect removes application permits before stopping IKE. Emergency/expired closure loads deny-all and clears existing PF states because state entries can otherwise preserve flows after a rule change. Emergency state flushing is deliberately disruptive to the client host.

## Diagnostics and acceptance

```sh
sudo '/Library/Application Support/SecureTransmission/runtime/node' \
  '/Library/Application Support/SecureTransmission/client/portable/bin/secure-transmission.mjs' \
  --config /private/etc/secure-transmission/client.json doctor
sudo pfctl -sr
sudo pfctl -a secure-transmission -sr
sudo pfctl -s info
scutil --dns
route -n get PROTECTED_APPLICATION_IP
sudo launchctl print system/com.hexmon.securetransmission.watch
```

Use packet captures from a separate switch/observer and verify boot, service/watchdog/helper death, PF removal/disable, established-flow removal, physical/utun adapter churn, sleep/resume, IPv6, direct application access, DNS/DoH/QUIC, certificate expiry/revocation, wrong gateway and native route mismatch. The protected resolver must appear on the exact tunnel interface; its appearance on a physical interface does not count. Retain OS/build, signed package/helper hashes, entitlement/provisioning evidence, actual IKE parameters, PF readback, resolver scope, revocation results and correlation IDs.

For decommissioning, revoke the device and its certificate in the control plane, disconnect while confirming backend denial, stop the launchd service and retain the deny anchor until the network/security owner authorizes release of containment. Inventory/remove the exact device key and certificate references in the System keychain under the site's retention policy. Do not remove shared host PF rules, public trust or other keychain identities casually.

For an upgrade, first disconnect, apply the deny baseline and stop the launchd watchdog through the approved maintenance procedure. Install the new authenticated package, verify its helper/package versions and hashes, preserve commissioned keys/configuration and monotonic policy state, then restart the watchdog and perform fresh user authentication/admission. The package does not silently restart an existing connection or reverse server migrations. A rollback must preserve the same key/trust/high-water constraints and pass the documented negative tests.

## Source verification available without native installation

```sh
node --test client/macos/test/platform.test.mjs
node --check client/macos/src/platform.mjs
bash -n client/macos/scripts/build-native.sh
bash -n client/macos/scripts/build-package.sh
```

The Node suite executes the real command-planning/orchestration boundary with injected native command results. It does not compile Swift, authenticate an Apple entitlement, exercise keychain/NEVPNManager or prove a live Mac packet path. Those checks remain mandatory tester steps.
