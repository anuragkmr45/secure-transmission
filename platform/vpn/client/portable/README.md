# Secure Transmission macOS and Linux client

This client implements a shared command-line enrollment, browser OIDC/PKCE,
certificate-bound posture/catalog/broker flow, signed assertion verification,
gateway admission and foreground IKEv2 lifecycle. It uses the real
[Linux adapter](../linux/README.md) or [macOS adapter](../macos/README.md).
The existing Windows service/UI remains a separate implementation.

**This is an isolated functional acceptance release.** The native adapters and
protocol logic have fixture tests; macOS source must be built and signed on a
Mac, and both platforms require actual target execution. Production mode is
denied while platform hardware-key/attestation, boot containment, application
identity and signed-release acceptance remain incomplete. A failed production
gate is a blocker, never a reason to change the configuration to acceptance on
a customer production endpoint.

## Architecture and security behavior

The dependency-free Node control client validates an administrator-protected
configuration. The Linux service uses strongSwan/XFRM, nftables and
systemd-resolved. The macOS service uses a signed Swift helper for Security
keychain, URLSession mTLS and NetworkExtension IKEv2, together with a dedicated
commissioned PF anchor. The adapters install default-deny containment before
enrollment/login, negotiate the exact gateway and certificate, keep application
permits closed until gateway admission evidence matches the attempt, then
activate bounded application/DNS permissions. A foreground monitor checks
local enforcement and the current authenticated catalog; failure closes access.

Login prints a URL for the tester to open in the ordinary user's browser on the
same machine. The privileged process never launches a browser or collects a
password/TOTP. A fixed localhost callback receives the PKCE authorization code.
Only explicit matching `auth_time`, current MFA, issuer/audience/nonce and
signature-validated tokens reach the broker session exchange. User tokens,
session cookies, CSRF values and assertions stay in process memory.

Linux acceptance keys are generated locally in root-protected storage. macOS
acceptance keys are created in the System keychain. They are not distributed
in a PFX, and neither acceptance path claims remote hardware attestation.
The current macOS root daemon cannot substitute System-keychain storage for a
Secure Enclave/user-key-agent design. Actual CA/RA verdict integration and
hardware lifecycle require their own implementation and acceptance.

The first endpoint profile is IPv4 classical IKEv2; non-loopback IPv6 is denied.
Linux has exact UID/traffic-tuple enforcement rather than commissioned
per-executable cgroup identity. macOS PF likewise does not establish
per-executable identity or a zero-gap Always-On guarantee. The native target
tests must measure service/boot/filter-loss behavior. Strict PQ transport is
not implemented by these adapters.

## Configure the endpoint

Start with [client.example.json](config/client.example.json). Its IDs, hashes,
documentation addresses, UIDs and origins are examples, not accepted site values.
Copy the file outside the source/release tree, replace every site field, and
protect it with root ownership and mode 0600. Its parent directories and trust
files must be root/trusted-owned without untrusted write access or symlinks.

Commission the real registered device UUID/hostname and installation binding
digest, site TLS CA, separate device-issuing CA, IdP public client/audiences/
callbacks, MFA claim contract, assertion signer public key, all fixed gateway
endpoints, exact bootstrap/control permits, protected resolver/domains and OS
interface. On Linux set actual desktop/resolver UIDs; do not copy example UIDs
without checking them. Pin internal TLS names to commissioned IPv4 addresses
with `tlsHosts` or provide the approved internal name-resolution path.

For macOS use [the canonical-path example](config/client.macos.example.json).
Set `platform: "macos"`, remove Linux `native` settings, use `tunnelInterface:
"auto"` to discover and verify the native `utunN` for each fresh attempt (or
commission an exact interface pin), and add `nativeHelperPath` pointing to the signed helper in
its installed app bundle. Use `/private/etc/secure-transmission` for config/trust
and `/private/var/db/secure-transmission/client` for state because the common
protected-path checks reject `/etc` and `/var` symlink aliases on macOS.
Set `appleTeamIdentifier` to the approved Apple
publisher. The native installer/runbook explains PF root-anchor ordering,
launchd, signing/entitlement and first-use VPN authorization requirements.
Remove `tlsHosts` on macOS: URLSession uses the commissioned OS resolver or
hosts file. Bootstrap DNS permits must cover that resolver before connection;
the protected resolver must resolve continuing control traffic afterward.

`assertionTrust.mode: "migration"` explicitly accepts Ed25519 v1 assertions
for the scoped classical acceptance profile. `"ga"` requires SignedEnvelopeV2,
both pinned Ed25519/ML-DSA-65 signer keys and a Node runtime with ML-DSA-65
verification support. Configure `mlDsa65KeyId` and `mlDsa65PublicKeyPath` in that
mode. Runtime algorithm absence fails closed; it never downgrades to v1.

## Build and source checks

The Node code has no external runtime dependencies and requires no npm install:

```sh
node --test client/portable/test/*.test.mjs
node --test client/linux/test/*.test.mjs
node --test client/macos/test/*.test.mjs
```

Build/sign the macOS native helper/package on the approved Apple build machine
using its platform guide. Provision approved Node/strongSwan/nftables/resolver
packages on the isolated Linux target through the offline package process.
Preserve `client/{portable,linux,macos}` and `shared/` relative paths in the
signed package. The review PC needs no additional installation.

## Enrollment and use

The complete customer-simulation sequence and expected results are in the
[tester runbook](../../deploy/testing/CUSTOMER-SIMULATION-RUNBOOK.md). After the
server-side device is registered and the native baseline/monitor are installed,
use the installed CLI as root on the test endpoint:

```sh
sudo node /opt/secure-transmission-client/client/portable/bin/secure-transmission.mjs \
  --config /etc/secure-transmission/client.json doctor
sudo node /opt/secure-transmission-client/client/portable/bin/secure-transmission.mjs \
  --config /etc/secure-transmission/client.json prepare-enrollment
sudo node /opt/secure-transmission-client/client/portable/bin/secure-transmission.mjs \
  --config /etc/secure-transmission/client.json enroll --bootstrap-file /secure/device.bootstrap
sudo node /opt/secure-transmission-client/client/portable/bin/secure-transmission.mjs \
  --config /etc/secure-transmission/client.json catalog
sudo node /opt/secure-transmission-client/client/portable/bin/secure-transmission.mjs \
  --config /etc/secure-transmission/client.json connect --application-id REGISTERED_APPLICATION_UUID
```

On macOS use the native package's installed application-support path, as
documented in the platform guide. `connect` stays in the foreground and monitors
its user session and permissions. Use Ctrl+C or the separate `disconnect`
command to close access. Recovery chooses another currently healthy commissioned
gateway with a fresh nonce/assertion and exact admission proof; token or policy
failure ends the session. `watch` is the boot monitor, not an unattended login.

`prepare-enrollment` writes a pending CSR/key reference and prints public CSR
metadata. If testing the actual RA, send that CSR through its approved workflow
and supply the returned, genuinely verified verdict via `--attestation-file`
to `enroll` or `renew`. Never manufacture an approving verdict to make a test
pass. With no production verifier and an explicitly allowed disposable server
CA lane, functional acceptance may enroll with null attestation.

The server operator issues the short-lived, one-use bootstrap into a protected
delivery file using the audited `dist/cli/device-bootstrap.js` command. The
bootstrap file is an enrollment bearer credential; deliver it directly through
the approved secret channel and remove it when consumed. No bearer is printed
by that server command.

Run `renew` for a new locally generated CSR/key and authenticated renewal, and
`revoke --reason CODE` to close the tunnel and revoke the current credential.
Retain old keys only through the authorized recovery/retention procedure.
The client caches validated public issued bytes before native installation and
retries exact local activation without a second enrollment POST. If transport
is lost before the issued response is received, preserve the pending request
and recover through the CA/registration operator rather than replaying bootstrap
or replacing keys. A second `prepare-enrollment` cannot overwrite a pending CSR.

## Failure and evidence handling

State and credential references are in the protected `stateDirectory`. Linux
kernel timed sets withdraw permits even if Node dies; macOS uses the root
launchd monitor plus boot deny policy, with native zero-gap proof outstanding.
Status/readiness cannot establish a zero-leak property without packet captures.
The monitor retains containment after disconnect and never flushes unrelated
host firewall tables. `recover` closes access and removes only a recorded,
verified-dead session owner under a separate recovery lock. It refuses live or
unverifiable owners. A crash during recovery or a bare lock without its owner
record requires the operator's console recovery procedure; do not delete a
live owner's lock. Revoked credentials stay locally marked revoked after restart.

Keep captures, identities, diagnostic output and test results in the approved
external evidence store. CLI errors print bounded stable codes and safe messages,
not raw native stderr, tokens or HTTP response bodies. Installing a package or
passing fixture tests does not close the customer acceptance dossier.
