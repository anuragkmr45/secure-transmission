# Secure Transmission Linux acceptance client

This directory provides the Linux native endpoint adapter used by the sibling
`client/portable` broker/OIDC/enrollment client. It executes real strongSwan,
XFRM, nftables and systemd-resolved operations on an explicitly commissioned
Linux endpoint. The Node tests use injected native runners and do not change
the review PC's network or install packages.

The implemented target is a **systemd-based Linux endpoint with IPv4 IKEv2**.
All non-loopback IPv6 is denied. This is an acceptance release: production
mode is deliberately rejected until the hardware-key/attestation integration,
publisher policy and native target matrix are commissioned. The acceptance
enrollment path generates an RSA key locally, sends a CSR, and stores the
issued certificate beside that root-protected key. It does not distribute PFX
files or claim that a software key is TPM-attested.

## Native behavior

- `protect(plan)` atomically installs a dedicated default-drop nftables table
  with no application or protected-DNS grants. It accepts a pre-enrollment plan
  without certificate material.
- `connect(plan)` validates the issued certificate/key/fingerprint and its
  generation-specific IKE identity, checks root-owned VICI access, creates or
  verifies its XFRM interface, loads a narrowly scoped strongSwan configuration,
  initiates IKEv2 and verifies the observed peer and approved classical crypto.
  It then routes exact application/DNS addresses through XFRM and configures
  protected DNS. With the portable client's `deferApplicationAccess` plan,
  application/DNS sets remain empty while the gateway admission evidence is
  checked; only the subsequent short-lease refresh activates exact tuples.
- `refresh(plan)` requires an unchanged admitted device/gateway/key/application
  scope and current native tunnel/firewall/DNS evidence. It extends only the
  lease and cannot silently switch gateway or add applications.
- Grants are nftables timed-set entries. Kernel expiry removes access even
  when Node crashes. Every application packet still matches a live exact
  tuple; there is no general established-flow shortcut around expiry.
- `status(plan)` checks the current drop chains and a protected hash of the
  actual kernel ruleset, verifies XFRM type/ID and IKE identity/proposal, and
  reads the resolver's actual link configuration. Dynamic handles and remaining
  timeout values are excluded from the ruleset hash; altered rules are detected.
- `disconnect(plan)` replaces application grants with default-drop protection
  before terminating its exact IKE connection. It reverts only its own DNS link
  and removes only routes on its dedicated interface with protocol ID 186.
  Other nftables tables are retained. A dedicated strongSwan daemon is required;
  foreign connections/SAs are rejected before its reconciling loaders run.

The portable client must obtain broker/gateway admission, validate the matching
admission evidence, report posture and keep the foreground session alive.
Running the native adapter alone is not a substitute for broker authorization.
Complete signed assertion tokens are bounded to 32 KiB and admission JSON to
64 KiB, including real ML-DSA-65 signature sizes. The classical IKEv2 transport
is independent of the artifact-signing profile.

## Endpoint prerequisites

The [distribution commissioning matrix](DISTRIBUTION-SUPPORT.md) covers the
prepared Ubuntu, Debian, Mint, Fedora, RHEL/Rocky/Alma, openSUSE and Arch profiles,
their exact resolver/firewall prerequisites and remaining image tests. These
profiles require explicit preparation; stock defaults are not assumed compatible.

Provision these through the site's approved offline package process:

| Requirement | Commissioned layout |
| --- | --- |
| Node.js | Version 22 or newer, `/usr/bin/node`; test the exact release runtime. |
| strongSwan | VICI, X.509, RSA/SHA-384/P-384, AES-GCM, kernel-netlink and socket plugins; `/usr/sbin/swanctl`. |
| Kernel and iproute2 | Linux XFRM interface support, `/usr/sbin/ip`; dedicated `stxfrm0`, local XFRM ID 4242 by default. |
| nftables | `/usr/sbin/nft`, inet hooks, concatenated sets and per-element timeouts. |
| systemd-resolved | `/usr/bin/resolvectl`, the resolver active and normal system lookups using its stub. |
| OpenSSL | OpenSSL 3 `/usr/bin/openssl` for acceptance RSA/CSR generation. |
| Management | Root console, GNU coreutils, systemd, protected package/configuration storage. |

Executable locations are intentional. This installer does not discover a
mutable PATH alternative for privileged operations. Adapt and revalidate the
reviewed release if a chosen distribution uses another layout. No distribution
version, kernel, hardware or image is declared accepted merely because these
commands exist.

Commission the real numeric desktop UID (`id -u tester`) and resolver UID
(`id -u systemd-resolve`, or the actual resolved service account). They are
required plan inputs; the example's 1000/193 are placeholders for the isolated
example topology, not defaults the adapter guesses. Open the login URL printed
by the portable client in that desktop user's ordinary browser.

Provide a unique gateway endpoint and matching IKE identity, current CA/CRL
trust, internal IdP/MFA, enrollment and broker HTTPS endpoints, exact control
IPv4/port tuples, and any pre-tunnel DNS resolver addresses. The root Node
transport uses the portable configuration's pinned hostname-to-IP mappings.
Bootstrap DNS permissions are withdrawn when protected DNS is activated.

strongSwan must use a dedicated daemon and root-owned VICI socket such as
`/run/charon/charon.vici`, not group/world writable. Its configured CA
revocation publication must remain reachable through commissioned control
permits. Strict revocation will reject a peer if the required CRL/OCSP evidence
is unavailable. Disable unreviewed automatic XFRM route installation or
commission its interaction with the adapter's exact routes before acceptance.
The adapter stages its key, leaf and each issuer certificate in the directory
layout that `swanctl --load-creds` actually scans, relative to its generated
configuration. The validated intermediate chain is therefore available to IKE.

## Install from authenticated offline media

Authenticate the complete release archive/manifest before executing its code.
Install on the intended isolated test endpoint from its console. Activating
default-drop protection may disconnect unlisted management traffic.

1. Complete the portable `client.json` example in `client/portable` using the
   customer test environment. Make it root-owned mode 0600.
2. Derive the matching boot baseline from that completed portable configuration.
   From the root console with private output permissions:

   ```sh
   umask 077
   /usr/bin/node client/linux/bin/validate-install.mjs /secure/client.json \
     > /secure/linux-bootstrap.json
   ```

   Alternatively complete `linux-bootstrap.example.json` manually. The installer
   rejects different device/gateway/DNS/control/interface/native identity values,
   application permissions in the boot plan, unpinned HTTPS dependencies and a
   noncanonical state directory before making target changes. Keep both files
   root-owned mode 0600. The baseline contains public configuration, not keys.
3. Check the intended Linux endpoint before installation:

   ```sh
   sudo /usr/bin/node client/linux/bin/preflight.mjs \
     /secure/client.json /secure/linux-bootstrap.json
   ```

   Resolve every reported blocker through the approved image process. The
   collector reads service/file/native evidence and runs `nft --check`; it
   commits no network changes. It verifies actual resolved UID/stub, strict
   tunnel ownership exclusions, dedicated VICI, kernel/nft capabilities and
   firewall coexistence. It also rejects untrusted installation ancestors or
   existing controlled configuration/state/unit destinations.
4. From the authenticated repository/package root, run:

   ```sh
   sudo bash client/linux/install.sh \
     --source-root "$PWD" \
     --bootstrap-plan /secure/linux-bootstrap.json \
     --config /secure/client.json
   ```

The installer consumes already installed dependencies. It copies the Linux and
portable client sources plus shared modules to `/opt/secure-transmission-client`,
then installs:

```text
/etc/secure-transmission/client.json
/etc/secure-transmission/linux-bootstrap.json
/var/lib/secure-transmission/client/       root-owned mode 0700
secure-transmission-client-baseline.service
secure-transmission-client.service
```

The baseline is a oneshot service ordered before `network-pre.target`, ordinary
network startup and strongSwan. The monitor runs the portable CLI's `watch`
verb; it does not authenticate a user automatically. It depends on the baseline
and systemd-resolved. Preflight selects one reviewed network and IKE service.
The installer adds `Requires` plus `After` baseline drop-ins to those exact units,
so baseline failure blocks their ordinary startup; it does not disable them.
Reboot and deliberate baseline-failure containment still require packet evidence.

The installer refuses an existing target directory, missing dependencies,
unprotected config and non-regular source entries. Use the approved versioned
update/rollback process rather than copying files over a live installation.
After an interrupted installation, retain its deny baseline while inspecting
the service journal and package hashes; do not clear the firewall to retry.

## Register enroll and connect

Use the device/app/policy registration procedure in the comprehensive tester
guide. The administrator must register the Linux device, associate its owner,
assign an approved application, and issue its one-use bootstrap authorization.
Only an explicitly configured acceptance CA profile may issue an unattested
software-key certificate for this lane.

The portable CLI path is:

```sh
CLIENT=/opt/secure-transmission-client/client/portable/bin/secure-transmission.mjs
CONFIG=/etc/secure-transmission/client.json
sudo /usr/bin/node "$CLIENT" --config "$CONFIG" doctor
sudo /usr/bin/node "$CLIENT" --config "$CONFIG" enroll --bootstrap-file /secure/device-bootstrap.txt
sudo /usr/bin/node "$CLIENT" --config "$CONFIG" catalog
sudo /usr/bin/node "$CLIENT" --config "$CONFIG" connect --application-id APPLICATION_UUID
```

Keep `connect` in the foreground so its broker/lease and native monitoring can
run. Open its printed sign-in URL in the commissioned user's browser for the
internal IdP. Use a separate
console for:

```sh
sudo /usr/bin/node "$CLIENT" --config "$CONFIG" status
sudo /usr/bin/node "$CLIENT" --config "$CONFIG" disconnect
sudo /usr/bin/node "$CLIENT" --config "$CONFIG" renew
sudo /usr/bin/node "$CLIENT" --config "$CONFIG" revoke --reason acceptance-test
```

Enrollment returns a public CSR and a reference to a freshly generated local
private key. Renewal creates a fresh local key rather than reusing the active
credential. Credentials remain in protected enrollment subdirectories under
the state directory. Treat bootstrap input as a secret; never place it in a
command argument or evidence report.

## Diagnostics and required target tests

Capture these within the controlled lab; redact identifiers before export:

```sh
sudo systemctl status secure-transmission-client-baseline secure-transmission-client
sudo journalctl -u secure-transmission-client -u secure-transmission-client-baseline
sudo nft -j list table inet secure_transmission_client
sudo ip -j -d link show dev stxfrm0
sudo ip -j xfrm state
sudo ip -j xfrm policy
sudo ip route show dev stxfrm0 proto 186
sudo swanctl --list-sas --ike secure-transmission-client --uri unix:///run/charon/charon.vici
resolvectl dns stxfrm0
resolvectl domain stxfrm0
```

Test access from the commissioned desktop UID and denial from another UID,
wrong applications/ports, direct backend/VIP routes, IPv6, external DNS, DoH,
DoT and QUIC unless explicitly permitted. Kill the foreground client and
observe that application/DNS grants expire in the kernel; include established
flows. Exercise expired leases, signer/CRL rollover, broker/IdP/database failure,
gateway loss, SA rekey, interface replacement, route tampering, resolver loss,
power loss, reboot and interrupted install/renewal/recovery.

This adapter enforces the commissioned Unix user and exact network tuples.
It does not establish executable-level isolation equivalent to Windows WFP
application identity. Cgroup/executable attribution and its lifecycle require
an additional reviewed native enforcement design if required by the customer
threat model. Root/kernel compromise is outside a claim this userspace client
can establish on its own. Early-initramfs networking and gaps before systemd's
network ordering require separate target review and packet evidence.

Production promotion remains blocked until Linux hardware key/attestation,
supported-OS matrix, startup/failure containment, publisher/offline update
policy and end-to-end gateway/network acceptance are completed. Do not turn
off attestation requirements to pass that gate.

## Verify source without changing networking

From a machine with existing Node.js:

```sh
node --check client/linux/src/platform.mjs
node --test client/linux/test/*.test.mjs
```

These tests compile policies and inject command/filesystem fixtures. They do
not invoke nftables, IKEv2, installation, network changes or package downloads.

Native command semantics follow the official
[strongSwan swanctl configuration](https://docs.strongswan.org/docs/latest/swanctl/swanctlConf.html),
[XFRM interface guidance](https://docs.strongswan.org/docs/5.9/features/routeBasedVpn.html),
[SA inspection](https://docs.strongswan.org/docs/latest/swanctl/swanctlListSas.html)
and [systemd resolver commands](https://man7.org/linux/man-pages/man1/resolvectl.1.html).
