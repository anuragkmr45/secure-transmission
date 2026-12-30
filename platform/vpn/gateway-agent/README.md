# Secure Transmission strongSwan/IPsec gateway agent

This directory contains the Linux gateway-side authorization agent for the
production tunnel path: strongSwan IKEv2/IPsec, Linux XFRM, and the existing
Secure Transmission broker/firewall control flow.

OpenVPN is not the production tunnel. The old management parser remains only as
legacy compatibility and historical hardening evidence. Production
configuration must use the `strongSwan` block, VICI events, IKEv2 UDP `500` and
NAT-T UDP `4500`, and an XFRM-facing interface such as `stxfrm0`.

## Trust and protocol contract

- A client first obtains a one-use broker tunnel assertion after OIDC, device,
  posture, MFA, and grant checks. The assertion names exactly one registered
  `application_id`; redemption and the resulting firewall generation contain
  only that application's exact VIP, protocol, and port.
- The client submits that assertion to the gateway admission boundary over
  TLS 1.3 mTLS before IKE starts. A certificate generation has one canonical
  IKE identity: `st-<32-lowercase-device-uuid-hex>-<26-lowercase-base32-serial>`.
  That value is the certificate's exact subject CN and first DNS SAN. The
  hostname is a later DNS SAN and is never an admission correlation key.
- The pending admission is bound to the authenticated TLS certificate
  SHA-256 fingerprint, device ID, canonical IKE identity, tunnel instance ID,
  and nonce digest. The VICI event must present an allowed generation-specific
  identity; when strongSwan supplies the peer-certificate SHA-256 fingerprint,
  it must also match before the assertion can be consumed and redeemed.
- After VICI consumes the admission, the same mTLS client may claim one-use
  `POST /admission-evidence` proof. The Windows service rejects the connection
  unless this gateway evidence reports the exact commissioned bare IKE
  identity and certificate fingerprint. This closes the ambiguity left by
  native Windows RAS certificate-selection filters.
- The broker records `transport = strongswan-ikev2` plus IKE SA ID, Child SA
  ID, SPI values, XFRM interface metadata, negotiated proposal, security
  profile, and PQC evidence where applicable.
- A signed full firewall policy snapshot and authenticated firewall ACK are
  required before a session is ready. Any mismatch, stale admission, broker
  failure, revocation, or ACK failure terminates the IKE/Child SA and leaves
  traffic denied.
- An observed XFRM interface ID must match the commissioned interface before
  admission is consumed. SA termination explicitly selects the commissioned
  VICI socket with `swanctl --uri` and uses a fixed working directory and
  minimal environment so a custom socket cannot silently fall back to another
  daemon. See the [strongSwan termination options](https://docs.strongswan.org/docs/latest/swanctl/swanctlTerminate.html).
- Unmatched, expired, or replayed `child-updown` events are denied and the
  exact IKE SA is terminated without closing the VICI event stream. Denials
  are emitted as `strongswan_vici_child_up_denied` audit records. Only an
  established, bounded IKE correlation may carry later CHILD_SA rekeys; a
  rekey never performs a second broker redemption or creates a new firewall
  grant.
- The agent never receives raw private keys, PFX files, raw QRNG output,
  shared campus keys, passwords, OTP values, or long-lived user tokens.

Tunnel assertion tokens are bounded to 32 KiB and the admission JSON request
to 64 KiB. This accommodates a real 3309-byte ML-DSA-65 signature plus the
Ed25519 signature and nested base64url envelope. The historical 4 KiB V2 limit
could only pass short test signatures. Legacy compact JWT parsing retains its
4 KiB bound. Larger signed artifacts do not establish a post-quantum IKE
tunnel; transport negotiation and downgrade-rejection proof remain separate.

## Security profiles

The default production-compatible profile is classical IKEv2 certificate
authentication with a commissioned P-384 or X25519-class exchange where
supported, SHA-384-class PRF/integrity, ESP AES-256-GCM, PFS, and bounded IKE
and Child SA lifetimes.

The PQC profile is strict hybrid IKEv2 with RFC 9370 additional key exchange
using ML-KEM-768. It may be enabled only when the client proves negotiation and
downgrade rejection. A classical exchange must never be reported as PQC.
The VICI adapter does not treat a reported KEM as downgrade-rejection proof;
strict hybrid admission remains denied until a reviewed proof adapter supplies
that independent evidence. Classical profile IDs identify commissioned
configuration, while the nullable `negotiatedProposal` field records observed
algorithms. The profile ID alone is not proof of negotiated cryptography.

## HexDNS/HexShield boundary

HexDNS/HexShield are trust lifecycle authorities. They provide signed public
trust bundles, public key/cert fingerprints, certificate status, issuer
generations, revocation state, QRNG entropy package metadata, and rotation
events/snapshots. Private keys remain local to the component that uses them;
clients renew with CSRs, and QRNG packages are recipient-bound one-use inputs
to local DRBG/key generation.

Rotation is monotonic: current/next/retired generations overlap, stale or
lower-generation events are rejected, trust material reload triggers reauth or
rekey where needed, and certificate revocation terminates affected SAs through
the existing revocation and policy path.

## Install

Prerequisites are Node.js 22 or newer, strongSwan with VICI enabled, Linux XFRM
and nftables support, the firewall reconciler installed with a deny-all
baseline, and broker/firewall trust material provisioned as protected systemd
credentials.

1. Create the static account/group `st-gateway-agent` and the groups
   `strongswan` and `st-firewall-ack`.
2. Install this directory read-only at
   `/opt/secure-transmission/gateway-agent`.
3. Copy `config.example.json` to
   `/etc/secure-transmission/gateway-agent.json`.
4. Set `strongSwan.viciSocketPath`, `strongSwan.viciSocketOwnerUid`,
   `strongSwan.xfrmInterfaceName`, `strongSwan.xfrmInterfaceId`, and the
   commissioned classical/PQC profile IDs. Set
   `strongSwan.networkAdmission.serverIdentity` to the exact gateway DNS name
   or IPv4 address used by clients; it must appear as an exact SAN in the
   admission listener certificate. Wildcards and CN fallback are rejected.
5. Install the shipped systemd units/drop-ins. The acyclic start order is
   `secure-transmission-firewall` -> `strongswan` ->
   `secure-transmission-gateway-agent`; `Requires`/`BindsTo` retain fail-closed
   stop and failure coupling.
6. Verify endpoint discovery exposes IKEv2 UDP `500` and NAT-T UDP `4500`, not
   OpenVPN UDP `1194`.

The shipped `secure-transmission-gateway-agent.service` loads these three
admission credentials in addition to its broker credentials:

| systemd credential | root-owned source | runtime path used by configuration |
| --- | --- | --- |
| `admission-server-cert.pem` | `/etc/secure-transmission/pki/admission/vpn-gw-01.pem` | `/run/credentials/secure-transmission-gateway-agent.service/admission-server-cert.pem` |
| `admission-server-key.pem` | `/etc/secure-transmission/pki/admission/private/vpn-gw-01.key` | `/run/credentials/secure-transmission-gateway-agent.service/admission-server-key.pem` |
| `admission-client-ca.pem` | `/etc/secure-transmission/pki/device-client-ca.pem` | `/run/credentials/secure-transmission-gateway-agent.service/admission-client-ca.pem` |

Use a unique admission server leaf per gateway. It must be current, `CA:false`,
have subject exactly `CN=<gatewayId>`, EKU exactly `serverAuth`, an exact DNS/IP
SAN matching `serverIdentity`, and URI SAN
`urn:secure-transmission:gateway:<gatewayId>`. Its private key must match. The
client-CA file must contain exactly one current CA certificate. Keep source
directories root-owned (`0755`, private-key directory `0700`), certificates and
the CA `0644` or stricter, and the private key `0600`.

## Validation

Run:

```powershell
npm --prefix gateway-agent test
```

The focused strongSwan tests cover one-use admission and evidence consumption,
duplicate-hostname and racing-certificate rejection, exact certificate
generation correlation, admission credential profiles, VICI event mapping,
strongSwan transport evidence, strict hybrid-PQC evidence rejection, targeted
SA termination through `swanctl --terminate`, unadmitted-event DoS resilience,
and established CHILD_SA rekey correlation.
