# Certificate lifecycle boundaries

This runbook separates the three certificate families used around HexDNS. A DNS
record such as `api.example.com A 10.20.30.40` only makes the application
name resolvable; it does not issue, install, or rotate the certificate used by
the application.

## Ownership at a glance

| Certificate | Owner of key and lifecycle | HexDNS responsibility | Rotation entry point |
| --- | --- | --- | --- |
| Application/workload HTTPS certificate for `api.example.com` | Approved site PKI, SecureCommKit, or HexShield trust plane | Publish and remove the temporary `_acme-challenge` TXT proof through the Manager DNS-01 API; retain metadata and audit the request | SecureCommKit/HexShield or the approved site-PKI workflow |
| HexDNS Agent identity certificate | HexDNS Manager + enrolled Agent, subject to the site PKI policy | Bind the CSR to the enrolled node, validate the returned chain and usage, and let the opt-in Agent renewal loop stage and activate the new identity | `POST /api/v1/agent/certificates/renew`, followed by Agent reconnect/activation |
| Manager, console, and DNS-transport certificates | Approved site CA/custody plane | Load validated files and perform the supported process reload; keep the previous valid bundle when reload validation fails | Site-PKI/SecureCommKit issuance plus the Manager/BFF/transport reload procedure |

The first row is the answer for a certificate assigned to an application using
HexDNS for DNS: rotation is performed by HexShield/SecureCommKit (or the
approved site PKI), not by a DNS A/AAAA record change in HexDNS. HexDNS is a
DNS-01 proof service for that workflow, not the certificate authority and not a
private-key store.

## Application certificate rotation (SecureCommKit/HexShield)

Use this sequence for an application certificate whose DNS name is served by
HexDNS:

1. SecureCommKit/HexShield generates or retrieves the application key and
   creates the certificate order. The private key stays in that trust plane or
   on the application; it must never be sent to HexDNS.
2. The controller calls `GET /api/v1/integrations/acme-dns01/capabilities`,
   then `POST .../present` with a zone-scoped `dns01:*` credential (normally
   HTTPS or mTLS). The request creates only the temporary TXT value below
   `_acme-challenge`.
3. The controller calls `POST .../check`. Production policy should configure
   an independent authoritative server and set
   `HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE=true`; provider-export-only checks
   are not proof of public serving state.
4. The CA validates the DNS-01 proof and issues the replacement certificate.
   SecureCommKit/HexShield installs it at the application ingress or trust
   endpoint and performs that service's reload/overlap check.
5. The controller calls `POST .../cleanup` with the exact challenge value.
   Cleanup disables only the matching automation-owned TXT value and preserves
   sibling TXT values.
6. Verify the application endpoint with its normal TLS client, confirm the new
   certificate's SAN/issuer/expiry, and retain the old certificate only for the
   approved overlap window before revoking/removing it in the trust plane.

HexDNS does not receive the resulting certificate or private key, does not
install it on the application, and does not revoke it. If issuance or renewal
fails, diagnose the Manager API contract, DNS-01 visibility, CA, or
SecureCommKit/HexShield installation boundary rather than editing PowerDNS or
the HexDNS PostgreSQL database directly.

## Agent identity certificate rotation

This is a different lifecycle from an application certificate. It is disabled
by default and must be explicitly enabled after node enrollment:

```text
HEXDNS_AGENT_CERTIFICATE_RENEWAL_ENABLED=true
HEXDNS_AGENT_CERTIFICATE_KEY_ROTATION_ENABLED=true   # required for production
```

The Agent checks its local identity immediately and at the configured interval,
requests renewal only inside the renewal window, validates the returned
certificate/key/CA, stages a generation under
`certs/node-identity-generations/`, and atomically switches
`certs/node-identity.current`. In HTTPS/mTLS mode it probes the Manager with
the new identity and restores the prior identity if reconnect fails. A human
with `nodes:write` can retire a retained previous fingerprint through
`POST /api/v1/nodes/{id}/certificates/revoke`; that operation does not issue a
replacement certificate and never revokes the active fingerprint.

Live production reconnect, revocation/cleanup policy, CA rollover, trusted-time
operations, and production key custody are not qualified by this repository.

## Manager/BFF/transport certificate replacement

Manager, console, and DNS-transport certificates are externally issued files.
The reviewed BFF supports validated outbound CA/client-certificate/key
replacement on `SIGHUP`; it swaps the complete bundle only after validation and
keeps the previous valid bundle when validation fails. This is transport reload
support, not a CA or workload issuance service. Use an atomic file replacement,
verify ownership/mode and certificate purpose before signalling the process,
then test a new HTTPS/mTLS request on every replica. CA rollover and production
rolling acceptance remain separate operational gates.

## Evidence and non-goals

**Verified from code and active configuration**

- `services/manager-api/internal/api/secure_dns.go` identifies the workload
  certificate owner as approved site PKI or SecureCommKit/HexShield and limits
  HexDNS to certificate metadata and temporary DNS-01 proof.
- `services/manager-api/internal/api/acme_dns01.go` implements the capabilities,
  present, check, cleanup, and stale-cleanup contract with narrow TXT scope.
- `services/agent/cmd/hexdns-agent/certificate_renewal.go` and
  `services/agent/internal/config/config.go` implement the opt-in Agent
  identity renewal boundary.
- `hexdns-console/server/bff-session.mjs` issues only an opaque
  HttpOnly/Secure/SameSite cookie to the browser; Manager/Keycloak tokens stay
  in the server-side session store.

**Documented but not production-qualified**

- SecureCommKit/HexShield certificate issuance and application installation
  require the external trust-plane runtime and an approved CA.
- Production CA rollover, revocation, multi-replica rolling reload, and
  independent end-to-end certificate acceptance remain open gates.

Do not treat a successful DNS record update, a Manager metadata row, a mock
Secure DNS screen, or a local test certificate as proof that an application
certificate was rotated.
