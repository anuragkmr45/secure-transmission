# Production GA Delta After HexDNS Compatibility

HexDNS-side readiness is now unblocked for HexShield adapter development. Remaining HexShield GA work is inside the HexShield product.

## New GA prerequisite

Before GA, HexShield must pass an end-to-end test using the verified HexDNS Manager API DNS-01 contract.

## GA gate additions

| Gate | Requirement |
|---|---|
| DNS adapter | HexDNS adapter passes contract tests and live lab tests. |
| DNS permissions | HexShield requires only `dns01:*` and zone scopes, not `records:write`. |
| Audit | HexShield collects HexDNS audit evidence with `challenge_fqdn`. |
| Redaction | No raw TXT values or tokens in HexShield logs. |
| Production transport | HexDNS Manager API URL must be HTTPS/mTLS in prod profile. |
| E2E cert issue | step-ca + HexDNS DNS-01 issue/check/cleanup passes. |
| Offline readiness | all required binaries/images/docs are included in air-gap bundle. |

## S17D network readiness levels

| Level | Counts as | Does not count as |
|---|---|---|
| L0 localhost | developer smoke | production network readiness |
| L1 lab non-local | lab network proof only | production or whole-airgap readiness |
| L2 airgap network | non-loopback airgap network proof | HTTPS/mTLS production secure proof |
| L3 production secure | HTTPS or mTLS internal FQDN proof | full certificate E2E |
| L4 full E2E | HexShield + HexDNS + step-ca issuance proof | QA signoff by itself |

`127.0.0.1` never proves production network readiness. `host.docker.internal`
can only be L1 lab non-local evidence. L4 remains blocked while step-ca is
missing.

Current S17D evidence has reached L3 secure network proof: HexShield reached
HexDNS Manager API over HTTPS/mTLS using the handoff trust bundle and client
certificate/key, and TLS hostname verification covered
`hexdns-manager.lab.internal`. Direct Manager API and adapter DNS-01
capabilities, present, check, and cleanup passed with equivalent non-secret
payload fields. The slice is still not GA-complete because step-ca certificate
issuance is missing.
