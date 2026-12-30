# Manager Production Envelope Trust Boundary Current Evidence

Date: 2026-07-26

Source commit: cff48ea96bf49639c079d4735184b88e2c35f0cc

Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

Manager production desired-state envelope issuance now fails closed unless the production profile also configures the desired-state signing and Manager-to-Agent transport trust boundaries:

- `HEXDNS_DESIRED_STATE_SIGNING_PRIVATE_KEY_FILE` is non-empty
- `HEXDNS_DESIRED_STATE_SIGNING_PUBLIC_KEY_FILE` is non-empty
- `HEXDNS_PKI_MODE=external-ca`
- `HEXDNS_PKI_CA_CERT_FILE` is non-empty
- `HEXDNS_PKI_CA_KEY_FILE` is non-empty
- `HEXDNS_PKI_DEV_AUTO_CREATE=false`
- `HEXDNS_DESIRED_STATE_MAX_AGE_SECONDS` is between 1 and 86400
- `HEXDNS_NODE_CERT_TTL_HOURS` is between 1 and 8760
- `HEXDNS_NODE_CERT_RENEW_BEFORE_HOURS` is between 1 and 8760 and shorter than the certificate TTL
- `HEXDNS_TLS_ENABLED=true`
- `HEXDNS_TLS_REQUIRE_CLIENT_CERT_FOR_AGENT=true`
- `HEXDNS_TLS_CERT_FILE` is non-empty
- `HEXDNS_TLS_KEY_FILE` is non-empty
- `HEXDNS_TLS_CLIENT_CA_FILE` is non-empty

This extends the existing production desired-state environment guard that already required signed envelopes, expiry enforcement, zone-delivery fences, and disabled development signing-key auto-creation. The signing and PKI packages still own key parsing, key-pair matching, CA validation, no-follow file loading, and custody validation; this guard prevents an incomplete production profile from reaching later startup wiring.

The on-prem VM1 production template now wires `HEXDNS_PKI_MODE=external-ca`, `HEXDNS_PKI_CA_CERT_FILE=/manager-pki/ca.crt`, `HEXDNS_PKI_CA_KEY_FILE=/manager-pki/ca.key`, and a read-only `${HEXDNS_MANAGER_PKI_DIR:-/etc/hexdns/manager-pki}:/manager-pki:ro` mount so the mandatory VM3 Agent certificate-renewal path has an explicit Manager-side issuing profile.

The on-prem `.env.example` and README now document `HEXDNS_MANAGER_PKI_DIR`, the Manager-side external CA file paths, and the rule that the CA key stays on VM1 while VM3 receives only node identity material and trust material.

## Reviewed Source Hashes

- `services/manager-api/internal/config/config.go`: `e19295d201acba9ca55d46ca44a5e108d550bb71f3f846988394c4246235517c`
- `services/manager-api/internal/config/network_readiness_test.go`: `fcf85ab9edaf107cbaba3bf9faf90bf6792bf01e25182ebbd85e4e0dc49787ed`
- `services/manager-api/internal/config/agent_delivery_test.go`: `5b7b321302785a6894ecf597f1965b037c5c7874daee4ec12702f3bee025bc85`
- `deploy/onprem/docker-compose.vm1-management.yml`: `1d3b30fc82622430188e38363e0388f7e447ac1e577251f1414648326fd5522c`
- `deploy/onprem/.env.example`: `9bc4937379b4219e16f38efb20dfb257a8db8e5e32d4b2231e23d6c75ef09f86`
- `deploy/onprem/README.md`: `276933a6ca957d23235465f696bb853473b2faaab0008f071a6f1e9b2dc645b6`

## Verification

- `docker run --rm -v /Users/anuragkumar/Desktop/hexdns/services/manager-api:/workspace -w /workspace golang:1.22-alpine go test ./internal/config -run 'TestProductionDesiredStateEnvironmentRequiresSignedExpiringFencedCustody|TestAgentClientCertificateRequirementNeedsTLSListener|TestLoadNetworkBindAndTLSSettings' -count=1 -v`
- `make test-manager`
- `make fmt-check`
- `make contract-check-strict`
- `make secret-scan`
- `git diff --check`

The focused config tests cover the accepted production profile and negative cases for disabled signing, disabled expiry, disabled fences, development signing-key auto-create, missing desired-state signing private key path, missing desired-state signing public key path, disabled PKI, dev-local CA PKI, PKI dev auto-create, missing PKI CA certificate, missing PKI CA key, disabled TLS, disabled Agent client-certificate enforcement, missing server certificate, missing server key, missing Agent client CA, malformed/zero/too-large desired-state maximum age, malformed/zero/too-large node certificate TTL, malformed/zero/too-large node certificate renew-before, and renew-before equal to TTL.

`make contract-check-strict` rendered all 11 Compose profiles and reported 366 non-strict runtime-hardening findings after the new read-only production PKI mount; the finding count is a warning baseline, not a strict failure.

## Limits

This is bounded source and local test evidence. It does not prove live production Manager-to-Agent mTLS reconnect behavior, external signing-key custody or rotation, CA rollover, independent UAT, release eligibility, or GA readiness.
