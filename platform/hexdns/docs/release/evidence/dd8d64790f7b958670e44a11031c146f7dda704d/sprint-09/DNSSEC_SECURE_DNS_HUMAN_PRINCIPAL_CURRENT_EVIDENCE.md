# DNSSEC Secure DNS Human Principal Current Evidence

Commit under test: current worktree after `cca47dd7`.

## Scope

This is an HDNS-M4 security-lifecycle increment for DNSSEC and secure-DNS administration mutations. It hardens DNSSEC enable/disable and secure-DNS policy/listener creation against machine-principal execution.

This evidence does not change DNSSEC plan/validate, secure-DNS status/list/validate, ACME DNS-01, HexShield, or Agent node-auth lanes. Those remain separate planning, validation, evidence, or automation surfaces.

## Implemented Behavior

- `POST /api/v1/zones/{id}/dnssec/enable` still requires `dns:apply`, and now also requires a human user principal before provider mutation attempts, provider calls, DNSSEC projection persistence, or route-handler audit append.
- `POST /api/v1/zones/{id}/dnssec/disable` still requires `dns:apply`, and now also requires a human user principal before provider mutation attempts, provider calls, DNSSEC projection persistence, or route-handler audit append.
- `POST /api/v1/secure-dns/policies` still requires `dns:apply`, and now also requires a human user principal before secure-DNS policy storage.
- `POST /api/v1/secure-dns/listeners` still requires `dns:apply`, and now also requires a human user principal before secure-DNS listener storage.
- Scoped API tokens receive generic, non-cacheable `403 FORBIDDEN` responses and audited `authz.human_principal_required` denials before those route handlers run.

## Verification

Dockerized focused Go tests:

```sh
docker run --rm -v "$PWD":/work -w /work/services/manager-api golang:1.22-alpine sh -c 'gofmt -w internal/api/server.go internal/api/dnssec_test.go internal/api/secure_dns_test.go && go test ./internal/api -run "Test(DNSSECProviderMutationsRejectMachinePrincipalBeforeProviderOrStatusMutation|DNSSECProviderMutationFailsClosedWhenAgentDeliveryFenceIsRequired|DNSSECNoBodyActionsRejectUnexpectedBodyBeforeProviderOrStatusMutation|DNSSECNoBodyActionsRejectUnsupportedQueryBeforeProviderOrStatusMutation|DNSSECValidateStoresUnsupportedProviderStatus|SecureDNSAdministrationMutationsRejectMachinePrincipalBeforeStorage|SecureDNSStatusDisabledByDefault|SecureDNSPolicyRejectsDuplicateJSONBeforeStorage|SecureDNSListenerRejectsDuplicateJSONBeforePathStorage|SecureDNSMutationsRejectUnsupportedQueryBeforeMutation|SecureDNSEnabledListenerBlockedByDefault|SecureDNSDoQValidationIsUnsupportedAndRedacted|SecureDNSRejectsPrivateKeyMaterialInPathFields)" -count=1'
```

Result: pass.

## Remaining Gaps

- DNSSEC plan/validate and secure-DNS validation/status lanes remain separate planning/evidence surfaces.
- ACME DNS-01, HexShield, and Agent node-auth automation lanes are unchanged.
- No production DNSSEC rollover, secure-DNS certificate lifecycle, trusted-time, secret/certificate lifecycle, audit anchoring, compliance retention, or operator UAT acceptance.
