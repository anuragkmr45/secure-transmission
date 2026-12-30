# Direct DNS Apply Human Principal Current Evidence

Commit under test: current worktree after `f68f2b47`.

## Scope

This is an HDNS-M4 security-lifecycle increment for the direct DNS provider apply route. It hardens the broad compatibility mutation path against machine-principal execution while leaving scoped ACME DNS-01 and HexShield application-record automation lanes unchanged.

This evidence does not prove production Agent-only cutover, production PowerDNS/PostgreSQL behavior, independent authoritative observation, or operator UAT.

## Implemented Behavior

- `POST /api/v1/dns/apply` still requires `dns:apply`, an idempotency key, and `HEXDNS_ALLOW_DIRECT_DNS_APPLY=true`.
- The route now also requires a human user principal before the handler runs.
- API tokens with `dns:apply` receive generic `403 FORBIDDEN` responses and redacted `authz.human_principal_required` denial audits.
- Machine-principal direct DNS apply requests are denied before direct-apply validation, provider planning, provider mutation, or DNS engine audit side effects.
- Narrow automation lanes remain separate: ACME DNS-01 and HexShield application-record routes keep their dedicated scopes and policy checks.

## Verification

Dockerized focused Go tests:

```sh
go test ./internal/api -run "Test(ApplyDNSActionUsesMockProviderWhenDirectApplyEnabled|ApplyDNSActionRejectsDuplicateJSONBeforeProviderMutation|DirectDNSApplyRejectsMachinePrincipalBeforeProviderAction|DNSPlanAndApplyRejectUnsupportedQueryBeforeProviderAction|ApplyDNSActionReplaysVerifiedZoneMutationWithoutRedispatch|DirectDNSApplyAgentFencePolicyAllowsBootstrapZoneCreate|DirectDNSApplyAgentFencePolicyRejectsSteadyStateMutation)" -count=1
```

## Remaining Gaps

- No production Agent-only cutover proof for all direct mutation paths.
- No production PowerDNS/PostgreSQL proof.
- No independent production authoritative observation.
- No independent operator UAT or release acceptance.
