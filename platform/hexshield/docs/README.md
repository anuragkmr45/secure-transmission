# HexShield Documentation

Status: AS_BUILT_NAVIGATION
Owner: HexShield engineering
Last verified date: 2026-12-23
Verification method: Reviewed the product description, source paths, references and deployment profiles against the repository and recorded lab evidence.

HexShield is a self-hosted application security platform. It uses a Docker-first
application-access security control plane to manage certificates, gateway
configuration, access policies and verification for multiple applications.

## Start Here

| I want to… | Read |
| --- | --- |
| Understand what teams deploy | [Product overview](architecture/HEXSHIELD_PRODUCT_CONTEXT.md) and [project README](../README.md) |
| Set up an isolated lab | [Deployment choices](../deploy/README.md) and [lab instructions](../deploy/lab/LAB_DEPLOYMENT_GUIDE.md) |
| Register an application | [Operator forms](ga/CLIENT_UI_QA_REFLECTION.md) and [API onboarding sequence](api/FRONTEND_API_HANDOFF.md#recommended-onboarding-request-sequence) |
| Review the implementation | [Engineering overview](overview/HEXSHIELD_MASTER_CONTEXT.md) and [source map](architecture/HEXSHIELD_CODE_STRUCTURE.md) |
| Evaluate readiness | [Implementation status](../IMPLEMENTATION_STATUS.md), [queue](../WORK_QUEUE.md), [tracker](../trackers/HEXSHIELD_DEV_VERIFICATION_TRACKER.md) and [recorded state](../evidence/execution/CURRENT_STATE.json) |

## Product Overview

- [Product, platform, framework and library](architecture/HEXSHIELD_PRODUCT_CONTEXT.md#how-teams-use-hexshield)
- [Intended users and deployment scenarios](architecture/HEXSHIELD_PRODUCT_CONTEXT.md#who-uses-it)
- [Components and packaging](architecture/HEXSHIELD_PRODUCT_CONTEXT.md#components-and-packaging)
- [SDK scope and deferred work](development/NODE_SDK_DEFERRED_SCOPE.md)
- [Document status and historical material](architecture/DOCUMENT_STATUS_INDEX.md)

## Current Architecture

- [System diagram and trust boundaries](architecture/HEXSHIELD_V1_SYSTEM_ARCHITECTURE.md#system-diagram)
- [Architectural decisions](adr/HEXSHIELD_CONTROL_PLANE_ADRS.md)
- [Internal runtime contracts](api/INTERNAL_RUNTIME_CONTRACTS.md)
- [Docker Compose reference](../deploy/compose/docker-compose.yml)
- [HexDNS compatibility and removal contract](integrations/hexdns/HEXDNS_CONTRACT_SNAPSHOT.md)
- [Secure Transmission snapshot provider](integrations/secure-transmission/PROVIDER_INTEGRATION.md)

## Administrator Guide

- [Developer setup](development/BOOTSTRAP.md)
- [Start and verify the control plane](runbooks/CONTROL_PLANE_CORE.md)
- [Production QA prerequisites](runbooks/PRODUCTION_QA_READINESS.md)
- [Key custody qualification](runbooks/KEY_CUSTODY_QUALIFICATION.md)
- [Test strategy](testing/HEXSHIELD_TEST_STRATEGY.md)

## Application Onboarding

- [REST requests, responses and error handling](api/CONTROL_PLANE_API_CONTRACTS.md)
- [Dashboard and onboarding sequence](api/FRONTEND_API_HANDOFF.md)
- [HexDNS lab evidence and site testing](runbooks/LIVE_HEXDNS_QA.md)

## Certificate Operations

- [Certificate inventory, renewal and rotation](runbooks/CERTIFICATE_MATERIAL_AND_ROTATION.md)
- [Private ACME with step-ca](adapters/ca/STEP_CA_PRIVATE_ACME.md)
- [DNS-01 dry run](adapters/ca/DNS01_DRY_RUN_FLOW.md)

## Gateway Operations

- [Internal gateway, probe and service contracts](api/INTERNAL_RUNTIME_CONTRACTS.md)
- [Generate proxy configurations](render/PROXY_RENDERERS.md)
- [Kubernetes webhook design](kubernetes/CERT_MANAGER_DNS01_WEBHOOK_DESIGN.md)

## Access Policies

- [Identity and policy operations](runbooks/IDENTITY_AND_POLICY.md)
- [Security requirements](security/SECURITY_REQUIREMENTS_MATRIX.md)
- [OPA policy source](../policies/opa/hexshield.rego)

## Devices And Workloads

- [Device onboarding and revocation](runbooks/DEVICE_ONBOARDING_AND_REVOCATION.md)
- [Native TLS settings](native/NATIVE_TLS_HELPERS.md)

## Backup/Restore

- [Backup, restore and local HA limits](architecture/HEXSHIELD_V1_SYSTEM_ARCHITECTURE.md#backuprestore-and-ha-behavior)

- [Operational checks and failure response](runbooks/SECURITY_PERFORMANCE_MATURITY.md)
- [Offline bundle creation and verification](runbooks/OFFLINE_AIRGAP_PACKAGING.md)

## Crypto-agility

- [Post-quantum TLS policy](security/PQC_TLS_POLICY.md) and [OS entropy evidence](security/QRNG_OS_HWRNG_ENTROPY.md) are available on `main`.
- [QUANTERRA session guide and report](overview/HEXSHIELD_MASTER_CONTEXT.md#quanterra-session-lab) and [HexDNS website lab](overview/HEXSHIELD_MASTER_CONTEXT.md#hexdns-website-lab) describe the separate `feature/quanterra-pqc-integration` experiments, including how to open their guides offline.

## Security

- `docs/security/SECURITY_AUDIT_REPORT.md`
  is the [security audit baseline](security/SECURITY_AUDIT_REPORT.md).
- [Threat model](security/THREAT_MODEL.md)
- [Security requirements and boundaries](security/SECURITY_INVARIANTS.md)
- [Key custody approval requirements](security/PRODUCTION_KEY_CUSTODY_APPROVAL.md)
- [Security test coverage](security/SECURITY_TEST_MATRIX.md)
- [Residual risks](security/RESIDUAL_RISK_REGISTER.md)
- [Remediation plan](security/REMEDIATION_PLAN.md)

## Troubleshooting

- [Start and verify the control plane](runbooks/CONTROL_PLANE_CORE.md)
- [HexDNS lab evidence and site testing](runbooks/LIVE_HEXDNS_QA.md)
- [Audit commands and results](audit/HEXSHIELD_AUDIT.md)

## Release And Air-Gap Operations

- [Offline bundle creation and verification](runbooks/OFFLINE_AIRGAP_PACKAGING.md)
- [Release prerequisites](release/HEXSHIELD_V1_RELEASE_READINESS.md)
- [Go or no-go decision](release/HEXSHIELD_V1_GO_NO_GO.md)
- [Measured capacity and limits](performance/HEXSHIELD_V1_CAPACITY_AND_LIMITS.md)
- [Independent QA procedure](ga/HUMAN_QA_EXECUTION_RUNBOOK.md)
- [Browser and operator workflows](ga/CLIENT_UI_QA_REFLECTION.md)
- [User acceptance plan](uat/HEXSHIELD_V1_UAT_PLAN.md)
- [User acceptance steps](uat/HEXSHIELD_V1_UAT_SCRIPT.md)
- [Acceptance matrix](uat/HEXSHIELD_V1_ACCEPTANCE_MATRIX.md)
- [General availability criteria](ga/GA_READINESS_GATES.md)

## API

- [API documentation map](api/README.md)
- [Interface inventory](../schemas/hexshield-api-surface.manifest.json)
- [OpenAPI schema](../schemas/hexshield-control-plane.openapi.json)

## CLI

- [Command groups and examples](../cmd/hexshield/README.md)
- [DNS commands](cli/DNS_COMMANDS.md)
- [Configuration reference](configuration/HEXSHIELD_CONFIG_REFERENCE.md)
- [Policy profiles](configuration/HEXSHIELD_POLICY_PROFILES.md)

## Historical Archive

Historical material is retained for traceability and must not be used as current implementation, runtime, QA, or production-readiness evidence.

- [History and superseded designs](history/README.md)
- [Earlier CLI work](history/legacy-cli/README.md)
- [Historical requirements](requirements/README.md)

## Current Verification Commands

Choose commands for the task you are performing. The isolated QA, performance,
scanner and release checks have their own prerequisites. A readiness check
can pass while the corresponding human approval is still pending.

```bash
npm run docs:architecture
npm run api:contract:check
npm run api:frontend-handoff
npm run qa:m3:isolated-public
npm run qa:human:readiness
npm run qa:uat:readiness
npm run qa:key-custody
npm run qa:production:preflight
npm run qa:m4:release-readiness
npm run qa:m4:rc-technical
npm run qa:m4:soak-retest
npm run qa:m4:release-supply-chain
npm run qa:m4:external-scanners
npm run qa:m4:production-topology
npm run qa:m4:release-decision
npm run tracker:validate
npm run cp7:evidence-readiness-smoke
npm run secret-scan
git diff --check
```

## Non-Claims

The [HexDNS runbook](runbooks/LIVE_HEXDNS_QA.md#current-bounded-local-lab-evidence)
distinguishes local observations from production acceptance. The repository
does not establish production HexDNS compatibility, physical QUANTERRA
verification, production key custody, independent QA, UAT or release approval.
