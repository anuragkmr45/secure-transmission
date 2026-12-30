# Document Status Index

Status: MIXED
Owner: HexShield engineering
Last verified date: 2026-12-23
Verification method: Compared the maintained entry points with service code, deployment profiles, tracker rows and local evidence. Historical documents retain their original scope.

Use the [documentation index](../README.md) to choose a guide. This table
distinguishes implementation references from proposals and historical records.
[Lab results](../overview/HEXSHIELD_MASTER_CONTEXT.md#crypto-agility-and-lab-evidence)
for `feature/quanterra-pqc-integration` describe that branch only.

| Document family | Status | Current implementation | Target behavior | Code paths | Test paths | Known limitations |
| --- | --- | --- | --- | --- | --- | --- |
| `README.md` | AS_BUILT | Product, capabilities, lab setup and deployment limits | Keep the overview aligned with release and site evidence | `services/` and `deploy/` | Architecture check and CLI examples | Production acceptance and independent QA remain pending |
| `docs/README.md` | AS_BUILT_NAVIGATION | Top-level documentation map separating current as-built docs from historical requirements and deferred design material | Keep QA and engineering readers pointed at current status, API contracts, runbooks, tracker, and evidence first | N/A | maintained-doc drift scan; tracker validation | Historical requirements remain retained for traceability |
| `docs/overview/HEXSHIELD_MASTER_CONTEXT.md` | AS_BUILT_NAVIGATION | Product, engineering milestones, QA and separate lab scope | Link to the exact records behind each claim | `services/`, `internal/` | Architecture and tracker validation | Branch-only demonstrations require the referenced source revision |
| `docs/requirements/` | HISTORICAL | BRD/PRD/FRD/NFR/TRD historical package represented by this index and `docs/requirements/README.md` | Use current tracker/evidence/status files as implementation authority and keep historical requirements from being treated as proof | N/A | tracker validation; evidence-readiness validation | Historical target statements remain available but are not implementation evidence |
| `docs/development/` | AS_BUILT | Current bootstrap points to maintained Node/npm commands, API QA gates, Docker smokes, cleanup, evidence rules, and Node SDK deferred-scope disposition | Keep development entrypoint aligned with `package.json`, runbooks, tracker, and status | `package.json`; `scripts/`; `deploy/compose/` | `npm run qa:human:readiness`; `npm run tracker:validate`; maintained-doc drift scan | Tool availability may vary by local environment; Node SDK helper rows are excluded from current whole-application QA until a future slice is split |
| `docs/testing/` | AS_BUILT | Current strategy documents API QA entrypoints, human-QA readiness validation, evidence/tracker gates, and runtime-test separation | Keep test strategy aligned with public npm gates and evidence classifications | `test/`; `scripts/qa/`; `scripts/cp7/`; `scripts/tracker/` | `npm run api:contract:check`; `npm run qa:human:readiness`; `npm run tracker:validate`; evidence-readiness validation | Full runtime smokes still require Docker profiles and external gates remain separate |
| `docs/architecture/` | MIXED | Node.js service map, product responsibilities and verified local workflows | Distinguish implementation, design and site approvals | `services/`, `internal/`, `deploy/compose/` | `test/current-architecture-docs.test.js` | Public SDK and standalone console packaging are outside the current deployment |
| `docs/api/` and `schemas/hexshield-*api*` | AS_BUILT_QA_REFERENCE | Public REST operation list, dashboard forms, QA cards and internal service contracts | Keep route coverage explicit | `services/api/server.js`, `internal/control-plane/` | `npm run api:contract:check` and `npm run api:frontend-handoff` | The managed application DNS POST handler falls outside the current OpenAPI operation list |
| `docs/integrations/` | MIXED | HexDNS DNS-01, application records, removal, tombstones and the signed Secure Transmission snapshot | Check each released contract and site independently | `internal/integrations/`, `internal/dns/hexdns/` | `test/hexdns-application-record-removal.test.js` and local lab evidence | Production contract and rollout acceptance remain external |
| `docs/adapters/` | AS_BUILT | DNS-01 and step-ca dry-run docs plus local Docker fixture issuance boundaries | Keep adapter docs explicit about fixture, local runtime, and live/prod evidence boundaries | `internal/dns/`; `internal/ca/` | DNS/CA/cert tests | Live HexDNS and production issuance remain externally gated |
| `docs/configuration/`; `docs/dns/`; `docs/transport/`; `docs/cli/`; `docs/audit/`; `docs/native/`; `docs/render/` | AS_BUILT | Maintained feature docs for implemented CLI administration/diagnostic and control-plane support slices | Use together with the slice tracker rows and feature evidence manifests | `cmd/`; `internal/`; `scripts/`; `test/` | current unit tests; secret scan; tracker validation | Some older CLI administration docs predate the Docker control-plane macro and need the tracker for exact scope |
| `docs/security/` | MIXED_SECURITY_CONTROL_EVIDENCE | Current SEC-M1 threat/asset/reference/audit records, HXV1-M2 production key-custody approval package, target requirements, test plans, remediation/runbook material, residual-risk records, and older feature-specific security docs coexist | Start at `docs/security/SECURITY_AUDIT_REPORT.md`; use `docs/security/PRODUCTION_KEY_CUSTODY_APPROVAL.md` only as pending custody approval package; treat each claim according to its explicit evidence class and linked finding/runtime record | Varies by finding; `internal/custody/key-custody.js` | `npm run qa:key-custody`; `npm run evidence:security-findings:validate`; `npm run tracker:validate`; focused and runtime commands referenced by each finding | SEC-M2 through SEC-M4 remain active; plans/requirements cannot close findings; production custody approval, external and human gates remain explicit |
| `docs/codex/` | AS_BUILT_ORCHESTRATION | Current agent prompts and orchestration instructions retained for future agent work | Use with current `AGENTS.md`, `WORK_QUEUE.md`, and `IMPLEMENTATION_STATUS.md` | N/A | prompt/static review through tracker governance | Historical bootstrap prompt packs were removed; current prompts must stay aligned with maintained status files |
| `deploy/` | MIXED | Docker Compose reference, lab helpers and separate Secure Transmission Kubernetes manifests | Verify each target deployment | `deploy/compose/`, `deploy/lab/`, `deploy/kubernetes/` | Profile-specific runtime tests | Full site installation and production qualification remain open |
| `docs/kubernetes/`, `deploy/helm/`, `kubernetes/` | DEFERRED | cert-manager webhook design and renderer | Separate live deployment evidence | `internal/render/kubernetes.js` | `test/kubernetes-render.test.js` | Templates only |
| `docs/ga/`; `evidence/ga-readiness/` | MIXED | GA gate framework, human QA execution runbook, UI/client reflection, and blocked external evidence | Full release evidence after black-box QA/UAT | `scripts/ga-readiness-check.js`; `scripts/qa/human-qa-readiness.mjs` | GA tests; `npm run qa:human:readiness` | QA_FULL not claimed; live HexDNS, product-owner signoff, independent QA, UAT, production custody, and production approvals remain pending |
| `docs/runbooks/` | AS_BUILT | Executable CLI, certificate, key-custody qualification, identity/policy, production QA preflight, live HexDNS QA, device, offline, and control-plane runtime runbooks | Keep runbooks aligned with public npm scripts and evidence boundaries | `internal/`; `services/`; `deploy/compose/`; `scripts/` | current unit tests; Docker/runtime smokes; tracker validation; `npm run qa:key-custody`; `npm run qa:production:preflight` | Production rollout approvals, key-custody approvals, open P1 security findings, and human signoff remain external/human or security-remediation gates |
| `trackers/` | AS_BUILT | MD authoritative, CSV/JSON mirrors, XLSX historical | Deterministic tracker validation and evidence manifests | `scripts/tracker/` | `test/tracker.test.js` | XLSX deterministic update not implemented |

Decision references:

- `docs/adr/HEXSHIELD_CONTROL_PLANE_ADRS.md`
- `docs/architecture/HEXSHIELD_PRODUCT_CONTEXT.md`
- [Current HexDNS contract snapshot](../integrations/hexdns/HEXDNS_CONTRACT_SNAPSHOT.md)
- [Secure Transmission provider](../integrations/secure-transmission/PROVIDER_INTEGRATION.md)

Acceptance criteria:

- Maintained docs either carry explicit status metadata or are represented in this index.
- Target-only statements are not used as implementation evidence.
- Historical documents remain available and clearly classified.
