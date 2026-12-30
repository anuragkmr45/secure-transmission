# HexShield V1 UAT Plan

Status: `PENDING_HUMAN_APPROVAL`

HexShield V1 is a Docker-first application-access security control plane with a supported CLI administration and diagnostic interface.

This plan defines the user acceptance test package for HexShield V1. It is executable by a product owner, operations owner, security owner, accessibility reviewer, or delegated UAT reviewer after the local automated evidence package is available.

This document does not claim human UAT, independent QA, live HexDNS, production custody, production release signing, or production approval.

## Scope

The UAT scope covers the operator-visible HexShield V1 journeys:

- application onboarding;
- certificate operations;
- gateway and backend mTLS operations;
- access policy and device posture review;
- DNS mode handling for fixture, manual, and live HexDNS;
- operations, audit, backup, restore, and recovery evidence;
- dashboard readability for nontechnical users;
- CLI administration and diagnostics.

Out of scope until approved evidence exists:

- live HexDNS execution without endpoint, scoped credentials, trust material, safe domains, gateway target, and Agent publication evidence;
- production HSM, TPM, PKCS#11, KMS, CSI, SPIRE, or external secret-store approval;
- final `1.0.0` production approval;
- human QA or UAT signoff by Codex.

## Roles

| Role | Responsibility | Current status |
| --- | --- | --- |
| Product owner | Confirms workflows match intended operator use. | `PENDING_HUMAN_APPROVAL` |
| Operations owner | Confirms backup, restore, observability, outage, and support behavior. | `PENDING_HUMAN_APPROVAL` |
| Security owner | Confirms trust boundaries, access policy, custody, DNS, and release evidence. | `PENDING_HUMAN_APPROVAL` |
| Accessibility reviewer | Confirms keyboard, focus, label, contrast, and responsive behavior. | `PENDING_HUMAN_APPROVAL` |
| Release owner | Confirms release-candidate evidence, signing, rollback, and go/no-go state. | `PENDING_HUMAN_APPROVAL` |

## Prerequisites

Before UAT starts, the reviewer must have:

- a clean HexShield repository at the tested commit;
- Docker available with required pinned images already present or an approved image import bundle;
- local environment values for any lab-only ports;
- no production credentials in the test shell;
- the QA entrypoint `docs/ga/HUMAN_QA_EXECUTION_RUNBOOK.md`;
- this UAT package;
- the latest tracker and evidence validation passing.

Run these readiness commands first:

```bash
npm run qa:uat:readiness
npm run qa:human:readiness
npm run tracker:validate
npm run cp7:evidence-readiness-smoke
```

## Evidence Package

The UAT evidence package must contain:

- tested Git commit;
- package version;
- Docker image digests;
- command transcript with secrets redacted;
- screenshots or screen recordings when a browser step is reviewed;
- API response examples with tokens and cookies omitted;
- defects found;
- retest result for each defect;
- final role-by-role decision;
- limitations and external blockers.

Evidence must not contain private keys, passwords, bearer tokens, Authorization headers, session cookies, raw DNS-01 TXT values, HSM PINs, database credentials, or customer data.

## Entry Criteria

UAT may start only when:

- `npm run qa:uat:readiness` passes;
- `npm run tracker:validate` passes;
- `npm run cp7:evidence-readiness-smoke` passes;
- all known P0 findings are closed or not applicable;
- remaining P1/P2 findings are visible in tracker/evidence with explicit status;
- external gates are named instead of silently skipped.

## Exit Criteria

UAT passes only when every required journey in `docs/uat/HEXSHIELD_V1_UAT_SCRIPT.md` has:

- reviewer name and role;
- exact date;
- tested commit;
- expected behavior;
- actual behavior;
- pass/fail decision;
- defect reference when failed;
- retest reference when fixed;
- explicit limitation if deferred.

Production approval still requires the separate release, custody, security, QA, UAT, operations, and performance approval records.

## External Gates

The following gates remain external unless the required approved evidence exists:

- live HexDNS DNS-01 and application-record execution;
- Agent DNS-01 publication proof;
- production key custody;
- production Keycloak realm, TLS, HA, and governance;
- production OPA bundle distribution, HA, signing custody, and decision logging;
- production DR/PITR;
- production release signing and provenance;
- independent human QA;
- UAT signoff.

## Cleanup

After UAT execution:

- stop only project-scoped HexShield containers;
- remove only project-scoped orphan containers and disposable volumes;
- remove local browser state, screenshots, traces, logs, and databases unless retained as declared evidence;
- run `npm run dev:clean -- --dry-run` before destructive cleanup;
- run `git status --short`;
- verify no untracked private key, token, cookie, database dump, or raw DNS-01 value remains.
