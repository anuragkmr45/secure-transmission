# HexShield V1 UAT Script

Status: `PENDING_HUMAN_APPROVAL`

Use this script after `docs/uat/HEXSHIELD_V1_UAT_PLAN.md` entry criteria pass.

Do not record secrets, private keys, session cookies, bearer tokens, Authorization headers, raw DNS-01 TXT values, HSM PINs, or database credentials.

## Test Data

| Item | Value |
| --- | --- |
| Application ID | `uat-app-001` |
| FQDN | `app.hexshield.test` or approved lab FQDN |
| Environment | `lab` unless production approval exists |
| Site | `local-lab` |
| Gateway | `gateway-a` |
| Backend identity | `backend.hexshield.test` |
| Certificate profile | local step-ca profile or approved live profile |
| Access policy | MFA and managed-device required |

## Execution Order

1. Verify readiness.
2. Start only the required project-scoped HexShield runtime.
3. Execute application onboarding.
4. Execute certificate operations.
5. Execute access management.
6. Execute operations and recovery.
7. Execute dashboard accessibility checks.
8. Execute CLI diagnostics.
9. Record defects and retests.
10. Complete signoff fields in `evidence/approvals/uat-signoff.json`.

## Application Onboarding

Expected user-visible states:

- DNS action required;
- DNS verification pending;
- Certificate being issued;
- Certificate loaded;
- Gateway configuration accepted;
- Access policy loaded;
- Backend identity verified;
- External verification passed;
- Application active.

Steps:

1. Log in through the approved identity mode.
2. Register an application.
3. Select environment and site.
4. Enter FQDN.
5. Select gateway.
6. Configure backend identity.
7. Select certificate profile.
8. Select access policy.
9. Review all requested changes.
10. Activate.
11. Observe lifecycle state changes.
12. Reach the protected application through Envoy.
13. View audit evidence.

Acceptance:

- no default application route is available;
- exact SNI and exact Host or `:authority` are required;
- backend direct access is blocked;
- application is not active until independent probe evidence passes;
- technical details are available without overwhelming the primary status.

## Certificate Operations

Steps:

1. View certificate inventory.
2. Confirm expiry is understandable.
3. Schedule rotation.
4. Rotate without outage.
5. Confirm the new served serial.
6. Confirm old certificate retirement state.
7. Simulate failed rotation where local tooling supports it.
8. Confirm recovery action is understandable.
9. Review revocation or quarantine behavior.

Acceptance:

- private keys and key references are not displayed;
- SDS delivery is not called active without served-serial or ACK evidence;
- failure state preserves last-known-good where applicable;
- recovery does not require unsafe TLS bypass.

## Access Management

Steps:

1. Assign user or group access.
2. Require MFA.
3. Require managed device.
4. Confirm allowed access for compliant posture.
5. Confirm denied access for unauthorized role.
6. Confirm denied access for missing MFA.
7. Confirm denied access for unmanaged or revoked device.
8. Confirm denial reason is understandable and non-sensitive.

Acceptance:

- OPA authorization fails closed;
- BFF sessions are server-side;
- sensitive actions require step-up where implemented;
- no token, cookie, password, or Authorization header appears in evidence.

## Operations

Steps:

1. View gateway health.
2. View xDS and SDS state.
3. View probe status.
4. Run backup.
5. Run restore.
6. Confirm forward recovery.
7. Inspect audit history.
8. Export evidence.

Acceptance:

- existing traffic continuity is explained during control-plane outage;
- restore does not clear readiness before forward recovery;
- metrics and logs contain no secrets;
- backup/restore evidence does not retain raw dumps unless explicitly declared.

## Accessibility

Check:

- keyboard-only navigation;
- visible focus;
- semantic headings;
- form labels;
- screen-reader labels;
- error association;
- sufficient contrast;
- no state conveyed by color alone;
- reduced-motion behavior;
- responsive layout;
- table containment and pagination;
- empty, loading, timeout, retry, confirmation, and destructive-action states.

## CLI Diagnostics

Run safe diagnostic commands only:

```bash
node cmd/hexshield/hexshield.js version
npm run qa:uat:readiness
npm run tracker:validate
```

Acceptance:

- CLI output describes HexShield as the Docker-first V1 control plane with supported administration and diagnostics;
- failures are actionable and redacted;
- no live DNS, production custody, independent QA, UAT, or production-ready claim is inferred from local diagnostics.

## Defect Handling

For each defect:

- assign an ID;
- record observed behavior;
- record expected behavior;
- classify severity;
- link logs or screenshots after redaction;
- identify owner;
- retest from the original path;
- update tracker and evidence.

## Signoff

Human signoff must be recorded in `evidence/approvals/uat-signoff.json` only by an authorized reviewer.

Codex must leave signoff fields as `PENDING_HUMAN_APPROVAL`.
