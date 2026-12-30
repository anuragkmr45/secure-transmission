# GA Readiness Evidence

This directory stores redacted HexShield production GA readiness evidence.

S17A provides only the framework:

- `ga-readiness.template.json` - machine-readable gate template
- `scripts/ga-readiness-check.js` - local validator
- `docs/ga/GA_READINESS_GATES.md` - gate documentation

S17B adds the GA-001 dev review packet:

- `docs/ga/THREAT_MODEL.md` - threat model review packet
- `docs/ga/RESIDUAL_RISK_REGISTER.md` - residual-risk register
- `ga-001-threat-model-review.json` - redacted machine-readable GA-001 evidence

S17C adds the GA-002 dev review packet:

- `docs/ga/PRODUCTION_READINESS_REVIEW.md` - PRR checklist, ownership, support, and rollback packet
- `docs/ga/GO_NO_GO_RECORD.md` - go/no-go record template and current dev recommendation
- `ga-002-production-readiness-review.json` - redacted machine-readable GA-002 evidence

S17D is blocked until a live HexDNS Manager API and step-ca lab environment
is supplied:

- `ga-003-e2e-lab-blocked.json` - redacted machine-readable blocker evidence

S17D HexDNS network readiness uses explicit levels:

- `L0 localhost` - developer smoke only
- `L1 lab non-local` - lab network proof only; `host.docker.internal` stops here
- `L2 airgap network` - non-loopback IP or internal DNS from a separate network
  namespace
- `L3 production secure` - HTTPS or mTLS internal FQDN proof
- `L4 full E2E` - HexShield + HexDNS + step-ca DNS-01 certificate issuance

Do not store raw secrets in this directory. Evidence must not include:

- raw ACME DNS-01 TXT values
- bearer tokens or service account tokens
- passwords
- private keys or private-key file contents
- Authorization headers
- unredacted device or service credentials

Use the validator before attaching or committing evidence:

```bash
node scripts/ga-readiness-check.js evidence/ga-readiness/ga-readiness.template.json
```

`QA_FULL` requires actual QA/e2e/manual evidence and signoff. S17C keeps PRR
owner signoff pending by design. S17D must not be marked `QA_FULL` until live
HexDNS plus step-ca DNS-01 issue/check/cleanup/audit evidence exists at `L4`.
