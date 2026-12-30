# Manager DNS-01 Check Intent Proof Contract Evidence

Date: 2026-07-27

Status: bounded Manager OpenAPI and static-validator evidence. `HDNS-B0018` remains In Progress.

## Source

- Source commit: `129ccd57dce4302f58357037d7aacf2d1faea0c2`
- Manager OpenAPI: `services/manager-api/openapi/openapi.yaml`
- Candidate manifest SHA-256 after repin: `2c20c58f826a636c84652570028941b829cf649696e638ea01b1cc027801dd08`

## Contract Boundary

The public Manager ACME DNS-01 check contract now states:

- `propagated=true` requires independent authoritative TXT observation.
- In fenced-Agent intent-recording mode, it also requires a matching retained Agent-published intent observation proof.
- `authoritativeObserved=true` is request-time DNS evidence and does not by itself prove retained Agent intent observation.
- `ACME_DNS01_INTENT_NOT_OBSERVED` means authoritative TXT was observed but retained Agent intent proof was absent.

## Reviewed Material

```text
ec7499c34e31a8d19631f407f0a5ee63da20a47c06e32fe64738bc65a6b878c9  services/manager-api/openapi/openapi.yaml
f6aef0e31ce253349702af845a9393b6104dff9d8fd490428cd42e5211f5349f  scripts/quality/check_hexshield_contract_candidate.py
95dcef41dd6777a44e19d4a1c767dd84b289b97020f994b008a69c316cba3148  scripts/quality/tests/test_validators.py
2c20c58f826a636c84652570028941b829cf649696e638ea01b1cc027801dd08  evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json
```

## Verification

```text
Expected-red:
python3 scripts/quality/check_hexshield_contract_candidate.py
Result before OpenAPI wording: failed because ACMEDNS01CheckResult.authoritativeObserved omitted the retained-Agent-intent boundary.

Focused pass:
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_manager_acme_dns01_openapi_contracts_pin_status_vocabularies -v
python3 scripts/quality/check_openapi_routes.py
Result: pass.

Expected stale gates before evidence sync:
python3 scripts/quality/check_hexshield_contract_candidate.py
Result: failed because hexdns_commit_sha was stale for services/manager-api/openapi/openapi.yaml.
make docs-check
Result: failed because reviewed-material hashes were stale for changed OpenAPI/checker/test files.

Hygiene:
make fmt-check
make secret-scan
git diff --check
Result: pass.

Evidence sync pass:
python3 scripts/quality/check_hexshield_contract_candidate.py
make docs-check
make contract-check-strict
python3 scripts/quality/update_active_execution_index.py --validate-only
make tracker-check
Result: pass.

Cleanup audit:
find . -type d \( -name __pycache__ -o -name .pytest_cache -o -name dist -o -name build \) -not -path './.git/*' -print
docker ps -a --filter label=com.docker.compose.project=hexdns --format '{{.ID}} {{.Names}} {{.Status}}'
docker volume ls --filter label=com.docker.compose.project=hexdns --format '{{.Name}}'
docker image ls --format '{{.Repository}} {{.Tag}} {{.ID}}' | rg '(^hexdns|/hexdns|hexdns_|hexshield|<none>)' || true
Result: no disposable directories and no project-scoped Docker containers, volumes, or images found.
```

## Scope

This is Manager OpenAPI and static-validator contract evidence only. It does not add production DNS/VIP evidence, production independent observer evidence, clean-target `HDNS-T0398`, external HexShield/SecureCommKit acceptance, UAT, release, or GA proof.
