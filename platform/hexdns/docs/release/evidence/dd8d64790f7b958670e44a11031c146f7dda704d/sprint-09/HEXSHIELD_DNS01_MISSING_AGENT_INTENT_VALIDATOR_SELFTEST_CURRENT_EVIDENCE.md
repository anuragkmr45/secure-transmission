# HexShield DNS-01 Missing Agent Intent Validator Self-Test Evidence

Date: 2026-07-27

Status: bounded static validator self-test evidence. `HDNS-B0018` remains In Progress.

## Source

- Source commit: `2ce607765356b2f9159c565394c6048a3def7d39`
- Test file: `scripts/quality/tests/test_validators.py`
- Hash: `f9e14c02711ab8eb7525e2933509eb6ce76c881b9d43985f3b703e542d967a1f`

## Behavior Covered

The validator self-test now accepts the terminal DNS-01 check result where:

```text
authoritativeObserved=true
propagated=false
retryable=false
failureCode=ACME_DNS01_INTENT_NOT_OBSERVED
```

It rejects drift where that authoritative-observed/no-retained-intent case becomes retryable or uses `ACME_DNS01_PROPAGATION_NOT_VERIFIED`.

## Verification

```text
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_dns01_check_fixture_requires_independent_authoritative_observation -v
make tracker-check
make contract-check-strict
make fmt-check
make secret-scan
git diff --check
Result: pass.
```

## Scope

This is validator test coverage only. It does not add production DNS/VIP evidence, production independent observer evidence, clean-target `HDNS-T0398`, external HexShield/SecureCommKit acceptance, UAT, release, or GA proof.
