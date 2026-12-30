# On-Prem PowerDNS Metadata Requirement Default Evidence

Date: 2026-07-28

Source commit: `fcb7230ee375e3ca4a13ad7051e94769190e7669`

## Scope

This slice aligns the VM3 on-prem zone-writer profile with the live PowerDNS compatibility result from `bf14e83e`. The node-local writer still enables `HEXDNS_ZONE_WRITER_POWERDNS_AUTHORITY_MARKER=true` by default, but strict native metadata enforcement now defaults to:

```text
HEXDNS_ZONE_WRITER_REQUIRE_POWERDNS_AUTHORITY_METADATA=false
```

Operators can explicitly opt in to strict native metadata with `HEXDNS_ZONE_WRITER_REQUIRE_POWERDNS_AUTHORITY_METADATA=true`. If they do so against the current lab PowerDNS image, publication fails closed before mutation because the PowerDNS API returns `422 Unsupported metadata kind` for custom `HEXDNS-WRITER-FENCE` metadata.

This keeps the production template from defaulting into a known-incompatible write path while preserving the fail-closed strict mode for deployments that have separately proven native metadata support.

This is bounded on-prem configuration evidence only. It is not production PowerDNS/PostgreSQL acceptance, a PowerDNS-native renewable compare-and-swap lease, split-brain-proof authority-token evidence across hosts, production VIP/observer proof, independent UAT, release, or GA evidence.

## Reviewed Files

| Path | SHA-256 |
| --- | --- |
| `deploy/onprem/docker-compose.vm3-dns-data-plane.yml` | `85723d3b73e4a672f6949cc6c39c316597b7aaa103a06a5ae485b09c45ff6db4` |
| `deploy/onprem/.env.example` | `0e82b05c8cea00b2c0d0f0620f7a4f58c3add7607081fea9e5001c37820fe54b` |
| `deploy/onprem/README.md` | `1c348d1230068c63a85c3ac179a3fb4da719621a54cfb18ddea56f5346341e2a` |
| `scripts/quality/tests/test_validators.py` | `d913b55a2920ba11891eecf50ade4218bcb996f6a9316b6fa7e8d651cf32c505` |

## Verification

Passed:

```text
PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py OnPremDataPlaneHardeningTests.test_onprem_zone_writer_profile_is_agent_owned_and_file_backed
python3 scripts/quality/check_compose.py
make docs-check
make fmt-check
make secret-scan
git diff --check
```

Cleanup audit:

```text
docker ps -a --format '{{.Names}} {{.Image}} {{.Status}}' | rg -i '(^|[ _-])(hexdns|lab_)|hexdns|lab_' || true
docker volume ls --format '{{.Name}}' | rg -i '(^|[ _-])(hexdns|lab_)|hexdns|lab_' || true
docker image ls --format '{{.Repository}}:{{.Tag}} {{.ID}}' | rg -i '(^|[/: _-])(hexdns|lab_)|hexdns|lab_' || true
find . \( -name '__pycache__' -o -name '*.pyc' -o -name '.pytest_cache' -o -name 'coverage.out' -o -name 'tmp' -o -name '.hexdns-lab' \) -print
```

The cleanup audit found no project-scoped HexDNS/lab containers, volumes, images, `.hexdns-lab` artifacts, Python caches, `coverage.out`, or `tmp` directories.

## Remaining Gates

`HDNS-B0011` remains In Progress. Remaining evidence still includes production PowerDNS/PostgreSQL compatibility for any strict metadata strategy, PowerDNS-native renewable compare-and-swap lease semantics, split-brain-proof authority-token proof across hosts, production VIP/independent observer evidence, clean-target `HDNS-T0398`, independent UAT, release, and GA.
