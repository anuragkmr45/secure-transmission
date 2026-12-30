# HexDNS Rename Migration Report

Date: 2026-07-10 IST
Product name: HexDNS
Edition name: HexDNS Airgap

## Summary

The repository, application UI, services, deployment assets, release tooling, and
documentation now use the HexDNS product identity. This is an intentional
breaking rename: the previous product-name aliases are not retained in runtime
configuration or generated artifacts.

Existing installations must update their configuration before upgrading. Data
is not automatically copied from directories, volumes, databases, or browser
storage that used the previous naming scheme.

## Renamed Contracts

| Surface | HexDNS contract | Migration action |
|---|---|---|
| Environment variables | `HEXDNS_*`, `VITE_HEXDNS_*` | Rename variables in `.env`, shell profiles, CI secrets, and service definitions. |
| Frontend source | `hexdns-console/` | Update scripts and workspace paths that enter the console directory. |
| Go modules | `hexdns.local/manager-api`, `hexdns.local/agent` | Update private imports and local tooling. |
| Binaries | `hexdns-manager`, `hexdns-agent` | Update service units, scripts, allowlists, and package manifests. |
| Docker images | `hexdns/manager-api`, `hexdns/console` | Retag private-registry images and update deployment manifests. |
| Compose projects | `hexdns-vm1-management` through `hexdns-vm4-trust` | Stop old projects before starting the HexDNS projects. |
| Docker volumes | `hexdns_*` | Back up and explicitly migrate data when retaining an existing installation. |
| Database defaults | user `hexdns`, databases such as `hexdns_manager` | Update connection strings and provision matching roles/databases. |
| Filesystem paths | `/etc/hexdns`, `/var/lib/hexdns`, `/opt/hexdns`, `.hexdns-*` | Move retained configuration/data and correct ownership before startup. |
| Session and enrollment tokens | `hexdns_sess_*`, `hexdns_tok_*`, `hexdns_enroll_*`, `hexdns_node_*` | Reissue tokens; old-prefixed tokens are intentionally rejected. |
| Browser storage | `hexdns.sessionToken`, `hexdns.demoRole` | Users must sign in again after deployment. |
| Metrics | `hexdns_*` | Update Prometheus rules, dashboards, recording rules, and external alerts. |
| Offline bundles | HexDNS filenames, paths, manifest type, and product metadata | Regenerate bundles; do not relabel an old checksummed bundle. |

## Upgrade Sequence

1. Back up the current databases, volumes, configuration, certificates, and
   offline bundles.
2. Stop the previous deployment and confirm no old container owns the required
   ports or volumes.
3. Rename deployment variables and private-registry image tags to the HexDNS
   contracts above.
4. Migrate retained data into the new database, volume, and filesystem names.
5. Start the HexDNS database, DNS data plane, management plane, and trust plane
   in that order.
6. Reissue sessions, enrollment tokens, and credentials that embed the former
   token prefixes.
7. Update monitoring queries and dashboards to use `hexdns_*` metrics.
8. Run the deployment health checks and exercise login, zone registration,
   authoritative lookup, recursive lookup, and audit logging.

## Validation Gate

The rename is accepted only after all of the following pass:

- case-insensitive source and filename scans find no previous product name;
- manager API and agent Go test suites pass with the renamed module paths;
- console lint and production build pass with `VITE_HEXDNS_*` variables;
- API contract, mock contract, secret scan, and shell syntax checks pass;
- all on-prem Compose files render with `HEXDNS_*` configuration;
- fresh manager and console images build under `hexdns/*` names;
- a newly generated HexDNS offline bundle verifies successfully.

Historical release bundles are immutable evidence. They may be archived, but
their checksummed contents must not be edited and presented as newly generated
HexDNS releases.

## Validation Result

Completed 2026-07-10:

- source, hidden-file, filename, office-document, and binary-aware scans found
  no previous product-name references in the repository;
- ignored pre-rename local bundles were moved out of the checkout as legacy
  artifacts instead of being relabeled as HexDNS releases;
- manager API and agent tests, vet, formatting, and renamed binary builds passed;
- frontend lint, production build, and Playwright mock-contract validation passed;
- all four on-prem Compose topologies rendered under `hexdns-vm*` project names;
- `hexdns/manager-api` and `hexdns/console` validation images built successfully;
- API contract and secret scans passed;
- development, offline, and RC bundles generated from the renamed source and
  passed manifest, checksum, and secret validation;
- the repository static RC validation gate passed.
