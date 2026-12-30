# Operations scripts

Installation, deployment, rollback, backup, restore, smoke-test, offline-bundle,
and support commands live here. Production service files and operator manuals
reference these paths directly.

Shared Bash functions remain in `../lib/common.sh`.

## Offline source and image packaging

`build-offline-bundle.sh` builds the single-host control-plane release. Its image
archive contains API, web, and PostgreSQL images. The separate Kubernetes
offline lock must also carry gateway/firewall, Kubernetes/CNI and optional
support-assistant images, OS packages, approved tools and site evidence.

The source allow-list includes shared crypto helpers, governance and tracker
inputs, optional support-service source and demo source needed by the supplied
Dockerfile. Gradle caches, build products, runtime state and secret paths are
excluded. `scan-release-source.mjs` rejects complete PEM key blocks, including
escaped-newline literals, and recognized AWS/GitHub credential patterns while
allowing application rejection sentinels. This is a release hygiene check;
the release process still needs reviewed secret scanning, signed provenance,
SBOM and vulnerability decisions.

## Two-host acceptance PKI

`generate-mode-a-acceptance-pki.sh` creates the isolated, non-production PKI
used by the two-Proxmox-server functional acceptance runbook. It runs without
network access, refuses to overwrite an output directory, separates server,
device, and gateway broker-client roots, issues purpose-bound leaves and CRLs,
and writes a SHA-256 manifest. It does not create a production CA/RA/HSM or
remote-attestation service. See
`Docs/OPERATIONS.md#ref-operations-48-two-node-proxmox-ha-hexdns-vpn-deployment`, section 12.1,
for the exact invocation and artifact-routing rules.
