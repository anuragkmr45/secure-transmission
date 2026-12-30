---
title: Frontend quality ARM64 image bundle preparation at 902d317
status: evidence
scope: Source-bound local image bundle export and manifest verification
owner_role: Platform Engineer
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-20
supersedes: []
related_requirements: GA-OPS-001;GA-MAT-010
related_adrs: ADR-0027
---

# ARM64 image bundle preparation

Evidence:

- Commands:
  `HEXDNS_FRONTEND_QUALITY_IMAGE_BUNDLE=.hexdns-airgap-work/frontend-quality-image-bundle-b72c9dc make frontend-quality-image-bundle-export`
  and the matching `make frontend-quality-image-bundle-verify` command with the
  recorded manifest digest.
- Bundle:
  `.hexdns-airgap-work/frontend-quality-image-bundle-b72c9dc`
- Manifest SHA-256:
  `683a747ea3e756bab7762d0e3d0f588164eb8c7d9a1e8e83a495754e902cf14d`
- Manifest declares schema `hexdns.frontend-quality.images/v1`, product version
  `0.22.0-rc3`, platform `linux/arm64`, five required image roles, and source
  commit `902d3177df4f58dfcb4bb62d5eb7a25b61995d50`.
- Image archive SHA-256 values:
  quality `01b62c859a9218d8546195a602bde372e1f6dc531078481c4311e024d9359511`;
  manager `34399243aa5e806b6e1493116570ee93ec12af1c32378dab842804919fa92215`;
  postgres `ee9afc3e979cadb6dd61daff2050e57d15a269d7d460c2fff0a35d9c69421372`;
  bun `adfcc90b8b2bea95893a701525b5eb42c7d48f8f8eafbc1870b7f64a2ae73738`;
  playwright `7422609b08f651e9a9113f188c60a395f1c640a41331f40188cd81bad46b1315`.
- Existing retained bundle was not overwritten; export used a new child path.

Limitations:

- The manifest declares `signedProvenance: false`; this is approved local artifact
  preparation, not release provenance or an independent manifest attestation.
- Clean-target import/qualification still requires an initially unpopulated
  disposable Docker target, independently supplied manifest digest, bound egress
  denial evidence, and retained post-run cleanup. `HDNS-T0398` remains blocked.
