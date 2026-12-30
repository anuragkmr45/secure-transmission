# HexShield Security Reference Baseline

Version: 1.0
Retrieved: 2026-08-03 (Asia/Kolkata)
Owner: HexShield product-security engineering
Review cadence: each release and at least monthly during active development

This record pins the primary references used by the SEC-M1 through SEC-M4
assessment. `Normative` means adopted as a HexShield engineering control; it is
not a legal or certification claim. Living sources use the retrieval date or a
commit. Drafts are supplementary only.

## Application security, assessment, and taxonomy

| Source | Exact version or status | Role | HexShield use |
| --- | --- | --- | --- |
| [OWASP ASVS](https://github.com/OWASP/ASVS/releases/tag/v5.0.0_release) | 5.0.0, 2025-05-30 | Normative | Versioned authentication, session, access-control, validation, crypto, logging, API, and configuration requirements. No blanket conformance claim is made. |
| [OWASP API Security Top 10](https://owasp.org/API-Security/editions/2023/en/0x00-header/) | 2023 edition | Supplementary | BOLA/BFLA, authentication, resource consumption, SSRF, inventory, unsafe upstream API, and business-flow cases. |
| [OWASP WSTG](https://owasp.org/www-project-web-security-testing-guide/) | Stable 4.2; 5.0 in development | Normative test catalog | Use `WSTG-v42-*` identifiers; do not treat the in-development version as final. |
| [OWASP Cheat Sheet Series](https://github.com/OWASP/CheatSheetSeries/tree/d882f359c63882ca0a8ff4c4c19bd58af44197a7) | Commit `d882f359c63882ca0a8ff4c4c19bd58af44197a7` | Supplementary | Sessions, CSRF, OAuth, REST, TLS, secrets, logging, and SSRF implementation checks. |
| [NIST SP 800-218](https://csrc.nist.gov/pubs/sp/800/218/final) | SSDF 1.1 final, 2022-02-03 | Normative | Prepare, protect, produce, and respond practices with auditable evidence. |
| [NIST SP 800-218 Rev. 1](https://csrc.nist.gov/pubs/sp/800/218/r1/ipd) | SSDF 1.2 initial public draft, 2025-12-17 | Supplementary | Track deltas only while non-final. |
| [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final) | Final, 2008-09-30 | Supplementary | Assessment planning, rules of engagement, evidence, and reporting. |
| [CISA Secure by Design](https://www.cisa.gov/sites/default/files/2023-10/Shifting-the-Balance-of-Cybersecurity-Risk-Principles-and-Approaches-for-Secure-by-Design-Software.pdf) | Refined October 2023 | Informational | Secure defaults, accountability, and transparent customer outcomes. |
| [CISA Product Security Bad Practices](https://www.cisa.gov/news-events/alerts/2025/01/17/cisa-and-fbi-release-updated-guidance-product-security-bad-practices) | Updated 2025-01-17 | Supplementary | Release and secure-default review. |
| [FIRST CVSS](https://www.first.org/cvss/v4.0/specification-document) | 4.0 specification revision 1.2, 2024-06-18 | Normative scoring | Record a vector and score when applicable, plus business impact, preconditions, blast radius, detection, and recovery. |
| [CWE](https://cwe.mitre.org/data/index.html) | 4.20 | Taxonomy | Root-cause mapping. |
| [CAPEC](https://capec.mitre.org/data/index.html) | 3.9 | Taxonomy | Abuse-case and attack-pattern mapping. |
| [MITRE ATT&CK](https://attack.mitre.org/resources/versions/) | 19.1, 2026-04-28 | Informational | Detection and response mapping only. |

## Identity and protocol baseline

| Area | Exact primary source | Derived HexShield requirement |
| --- | --- | --- |
| OAuth security | [RFC 9700 / BCP 240](https://www.rfc-editor.org/rfc/rfc9700.html), January 2025 | Authorization Code, PKCE S256, exact redirect matching, issuer binding, replay defense, audience restriction, and end-to-end TLS. |
| OpenID Connect | [OIDC Core 1.0 Errata Set 2](https://openid.net/specs/openid-connect-core-1_0-errata2.html), 2023-12-16 | Validate issuer, audience, authorized party, nonce, signature, time claims, key selection, session, and logout behavior. |
| PKCE | [RFC 7636](https://www.rfc-editor.org/info/rfc7636/), September 2015 | Require S256 and bind the verifier to one login transaction. |
| JWT | [RFC 8725 / BCP 225](https://www.rfc-editor.org/info/rfc8725/), February 2020 | Algorithm allowlist, complete signature/issuer/audience checks, mutually exclusive rules, and safe key selection. |
| TLS 1.3 | [RFC 9846](https://www.rfc-editor.org/info/rfc9846/), July 2026 | Current TLS 1.3 specification; it obsoletes RFC 8446 and RFC 5246. |
| TLS deployment | [RFC 9325](https://www.rfc-editor.org/info/rfc9325/), updated by [RFC 9852](https://www.rfc-editor.org/info/rfc9852/) and [RFC 10015](https://www.rfc-editor.org/info/rfc10015/), July 2026 | TLS 1.3 default; TLS 1.2 is an explicit non-default exception; static RSA, FFDHE, and non-ephemeral FFDH are forbidden for TLS 1.2. |
| TLS identity | [RFC 9525](https://www.rfc-editor.org/info/rfc9525/) | Exact service-identity/SAN verification; never disable name validation. |
| Legacy TLS | [RFC 8996](https://www.rfc-editor.org/info/rfc8996/) | TLS 1.0 and 1.1 are prohibited. |
| X.509 PKIX | [RFC 5280](https://www.rfc-editor.org/info/rfc5280/) | Validate path, SAN, KU/EKU, constraints, time, and revocation policy. |
| ACME | [RFC 8555](https://www.rfc-editor.org/info/rfc8555/) | Bind account/order/authorization/challenge/finalize state; clean up exact automation-owned values. |
| HTTP | [RFC 9110](https://www.rfc-editor.org/info/rfc9110/), [RFC 9112](https://www.rfc-editor.org/info/rfc9112/), [RFC 9113](https://www.rfc-editor.org/info/rfc9113/), updated by [RFC 9931](https://www.rfc-editor.org/info/rfc9931/) | Consistent authority, framing, normalization, HTTP/1.1, HTTP/2, CONNECT, Upgrade, and transition handling. |
| SPIFFE | [SPIFFE specifications 1.15.2](https://spiffe.io/docs/latest/spiffe-specs/) | Supplementary until adopted; exact trust domain/workload URI SAN and valid X509-SVID chain/KU/EKU. |

## Component and supply-chain baseline

| Component | As-built pin or local version | Current source result and action |
| --- | --- | --- |
| Envoy | `1.38.3` active Compose pin at `envoyproxy/envoy:v1.38.3@sha256:5f7c43e1147412fdb3af578c651c67478a3df818eae89d2261e707e06c209cdb` | [GHSA-f8x4-rw5x-f3r7](https://github.com/envoyproxy/envoy/security/advisories/GHSA-f8x4-rw5x-f3r7) affects the prior 1.38.0 pin and lists 1.38.3 as patched. `npm run qa:envoy-advisory`, a direct `envoy --version` check, and the CP3 public-interface runtime smoke pass for the patched digest; HXV1-M2-012 also passed the local embedded-NUL original-path runtime retest. `HS-SEC-0010` remains `FIXING` until independent retest, QA_FULL, UAT, and production approval pass. |
| Keycloak | `26.4.7` local smoke | Current upstream is [26.7.0](https://www.keycloak.org/2026/07/keycloak-2670-released). [GHSA-j97h-3f8r-mrjr](https://github.com/keycloak/keycloak/security/advisories/GHSA-j97h-3f8r-mrjr) and [GHSA-f5p5-6xmx-p252](https://github.com/keycloak/keycloak/security/advisories/GHSA-f5p5-6xmx-p252) affect versions below 26.6.4. Feature applicability is not assumed; upgrade the smoke runtime and rerun identity tests. |
| OPA | `1.11.1-static` local smoke | Current upstream is [1.19.0](https://github.com/open-policy-agent/opa/releases/tag/v1.19.0), released 2026-07-30. Version drift is not itself a vulnerability; use archived behavior docs and current advisories, then retest default-deny, signed bundle, rollback, and failure behavior. |
| step-ca | `hexshield/step-ca:0.30.2-go1.26.2-s17c` built from pinned step-ca/step modules | [0.30.2 is current](https://github.com/smallstep/certificates). [GO-2026-4870](https://pkg.go.dev/vuln/GO-2026-4870) affects TLS 1.3 in Go releases before 1.25.9 and from 1.26.0 through 1.26.1. HXV1-M2-017 rebuilds `step-ca` from `github.com/smallstep/certificates` `v0.30.2` and `step` from `github.com/smallstep/cli` `v0.30.2` with Go 1.26.2, proves built-image metadata, and passes CP2 issuance/restart replay. HXV1-M2-018 removes the unused affected `step-kms-plugin` binary and the pinned Syft/Trivy/Grype rescan reports zero GO-2026-4870/CVE-2026-32283 rematches. HXV1-M2-019 proves rebuilt-image renewal runtime behavior with renewed SDS served-serial rotation and invalid-renewed-material NACK retention. HXV1-M2-020 proves the bounded upstream Go multiple-KeyUpdate regression plus final step-ca/step binary metadata. `HS-SEC-0026` remains `FIXING` until independent QA/UAT and production approval pass. Apply the [production CA guidance](https://smallstep.com/docs/step-ca/certificate-authority-server-production/) for offline root, protected intermediates/account keys, least-privilege provisioners, backup, rotation, and revocation. |
| Grafana / Alpine | `11.3.1` / `3.20.3` | [Grafana's support table](https://grafana.com/docs/grafana/latest/upgrade-guide/when-to-upgrade/) marks 11.3.x unsupported after 2025-07-22, and [Alpine's release table](https://www.alpinelinux.org/releases/) ended standard 3.20 support on 2026-04-01. Current Grafana release is [13.1.1](https://github.com/grafana/grafana/releases/tag/v13.1.1); select and compatibility-test a supported immutable replacement rather than inferring exploitability from age. |
| Prometheus / Alertmanager | `2.55.1` / `0.27.0` | Current upstream releases retrieved from the primary release records are [Prometheus 3.13.2](https://github.com/prometheus/prometheus/releases/tag/v3.13.2) and [Alertmanager 0.33.1](https://github.com/prometheus/alertmanager/releases/tag/v0.33.1). Version drift is candidate maintenance debt; validate each advisory against the configured scrape, rule, and alert paths. |
| OpenTelemetry Collector Contrib | `0.115.1` | Current upstream release is [0.157.0](https://github.com/open-telemetry/opentelemetry-collector-releases/releases/tag/v0.157.0). Review breaking changes and enabled receiver/exporter components, then rescan and retest the exact immutable replacement. |
| Node runtime toolchain | `hexshield/node-runtime:0.17.2-s17c` built from the digest-pinned `node:24-alpine` base | Service commands invoke Node rather than npm. HXV1-M2-014 hides the global npm tree with noexec tmpfs in every rendered Node service and adds `npm run qa:node-runtime-tooling`. HXV1-M2-015 removes npm/npx/yarn/pnpm/corepack from the HexShield runtime image and `npm run qa:node-runtime-tooling:runtime` passes Docker-backed probes for all 11 rendered Node services; CP2 issuance and CP3 public-interface runtime smokes also pass on the custom image. HXV1-M2-016 adds `npm run qa:node-runtime-image:rescan`; pinned Syft reports zero package-manager components, Trivy reports zero vulnerabilities and zero secret candidates, and Grype reports zero package-manager-related matches for `HS-SEC-0029`, moving the finding to `FIXED_DEV`. Grype still reports one high unrelated base-image match, tracked as separate supply-chain advisory debt. |
| PostgreSQL | `16.14`, runtime-inspected from pinned `postgres:16-alpine@sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777` | The inspected minor matches the current PG16 minor in the [official versioning record](https://www.postgresql.org/support/versioning/), 2026-05-14. Continue verified TLS, role separation, safe `search_path`, advisory review, backup/PITR, and restore drills. |
| Docker | Engine 29.5.3; Compose 5.1.4 | Apply [Docker Engine 29 guidance](https://docs.docker.com/engine/release-notes/29/): non-root, default seccomp/LSM, capabilities dropped, no host namespaces/socket, read-only roots, PID/resource limits, scoped networks, and secret mounts. |
| SLSA | [1.2](https://slsa.dev/spec/v1.2/) | Adopt explicit Build and Source track targets; do not claim a level without all evidence. |
| SBOM | [CycloneDX 1.7](https://cyclonedx.org/specification/overview/) or [SPDX 3.0.1](https://spdx.github.io/spdx-spec/v3.0.1/) | SEC-M1 generated a pinned Syft CycloneDX 1.7 source inventory, but it is not release-integrated completeness or provenance evidence. The existing release inventory remains bespoke and must not be called a standard SBOM. |
| Sigstore/Cosign | [Cosign 3.1.2](https://github.com/sigstore/cosign/releases) | Air-gapped deployment requires offline-verifiable key-backed bundles/trust roots or an approved private service. |

## SEC-M1 open-source scanner pinset

Every container below is pinned by immutable digest. `EXECUTED` means the named
bounded scan ran on 2026-08-03; it is not a blanket pass or finding closure.
Retained evidence is the sanitized aggregate at
`evidence/security/scanners/SEC-M1-SCANNER-SUMMARY.json`, classified
`LOCAL_AUTOMATED_PARTIAL`.

| Tool | Exact pin and freshness input | SEC-M1 status and bounded result |
| --- | --- | --- |
| Semgrep CE 1.172.0 | `semgrep/semgrep@sha256:65dcd4408adda7c183a6b4550cb1e9b19f7f627a6fbb7e0559bd466bedc44d7b`; `semgrep/semgrep-rules` commit `40b8c63f75dc7c22c8a77482d73bfb864b146f7e` | `EXECUTED`: 492 tracked files, 319 rules, 98 results (36 informational and 62 warning), and one syntax warning. Review mapped all returned results to false positives, compatibility warnings, or bounded audit cases rather than a new confirmed weakness; the syntax warning leaves coverage incomplete. |
| Gitleaks 8.30.1 | `zricethezav/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f` | `EXECUTED` against full Git history: 15 generic-API-key results—13 historical test/fixture paths and two current intentional test inputs. Output was 100% redacted before retention; no new confirmed secret exposure was established. |
| TruffleHog 3.96.0 | `trufflesecurity/trufflehog@sha256:aa821cf4ace8861c7d096d83818cdf7bb9719028a52d37a52eaad44086a52577`; offline, update disabled, provider verification disabled | `EXECUTED`: two unverified URI candidates, both in historical test files. `Raw` and `RawV2` were removed before persistence; no new confirmed secret exposure was established. |
| Trivy 0.73.0 | `aquasec/trivy@sha256:7cced7cae583819fc7806d4cbc0dbbc7cad18b99f7d3e235192e6da8c091045c`; DB OCI `sha256:3d9ac2dcf97e923fad3065ddb2262b0790426a7f87b3ec06b70462dc7b5ddc6a`; checks OCI `sha256:a55ef4122a1683407bb0f85cbfa95b5b4622376292463b908f71230ae1534b02`; DB updated `2026-08-03T14:43:04.772935128Z`; DB file `sha256:5dce6a7b7d6596c8595a11f14a6f1ae6406bc4b1ed31dc6f6f3fe0494faa6ba7`; downloaded policy metadata `sha256:1583562f8b90ed2a071b99f0e5ffff6b57e4ceb6ca3e4796577b4e6a339eb74c`; Java DB OCI `sha256:8a8e6f28332f81c09f8cd575f8fda8b1c30fb5fe4c30f7f55ce06a01a6cc93c7`; Java DB updated `2026-08-03T01:24:02.348348214Z`; Java DB file `sha256:37d20897c8027d1831285676276e1142dd97446bd9d6989db532583b32dcf91c` | `EXECUTED` offline source filesystem scan: zero vulnerability results, one low-severity `DS-0026` Dockerfile-healthcheck result, and zero secret candidates. Review rejected `DS-0026` for the deployed reference because Compose defines the step-ca health check. Ten exact image scans—eight Compose-runtime images plus the Keycloak and OPA smoke images—are detailed in the audit/test matrix and require advisory triage. |
| Grype 0.116.1 | `anchore/grype@sha256:1e71065c0a4cff3e6bd3b8add525ffac4343eb4971694eb90a31cf6d4d3e85db`; DB schema 6.1.9 built `2026-08-03T07:21:25Z`; snapshot source `sha256:f262605b2343e2e6dd336f8def08eb60fc6f89932a14d3831c40e7b9ed7e9396`; local DB `sha256:5bb0025881e5b53ffefd74627399145b3a488febfd6f01ea067cfbcb891e7a79` | `EXECUTED` offline source-directory scan: zero findings. Runtime-image results are detailed in the audit/test matrix and require advisory triage. |
| OSV-Scanner 2.4.0 | `ghcr.io/google/osv-scanner@sha256:5116601dedc01c1c580eb92371883ec052fc4c13c3fbc109d621a63ac416d475`; live `osv.dev` API retrieval on 2026-08-03 | `EXECUTED` against `package-lock.json`: 98 packages and zero results. The live advisory source is mutable and this is not a reproducible frozen-database result. |
| Syft 1.50.0 | `anchore/syft@sha256:1288ea4c8b38767b4e620c1e312c8cb26b6e887a99b4f07ab6cd19fc6f225026`; CycloneDX 1.7 output `sha256:98b2c5ada47bed56ffd956632b39bc3e759a236c05092f9ea8ae946140735678` | `EXECUTED`: 96 components (95 library and one file) and 47 dependency relationships. This is useful source inventory but not proof of the release, images, Helm content, offline artifacts, provenance, or root-graph completeness. |
| Cosign 3.1.2 | `gcr.io/projectsigstore/cosign@sha256:d91bc4e7e95e8d2f549c747a72dc174f90579e410a1695f57f686674f84ce849` | `PINNED_AVAILABLE_NOT_EXECUTED`; production artifact verification remains `BLOCKED_EXTERNAL` on approved trust roots, identity policy, signing custody, and bundles. |
| ZAP 2.17.0 | `ghcr.io/zaproxy/zaproxy@sha256:8d387b1a63e3425beef4846e39719f5af2a787753af2d8b6558c6257d7a577a2` | `PINNED_AVAILABLE_NOT_EXECUTED`; bounded project-local dynamic scan remains SEC-M2 work. |
| testssl.sh 3.2.4 | `drwetter/testssl.sh@sha256:c1a54a31bb596e09f79f91823468512e9c0794eb522340ff228875971514695c` | `PINNED_AVAILABLE_NOT_EXECUTED`; exact project-owned TLS endpoint must be established first. |
| h2spec 2.6.0 | `summerwind/h2spec@sha256:5f4a65c30cae8569558ced048b4bfe0dcf01a221e36767ae504ccd8348a7aeb0` | `PINNED_AVAILABLE_NOT_EXECUTED`; exact project-owned HTTP/2 endpoint must be established first. |

## Component operational security guidance

The links below are living official guidance retrieved on 2026-08-03. They are
not additional component version pins. The final column records HexShield's
derived control, which remains subject to repository and runtime verification.

| Component and topic | Authoritative official guidance | Derived HexShield control |
| --- | --- | --- |
| Envoy security, xDS, SDS, TLS, admin, and routing | [Threat model](https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/security/threat_model), [xDS configuration](https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/operations/dynamic_configuration), [SDS](https://www.envoyproxy.io/docs/envoy/latest/configuration/security/secret), [TLS](https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/security/ssl), [admin interface](https://www.envoyproxy.io/docs/envoy/latest/operations/admin), and [route matching](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_conn_man/route_matching) | Authenticate and encrypt xDS/SDS; bind every response, ACK/NACK, node, resource, version, nonce, and last-known-good promotion; use mTLS or a protected local socket for SDS; enforce exact trust/SAN/SNI/authority and no default application route; bind admin to an isolated loopback or management boundary with an explicit path allowlist; configure bounded overload, watermark, timeout, and circuit-breaker behavior. Treat control-plane-derived configuration as untrusted input. |
| Keycloak security, administration, applications, upgrades, and advisories | [Server Administration Guide](https://www.keycloak.org/docs/latest/server_admin/), [securing applications and services](https://www.keycloak.org/securing-apps/overview), [Upgrading Guide](https://www.keycloak.org/docs/latest/upgrading/), and [security policy and advisories](https://www.keycloak.org/security) | Isolate administration endpoints and roles; use precise client types, redirect URIs, web origins, scopes, audiences, and session/revocation policy; require TLS and full OIDC validation; review advisories before every release; back up and test supported upgrade paths, then replay login, logout, revocation, key-rollover, and session tests. |
| OPA security, Envoy authorization, bundles, discovery, and signing | [Security](https://www.openpolicyagent.org/docs/security), [OPA-Envoy plugin](https://www.openpolicyagent.org/docs/envoy), [bundles and signing](https://www.openpolicyagent.org/docs/management-bundles), and [discovery](https://www.openpolicyagent.org/docs/management-discovery) | Protect remote APIs with TLS/mTLS, authentication, and least authorization, or keep them on an isolated local boundary; deny undefined or non-true decisions; provide complete Envoy authorization input and fail closed on timeout/error; verify exact signed bundle membership, digest, key, and scope before activation; sign discovery because it can change verification keys; retain only a previously verified policy on failed verification or activation, with bounded staleness. |
| step-ca ACME and provisioners | [ACME basics](https://smallstep.com/docs/step-ca/acme-basics/), [provisioners](https://smallstep.com/docs/step-ca/provisioners/), and [production CA guidance](https://smallstep.com/docs/step-ca/certificate-authority-server-production/) | Serve ACME over authenticated TLS; allow only approved provisioners, identifier types, challenges, SANs, algorithms, and validity; bind account, order, authorization, challenge, CSR, and finalize state; protect account, provisioner, intermediate, and root keys; authorize before issuance; use only scoped HexDNS Manager DNS-01 operations with exact idempotent cleanup; test concurrent renewal, backup, recovery, rotation, and revocation. |
| PostgreSQL security, TLS, roles, privileges, and backup | [Server TLS](https://www.postgresql.org/docs/current/ssl-tcp.html), [client TLS verification](https://www.postgresql.org/docs/current/libpq-ssl.html), [database roles](https://www.postgresql.org/docs/current/database-roles.html), [privileges](https://www.postgresql.org/docs/current/ddl-priv.html), and [backup and restore](https://www.postgresql.org/docs/current/backup.html) | Require server TLS and client `verify-full` identity validation; require mTLS for administrative and other high-trust paths; restrict network and `pg_hba.conf` access; separate owner, migration, runtime, audit, and backup roles with least privilege and a safe `search_path`; protect backup confidentiality and integrity; execute restore and PITR drills. |
| Docker rootless operation and container hardening | [Engine security](https://docs.docker.com/engine/security/), [rootless mode](https://docs.docker.com/engine/security/rootless/), [seccomp](https://docs.docker.com/engine/security/seccomp/), [resource constraints](https://docs.docker.com/engine/containers/resource_constraints/), and [Compose secrets](https://docs.docker.com/compose/how-tos/use-secrets/) | Qualify rootless mode or an approved user-namespace boundary; run non-root, drop capabilities, set no-new-privileges, retain an approved seccomp/LSM profile, use read-only roots and bounded writable mounts, forbid privileged/host namespaces and the Docker socket, apply memory/CPU/PID limits, segment networks, mount secrets only to intended services, and deploy immutable image digests. |

## Freshness and evidence limits

- `npm audit --omit=dev` was current at execution on 2026-08-03 and reported no
  known production dependency advisories. It does not cover container OS packages.
- Semgrep, Gitleaks, TruffleHog, Trivy, Grype, OSV-Scanner, and Syft ran from the
  immutable pins above. Their outputs remain triage inputs, not blanket passes.
- Gitleaks retained only 100%-redacted fields. TruffleHog was offline with
  provider verification disabled and omitted `Raw` and `RawV2`. Other raw
  scanner output stayed in a mode-700 temporary directory and only allowlisted
  metadata and aggregate counts entered repository evidence.
- The OSV result used a live mutable advisory source. Re-execution can differ;
  the retrieval date must accompany the result.
- Trivy vulnerability-DB, checks/policy, and Java-DB provenance plus the Grype
  timestamps and hashes make the executed snapshots identifiable, but
  HexShield has not yet defined a maximum-age/expiry policy or obtained an
  independent freshness attestation. They provide time-bounded snapshot
  evidence, not continuous current assurance.
- Cosign, ZAP, testssl.sh, and h2spec have exact immutable pins but no retained
  verification or dynamic-target result; each is
  `PINNED_AVAILABLE_NOT_EXECUTED`.
- Scanner output is triage input. A finding is confirmed only after reachable
  source/runtime evidence or an executed safe reproduction.
- Vendor/advisory sources are rechecked on every release and at least monthly.
