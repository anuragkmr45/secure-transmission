# 08 - Open-source Evaluation and Licensing Notes

## 1. Purpose

This document evaluates open-source DNS components that can be used to build a branded on-premises/air-gapped DNS product. It also explains productization and licensing concerns.

This is not legal advice. Have counsel review all redistribution, modification, attribution, source-offer, and branding requirements before shipping commercially.

## 2. Recommended productization approach

Do not simply rename open-source DNS software and ship it as if it is original proprietary software. Instead:

```text
HexDNS Airgap = your proprietary/branded management platform
PowerDNS/Unbound/dnsdist/etc. = bundled open-source DNS engines
```

Your differentiated product layer:

- Branded UI.
- API and CLI.
- RBAC.
- Audit.
- Approval workflow.
- DNS validation.
- Offline installer.
- HA automation.
- Backup/restore.
- Node agent.
- Monitoring dashboards.
- Support bundle.
- Air-gap upgrade process.
- Commercial support.

Open-source engine notices must remain clear and compliant.

## 3. Component evaluation matrix

| Component | Role | Strengths | Weaknesses / watchouts | Recommendation |
|---|---|---|---|---|
| PowerDNS Authoritative | Authoritative DNS | API-friendly, DB backends, productizable, PostgreSQL support | GPL obligations; operational expertise required | Best MVP authoritative engine if license strategy is accepted |
| Unbound | Recursive/caching resolver | Mature, validating, caching, BSD license, DoT/DoH support | Not authoritative-focused | Best MVP resolver |
| dnsdist | DNS edge/load balancer | DNS-aware LB, metrics, ACLs, DoT/DoH/DoQ support | GPL obligations; Lua config complexity | Best edge layer |
| BIND 9 | Authoritative/recursive | Mature, widely known, MPL 2.0, very feature-rich | Less API/product-friendly if using zone files; should separate roles | Strong fallback/enterprise option |
| NSD | Authoritative | Fast, authoritative-only, simple | Less dynamic product backend | Consider for high-performance auth-only mode |
| Knot DNS | Authoritative | High performance, modern | More specialized; team familiarity may vary | Consider as future alternative engine |
| CoreDNS | Plugin-based DNS | Great for Kubernetes/custom plugins, Apache 2.0 | Not ideal as full enterprise DNS/IPAM product by itself | Use for Kubernetes integration or custom plugin scenarios |
| Technitium DNS | All-in-one DNS product | Fast demo, UI exists, open-source | More like a complete DNS product; rebranding/modification/legal complexity | Good lab demo, not primary white-label foundation |

## 4. Recommended stack

### Preferred MVP stack

```text
PowerDNS Authoritative + PostgreSQL
Unbound
PowerDNS dnsdist
HexDNS Manager + Agent
PostgreSQL control plane
```

This is the most product-friendly stack because PowerDNS Authoritative has database backends and HTTP API support, while Unbound and dnsdist handle recursive DNS and DNS edge roles cleanly.

### License-sensitive fallback stack

```text
BIND 9
Unbound
dnsdist or CoreDNS edge/custom layer
HexDNS Manager + Agent
```

BIND's MPL 2.0 license may be simpler for some proprietary product strategies than GPL components, but the product must build more custom management around zone files or BIND automation.

## 5. Component notes

### 5.1 PowerDNS Authoritative

Best fit:

- Product UI-driven authoritative DNS.
- PostgreSQL-backed zones.
- API-based management.
- DNSSEC future.

Key official capabilities:

- PowerDNS Authoritative supports backends, including dynamic/database backends.
- Its built-in webserver exposes a JSON/REST API for functions including statistics, zone content, metadata, and DNSSEC key material.
- The Generic PostgreSQL backend has a documented schema and supports primary/secondary operations.

Product usage pattern:

```text
HexDNS Manager -> desired state -> PowerDNS API/DB adapter -> PowerDNS Authoritative -> zone transfer to secondaries
```

Watchouts:

- GPL obligations for redistribution/modification.
- Be careful with direct DB writes vs API calls; define one consistent adapter strategy.
- Need backup strategy for both control-plane DB and PowerDNS backend DB if separate.

### 5.2 Unbound

Best fit:

- Recursive/caching resolver.
- DNSSEC validation.
- Private-zone resolution.
- Strict air-gap resolver mode.
- Future DoT/DoH/DoQ support where compiled/supported.

Product usage pattern:

```text
Client -> dnsdist -> Unbound -> internal authoritative zones
```

Strict air-gap pattern:

```text
corp.internal.       -> internal auth servers
10.in-addr.arpa.     -> internal auth servers
unknown public names -> REFUSED or policy response
```

Watchouts:

- Avoid unexpected public recursion in air-gapped environments.
- Tune cache and thread settings after load testing.
- DoQ support may depend on build options/libraries.

### 5.3 dnsdist

Best fit:

- DNS edge/VIP layer.
- Load balancing resolver backends.
- ACL and rate limiting.
- Metrics.
- Future DoT/DoH/DoQ termination.

Product usage pattern:

```text
Clients -> dnsdist site VIP -> resolver backend pool
```

Watchouts:

- Config is powerful but Lua/YAML may need careful templating.
- Secure DNS listeners require certificate lifecycle management.
- Keep DNS edge config simple in MVP.

### 5.4 BIND 9

Best fit:

- Customers who already standardize on BIND.
- Environments requiring a very familiar DNS server.
- License-sensitive alternatives.

Watchouts:

- If used as backend, decide whether the product generates zone files, uses dynamic update, or integrates through management channels.
- Keep authoritative and recursive roles separated in production.

### 5.5 CoreDNS

Best fit:

- Kubernetes integration.
- Custom DNS plugins.
- Service discovery use cases.
- Lightweight forwarding/proxying.

Watchouts:

- Do not assume CoreDNS alone replaces an enterprise DNS management plane.
- Great adjunct; not necessarily the main authoritative DNS product backend.

## 6. Licensing strategy

### 6.1 General rules

- Keep a component inventory.
- Track exact version and license.
- Include license texts.
- Include copyright notices.
- Include source links or source-offer instructions where required.
- Avoid modifying GPL components unless prepared to satisfy source disclosure obligations for those modifications.
- Separate your proprietary management code from GPL engine code via process boundaries and standard APIs where possible.
- Do legal review before commercial distribution.

### 6.2 Product boundary recommendation

Use process boundaries:

```text
HexDNS Manager proprietary service
  communicates with
PowerDNS/Unbound/dnsdist processes via documented APIs/config/files
```

Avoid statically linking GPL libraries into proprietary code unless legally reviewed.

### 6.3 Open-source notices page

UI should include:

```text
Settings -> About -> Open Source Notices
```

Fields:

- Component.
- Version.
- License.
- Copyright.
- Source URL or source-offer path.
- Build hash.
- SBOM link.

### 6.4 Bundle contents

Every offline bundle should include:

```text
licenses/
sbom.spdx.json
component-manifest.yaml
source-offer.txt
checksums.txt
signature.sig
```

## 7. Rebranding and naming constraints

You can brand your platform, installer, UI, docs, and management services. Be careful about:

- Removing open-source copyright notices.
- Misrepresenting open-source components as proprietary original work.
- Using upstream trademarks/logos in a way that implies endorsement.
- Modifying upstream software and hiding the modification.
- Failing to provide source where required.

Recommended naming pattern:

```text
Product: HexDNS Airgap
Bundled components: PowerDNS Authoritative, Unbound, dnsdist, PostgreSQL, etc.
```

## 8. SBOM and vulnerability management

### 8.1 Build-time requirements

- Generate SBOM for every release.
- Scan OS packages and container images.
- Scan Go/Node dependencies.
- Track DNS engine versions.
- Record source commit/build hash.

### 8.2 Release-time requirements

- Include SBOM in bundle.
- Include human-readable component list.
- Include vulnerability triage notes for accepted risks.
- Sign bundle.
- Sign checksums.

### 8.3 Post-release requirements

- Monitor upstream security advisories.
- Maintain offline advisory process.
- Provide patched bundles.
- Provide upgrade notes.
- Provide emergency hotfix path.

## 9. Component source references

### PowerDNS

- PowerDNS Authoritative documentation: https://doc.powerdns.com/authoritative
- PowerDNS Authoritative HTTP API: https://doc.powerdns.com/authoritative/http-api
- PowerDNS zones API: https://doc.powerdns.com/authoritative/http-api/zone.html
- PowerDNS PostgreSQL backend: https://doc.powerdns.com/authoritative/backends/generic-postgresql.html
- PowerDNS/dnsdist license page: https://www.dnsdist.org/common/license.html

### Unbound

- Unbound about: https://www.nlnetlabs.nl/projects/unbound/about/
- Unbound DoH docs: https://unbound.docs.nlnetlabs.nl/en/latest/topics/privacy/dns-over-https.html
- Unbound DoQ docs: https://unbound.docs.nlnetlabs.nl/en/latest/topics/privacy/dns-over-quic.html
- Unbound config docs: https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound.conf.html

### dnsdist

- dnsdist overview: https://www.dnsdist.org/
- dnsdist DoH docs: https://www.dnsdist.org/guides/dns-over-https.html
- dnsdist DoQ docs: https://www.dnsdist.org/guides/dns-over-quic.html
- dnsdist TLS certificate management: https://www.dnsdist.org/advanced/tls-certificates-management.html

### BIND

- ISC BIND page: https://www.isc.org/bind/
- BIND 9 docs: https://bind9.readthedocs.io/
- BIND license info: https://bind9.net/

### Standards

- RFC 7858 DNS-over-TLS: https://datatracker.ietf.org/doc/html/rfc7858
- RFC 8484 DNS-over-HTTPS: https://datatracker.ietf.org/doc/html/rfc8484
- RFC 9250 DNS-over-QUIC: https://datatracker.ietf.org/doc/html/rfc9250
- RFC 2845 TSIG: https://datatracker.ietf.org/doc/html/rfc2845
- RFC 4033 DNSSEC intro: https://datatracker.ietf.org/doc/html/rfc4033
- IANA special-use domain names: https://www.iana.org/assignments/special-use-domain-names
- ICANN `.internal` private-use proceeding: https://www.icann.org/en/public-comment/proceeding/proposed-top-level-domain-string-for-private-use-24-01-2024

## 10. Recommended legal/compliance checklist

Before shipping:

- [ ] Legal confirms redistribution obligations for every component.
- [ ] GPL/MPL/BSD/Apache obligations mapped.
- [ ] Upstream trademarks reviewed.
- [ ] Open-source notices page complete.
- [ ] SBOM complete.
- [ ] Source-offer process complete where needed.
- [ ] Modified upstream source, if any, archived and releasable.
- [ ] Customer EULA does not conflict with OSS licenses.
- [ ] Commercial support terms distinguish your product support from upstream warranties.
- [ ] Vulnerability response process documented.

## 11. Final recommendation

For fastest product launch:

```text
Ship HexDNS Airgap v1.0 with:
  PowerDNS Authoritative + PostgreSQL
  Unbound
  dnsdist
  HexDNS Manager UI/API
  HexDNS Node Agent
  Offline signed bundle
  SBOM + OSS notices
```

Keep BIND as a supported alternative or future backend adapter for customers who require it.
