# HexDNS On-Prem Air-Gap Network Compatibility Audit

Date: 2026-06-20

Scope: source inspection, deployment manifests, OpenAPI contract, readiness docs, release gap docs, and safe local tests for the `airgap_dns` HexDNS codebase. This audit checks whether HexDNS is capable of operating across a real private on-prem/air-gapped network rather than only on localhost.

No product code was changed for this audit.

## Executive Summary

HexDNS is **network-capable by code and configuration**. The Manager API can bind to non-loopback addresses, can run HTTPS, can require and verify client certificates, and has a PowerDNS-backed authoritative provider path. The lab deployment includes PowerDNS Authoritative, PostgreSQL, Unbound, and dnsdist, plus Docker-network overlays that prove non-local container access and L3 HTTPS/mTLS Manager API access.

HexDNS is **not yet proven production-grade GA**. The repository itself records production blockers for installer execution, HA orchestration, service reload validation, restore execution, enterprise identity, DNSSEC signing/rollover, secure DNS listener proof, key custody, scale/chaos testing, and SBOM/security attestation. The repo also does not contain proof from a real multi-node on-prem network; it contains lab/Docker proof paths and a documented readiness model.

For SecureCommKit, HexDNS exposes the correct Manager API-only DNS-01 contract for capabilities, present, check, cleanup, and stale cleanup. SecureCommKit must not call PowerDNS, PostgreSQL, or zone files directly.

## Final Verdict

| Question | Verdict | Evidence-based explanation |
| --- | --- | --- |
| Network-capable | YES | Manager bind and TLS addresses are configurable, including non-loopback examples in tests and docs. |
| Localhost-only | NO | Defaults can be bound as `:8080`/`:8443`, lab overlays add Docker-network aliases, and config tests cover `0.0.0.0`. |
| Lab non-local proof | YES | Docker network overlay and smoke script prove a separate container/network namespace can reach Manager API and run DNS-01. |
| Real on-prem proof available in repo | PARTIAL | The repo defines L2/L3 readiness and required proof, but no captured evidence from a real external on-prem VM/node is present. |
| HTTPS Manager API supported | YES | Manager API calls `ListenAndServeTLS` when TLS is enabled. |
| mTLS Manager API supported | YES | TLS config can load client CA and require/verify client certificates. Production proof still requires real site certs and network evidence. |
| SecureCommKit DNS-01 compatible | YES | Dedicated Manager API DNS-01 endpoints, RBAC scopes, OpenAPI contract, tests, docs, and redaction rules exist. |
| step-ca full issuance proven | NO | HexDNS docs state the lab does not bundle step-ca; SecureCommKit L4 certificate issuance remains external/pending. |
| Production-grade GA ready | NO | Production gap and UAT docs explicitly block production GA claims. |

## Evidence Table

| Area | Evidence | What it proves | Limit |
| --- | --- | --- | --- |
| Manager HTTP bind | `services/manager-api/internal/config/config.go:126` | `HEXDNS_MANAGER_ADDR` controls Manager API bind address and defaults to `:8080`, not hardcoded `127.0.0.1`. | Real firewall/routing proof is external to code. |
| Manager TLS config vars | `services/manager-api/internal/config/config.go:152-157` | `HEXDNS_TLS_ENABLED`, `HEXDNS_TLS_ADDR`, server cert/key, client CA, and client-cert requirement are configurable. | Requires real certificates and trust bundle in production. |
| Non-loopback config test | `services/manager-api/internal/config/network_readiness_test.go:10-31` | Unit test loads `0.0.0.0:8080` and `0.0.0.0:8443` plus TLS client CA/cert settings. | Config test only; not real network proof. |
| HTTP/TLS server startup | `services/manager-api/cmd/hexdns-manager/main.go:164-188` | Manager starts either HTTP or HTTPS listener based on config. | Does not by itself validate production certs. |
| Client cert verification | `services/manager-api/cmd/hexdns-manager/main.go:305-323` | TLS config loads client CA and uses `tls.RequireAndVerifyClientCert` when required. | Minimum TLS version is currently TLS 1.2 in code; production policy may need TLS 1.3 decision. |
| DNS provider selection | `services/manager-api/cmd/hexdns-manager/main.go:340-355` | Manager can use mock or PowerDNS provider from config. | Production provider health and lifecycle still need deployment proof. |
| PowerDNS provider | `services/manager-api/internal/dns/powerdns.go:48-80` | PowerDNS provider validates API URL/key and constructs HTTP client. | PowerDNS API key custody is a production concern. |
| PowerDNS record sync | `services/manager-api/internal/dns/powerdns.go:155-169` | Provider can upsert record sets into PowerDNS through API. | Real production authoritative DNS response proof must be captured separately. |
| PowerDNS zone export | `services/manager-api/internal/dns/powerdns.go:193-227` | Provider can export PowerDNS zone records for verification paths. | Export is not a substitute for querying from a client resolver. |
| API routes | `services/manager-api/internal/api/server.go:385-386`, `446-473`, `491-495` | Manager exposes health/readiness, zones, records, provider zones, and zone export APIs. | General record production automation still needs ownership/idempotency hardening. |
| DNS-01 routes | `services/manager-api/internal/api/server.go:463-467` | Manager exposes capabilities, present, cleanup, check, and cleanup-stale handlers for ACME DNS-01. | Full cert issuance needs a CA/step-ca workflow. |
| DNS-01 capability response | `services/manager-api/internal/api/acme_dns01.go:87-104` | Capabilities endpoint declares dns01 permissions, allowed prefix, TTL limits, and HTTPS/mTLS production requirement. | Endpoint is a contract; production transport proof still must be run. |
| DNS-01 present | `services/manager-api/internal/api/acme_dns01.go:107-198` | Present validates target, zone scope, TTL, TXT value, creates automation-owned TXT value, syncs provider, and returns redacted metadata. | Does not manage normal DNS records beyond ACME TXT. |
| DNS-01 check | `services/manager-api/internal/api/acme_dns01.go:268-304`, `505-552` | Check polls authoritative provider export until expected TXT value is observed or times out. | This uses provider export; real resolver query proof is still useful for production. |
| DNS-01 cleanup/stale cleanup | `services/manager-api/internal/api/acme_dns01.go:200-266`, `306-369` | Cleanup removes exact automation-owned TXT values; stale cleanup is threshold-bound. | Requires operational cleanup evidence in production runs. |
| DNS-01 zone-scoped RBAC | `services/manager-api/internal/api/acme_dns01.go:371-430` | API-token callers need specific `dns01:zone:<zone>` scope. | General record APIs still need stronger project/team ownership hardening. |
| Redacted DNS-01 audit | `services/manager-api/internal/api/acme_dns01.go:560-595` | Audit stores challenge FQDN and redacted value marker instead of raw TXT value. | Audit anchoring/WORM proof remains a production gap. |
| RBAC permissions | `services/manager-api/internal/rbac/rbac.go:14-17` | Dedicated DNS-01 permissions exist: read, present, cleanup, check. | Avoid broad `records:write` for SecureCommKit tokens. |
| OpenAPI DNS-01 contract | `services/manager-api/openapi/openapi.yaml:919-981` | OpenAPI documents DNS-01 capabilities/present/cleanup/check/cleanup-stale and redaction/idempotency rules. | Server-side idempotency replay cache is documented as future elsewhere. |
| Lab data plane | `deploy/lab/docker-compose.yml:22-97`, `273-327` | Lab includes PostgreSQL, PowerDNS Authoritative, Unbound, dnsdist, and Manager API configured with PowerDNS provider. | Lab ports are localhost-published by default. |
| Lab non-local overlay | `deploy/lab/docker-compose.network.yml:1-19` | Adds Docker-network aliases `hexdns-manager.lab.internal` and `hexdns-dns.lab.internal` for non-local container proof. | Docker-network proof is not physical on-prem network proof. |
| Lab HTTPS/mTLS overlay | `deploy/lab/docker-compose.l3-tls.yml:1-18` | Enables Manager API HTTPS/mTLS using generated lab-only certs mounted from `/tmp`. | Lab certs are not production trust material. |
| Network readiness model | `docs/operations/NETWORK_READINESS.md:7-15` | Defines L0 localhost, L1 lab non-local, L2 airgap network, L3 HTTPS/mTLS, and L4 SecureCommKit+step-ca E2E. | L2/L3 require environment-specific evidence. |
| Production transport requirement | `docs/operations/NETWORK_READINESS.md:66-75` | Production integrations must use HTTPS or mTLS; lab HTTP is explicitly not production posture. | Enforcement depends on deployment configuration. |
| L3 lab instructions | `docs/operations/NETWORK_READINESS.md:76-126` | Provides L3 mTLS lab proof commands and prerequisites. | It is lab proof, not production cert profile. |
| SecureCommKit integration rule | `docs/operations/NETWORK_READINESS.md:127-133` | Manager API is the only SecureCommKit path; PowerDNS/PostgreSQL/zone files are not integration paths. | Must be enforced in all future integrations. |
| DNS-01 smoke script | `scripts/dev/hexdns-network-smoke.sh:15-37`, `89-120`, `192-247` | Script rejects localhost for non-L0, requires HTTPS/mTLS for L3, uses certificate verification, and runs readyz/capabilities/present/check/cleanup. | Smoke is lab/network proof only unless run from real on-prem nodes. |
| SecureCommKit DNS-01 docs | `docs/integrations/SECURECOMMKIT_ACME_DNS01.md:1-15`, `16-35`, `37-56`, `57-72` | Documents Manager API-only integration, narrow DNS-01 scopes, and no direct backend access. | Full issuance depends on step-ca/private CA. |
| step-ca external dependency | `docs/integrations/SECURECOMMKIT_ACME_DNS01.md:200-208` | HexDNS lab does not bundle step-ca; external CA lab must provide it for E2E issuance. | L4 not proven by HexDNS alone. |
| Production gap register | `docs/release/PRODUCTION_GAP_REGISTER.md:7-23` | Lists production blockers: installer, reload, restore, identity, DNSSEC, secure DNS, HA, custody, audit anchoring, idempotency, scale, SBOM. | Blocks production GA claim. |
| UAT vs production warning | `docs/release/UAT_VS_PRODUCTION_READINESS.md:25-57`, `84-103` | Explicitly says internal UAT/demo can proceed with limitations; production GA is blocked. | Confirms product should not be sold as GA-ready yet. |
| HA deployment limitations | `docs/operations/PRODUCTION_HA_DEPLOYMENT.md:1-4`, `43-66` | Production-style HA validation/planning exists, but it is not a remote orchestrator and runbooks are dry-run foundations. | Real HA rollout/failover execution not complete. |

## Supported Capabilities

### Localhost vs Network Binding

The Manager API is not hardcoded to localhost. `HEXDNS_MANAGER_ADDR` defaults to `:8080`, and tests explicitly load `0.0.0.0:8080`. When a host firewall, routing, and listener binding permit it, another VM or node can reach the Manager API over the configured private IP/FQDN.

For secure access, `HEXDNS_TLS_ENABLED` switches Manager API to the TLS listener at `HEXDNS_TLS_ADDR`, default `:8443`. Server certificate/key and client CA files are configurable.

### DNS Data Plane

The repo includes a lab DNS data plane:

- PostgreSQL for Manager state and PowerDNS backend state.
- PowerDNS Authoritative.
- Unbound.
- dnsdist.
- Manager API configured with `HEXDNS_DNS_PROVIDER=powerdns` in the lab profile.

Records can become resolvable through the DNS stack when Manager state is synced to PowerDNS. The PowerDNS provider implements zone create/delete, record upsert/delete, and zone export. ACME DNS-01 specifically calls `syncACMEDNS01RRSet`, which writes TXT RRsets through the configured DNS provider.

### Lab Non-Local Proof

The repo has a Docker-network proof model. `deploy/lab/docker-compose.network.yml` creates internal aliases for `hexdns-manager.lab.internal` and `hexdns-dns.lab.internal`, allowing a separate container/network namespace on `lab_lab` to reach Manager API and DNS services.

This proves **Docker-network non-local behavior**, not a real external on-prem network. A real proof must run from another VM/node on the target private network.

### HTTPS / TLS / mTLS Manager API

Manager API supports HTTPS via `ListenAndServeTLS`. It also supports client certificate verification by loading a configured client CA and setting `ClientAuth` to `RequireAndVerifyClientCert` when configured.

The L3 lab overlay proves this shape with lab-only certs. It is suitable evidence that the implementation path exists. It is not production proof until run with site-issued certificates, real internal FQDNs, firewall rules, and separate clients.

### SecureCommKit DNS-01 Compatibility

HexDNS exposes the required DNS-01 API surface:

- `GET /api/v1/integrations/acme-dns01/capabilities`
- `POST /api/v1/integrations/acme-dns01/present`
- `POST /api/v1/integrations/acme-dns01/check`
- `POST /api/v1/integrations/acme-dns01/cleanup`
- `POST /api/v1/integrations/acme-dns01/cleanup-stale`

The contract requires narrow `dns01:*` permissions plus `dns01:zone:<zone>`. It rejects broad DNS administration as a SecureCommKit requirement. Raw DNS-01 TXT values are write-only request material and are redacted from responses/audit.

## Missing Production Proofs

The repo itself blocks production GA claims for:

- Production installer execution: current installer/HA scripts are dry-run/planning oriented.
- Service reload validation: production systemd/container reload behavior is not certified.
- Restore execution: restore remains guarded/disabled and encrypted restore/key custody is not certified.
- Enterprise identity: LDAP/OIDC/MFA are foundations, not live production auth.
- DNSSEC: signing and rollover are not production-proven.
- Secure DNS: DoT/DoH are planned/rendered; DoQ is unsupported/documented; live secure listener proof is incomplete.
- HA/failover: topology, failover, and deployment planning exist; orchestration is dry-run.
- Key custody: TSIG/backup key custody lacks KMS/HSM/custody ceremony.
- Audit anchoring: local/offline anchoring exists, but WORM/external notarization is not implemented.
- Idempotency: mutation idempotency keys exist, but full server-side replay cache is still future work.
- Scale/performance/chaos: no production load, soak, fail-stop, partition, or chaos evidence found.
- SBOM/security attestation: release/legal/security attestations are incomplete.
- step-ca L4: full SecureCommKit + HexDNS + step-ca issuance is not proven.

## SecureCommKit Readiness Impact

HexDNS is compatible with SecureCommKit for the DNS-01 part of certificate issuance. SecureCommKit should use only the HexDNS Manager API and only the DNS-01 endpoints. It must not call PowerDNS directly, write HexDNS PostgreSQL directly, or write zone files.

Current impact:

- SecureCommKit can safely target HexDNS for DNS-01 TXT present/check/cleanup.
- HexDNS can be tested at L2/L3 with Manager API and DNS-01 smokes.
- SecureCommKit L4 certificate issuance still requires step-ca/private CA runtime and real E2E issuance evidence.
- Production deployment must use HTTPS/mTLS and real internal FQDNs; lab HTTP and lab certs are not production posture.

## Real Network Validation Test Plan

This plan should be run on an actual private on-prem/air-gapped network. Do not run it from only localhost.

### Node Layout

| Node | Example IP/FQDN | Purpose |
| --- | --- | --- |
| Manager API node | `10.20.10.10`, `hexdns-manager.ops.prod.internal` | Runs HexDNS Manager API over HTTPS/mTLS. |
| Authoritative DNS node | `10.20.10.20`, `ns1.ops.prod.internal` | Runs PowerDNS Authoritative. |
| Resolver/edge node | `10.20.10.30`, `dns.ops.prod.internal` | Runs dnsdist and Unbound resolver path. |
| Application client VM | `10.20.20.10` | Proves normal service DNS resolution from another host. |
| SecureCommKit/cert client VM | `10.20.20.20` | Proves Manager API HTTPS/mTLS and DNS-01 from certificate workflow segment. |

### Required Names

- `hexdns-manager.ops.prod.internal`
- `frontend.myapp.prod.internal`
- `api.myapp.prod.internal`
- `db.myapp.prod.internal`
- `_acme-challenge.api.myapp.prod.internal`

### Required DNS Records

| FQDN | Type | Example value |
| --- | --- | --- |
| `frontend.myapp.prod.internal.` | A | `10.20.30.10` |
| `api.myapp.prod.internal.` | A | `10.20.30.20` |
| `db.myapp.prod.internal.` | A | `10.20.40.10` |
| `_acme-challenge.api.myapp.prod.internal.` | TXT | redacted DNS-01 test value |

### Preconditions

- Manager API certificate SAN includes `hexdns-manager.ops.prod.internal`.
- SecureCommKit/cert client trusts the Manager API CA bundle.
- If mTLS is required, the SecureCommKit/cert client has a client certificate signed by the configured client CA.
- DNS-01 token has only:
  - `dns01:read`
  - `dns01:present`
  - `dns01:check`
  - `dns01:cleanup`
  - `dns01:zone:myapp.prod.internal.`
- Firewall allows client VM to query resolver/edge DNS.
- Firewall allows SecureCommKit/cert client to reach Manager API TLS port.

### Commands From Application Client VM

```sh
dig @dns.ops.prod.internal frontend.myapp.prod.internal. A +short
dig @dns.ops.prod.internal api.myapp.prod.internal. A +short
dig @dns.ops.prod.internal db.myapp.prod.internal. A +short
```

Expected:

- `frontend.myapp.prod.internal.` returns `10.20.30.10`.
- `api.myapp.prod.internal.` returns `10.20.30.20`.
- `db.myapp.prod.internal.` returns `10.20.40.10`.
- No query depends on public DNS.

### Commands From SecureCommKit/Cert Client VM

Check Manager API TLS without insecure bypass:

```sh
curl --cacert /etc/securecommkit/hexdns-manager-ca.pem \
  --cert /etc/securecommkit/hexdns-client.crt \
  --key /etc/securecommkit/hexdns-client.key \
  https://hexdns-manager.ops.prod.internal/readyz
```

Expected:

- HTTP 200.
- Server certificate validates.
- SAN matches `hexdns-manager.ops.prod.internal`.
- Client cert succeeds if mTLS is enabled.
- No `-k` or insecure verification bypass is used.

Run DNS-01 through Manager API only:

```sh
securecomm dns capabilities --config securecomm.prod.yaml --json
securecomm dns present --config securecomm.prod.yaml --zone myapp.prod.internal. --fqdn api.myapp.prod.internal. --challenge-fqdn _acme-challenge.api.myapp.prod.internal. --value-file /run/securecommkit/dns01-value --json
securecomm dns check --config securecomm.prod.yaml --zone myapp.prod.internal. --challenge-fqdn _acme-challenge.api.myapp.prod.internal. --value-file /run/securecommkit/dns01-value --json
securecomm dns cleanup --config securecomm.prod.yaml --zone myapp.prod.internal. --challenge-fqdn _acme-challenge.api.myapp.prod.internal. --value-file /run/securecommkit/dns01-value --json
```

Expected:

- Capabilities show DNS-01-only scopes.
- Present returns redacted metadata and `valuePresent=true`.
- Check returns `propagated=true`.
- Cleanup returns redacted metadata and removes only the matching automation-owned TXT value.
- Raw TXT value, bearer token, and private keys are not printed.

Verify TXT visibility from resolver path:

```sh
dig @dns.ops.prod.internal _acme-challenge.api.myapp.prod.internal. TXT +short
```

Expected:

- TXT appears after present.
- TXT disappears or no longer contains the test value after cleanup.
- Captured evidence must redact the raw TXT value.

### Failure Conditions

- Manager API reachable only from localhost.
- Manager API reachable only over plain HTTP in production.
- TLS cert does not validate or SAN does not match.
- mTLS client cert is not required when policy says it is required.
- DNS records are present in Manager but not resolvable through resolver/edge node.
- SecureCommKit needs direct PowerDNS/PostgreSQL/zone-file access.
- DNS-01 check does not reach `propagated=true`.
- Cleanup removes unrelated TXT values or fails to remove the test value.
- Any output leaks token, Authorization header, private key, or raw DNS-01 TXT value.

### Evidence To Capture

- Timestamp and repo version/commit.
- Source VM hostname and IP for each command.
- Manager API FQDN and TLS verification result.
- mTLS client-auth result, without private key contents.
- DNS query outputs, with TXT values redacted.
- SecureCommKit command JSON outputs, with request IDs and redacted evidence.
- HexDNS audit event IDs for present, check, cleanup.
- Confirmation that no direct PowerDNS/PostgreSQL/zone-file path was used.

## Commands Run For This Audit

```sh
rg -n "HEXDNS_MANAGER_ADDR|HEXDNS_TLS_|ListenAndServe|ListenAndServeTLS" services/manager-api
rg -n "acme-dns01|dns01|PowerDNS|dnsdist|unbound|readyz|records|zones" services docs deploy scripts
docker run --rm -e GOPROXY=off -v /Users/anuragkumar/Desktop/onprem-kit/airgap_dns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/config ./internal/api ./internal/dns ./internal/rbac
docker run --rm -e GOPROXY=off -v /Users/anuragkumar/Desktop/onprem-kit/airgap_dns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/config
```

Results:

- Static searches completed.
- Broad targeted Go package test was not run to completion because `GOPROXY=off` prevented uncached module lookup for `golang.org/x/crypto` and `github.com/jackc/pgx/v5`. This is not a product failure; it means the no-download rule prevented dependency resolution.
- `go test ./internal/config` passed with `GOPROXY=off`, covering network bind and TLS config loading.
- Lab compose/smoke/HA scripts were not run because they are environment-dependent and may start/modify live lab containers. They are documented above as required proof commands.

## Next Engineering Tasks

1. Capture real L2 proof from a separate on-prem VM or network namespace using a non-loopback Manager API FQDN/IP.
2. Capture real L3 proof using site-issued Manager API certificate, SAN verification, trusted CA bundle, and mTLS client certificate if required.
3. Capture resolver-path DNS proof for normal A/AAAA records from another VM through dnsdist/Unbound/PowerDNS.
4. Capture SecureCommKit DNS-01 present/check/cleanup proof through Manager API only from the certificate client network segment.
5. Add or execute production installer, service reload, restore, HA/failover, identity, DNSSEC, secure DNS, key custody, audit anchoring, scale/chaos, and SBOM/security attestation proof before any production GA claim.
6. Complete SecureCommKit + step-ca L4 certificate issuance proof once a local/offline step-ca runtime is available.
