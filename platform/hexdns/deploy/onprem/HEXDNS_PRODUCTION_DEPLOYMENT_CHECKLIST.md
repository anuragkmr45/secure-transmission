# HexDNS Production Deployment Checklist

Print this checklist for the FDE. Do not deploy HexShield. Do not cut over production DNS until every required item is approved.

## Readiness

- [ ] Repository branch recorded
- [ ] Repository HEAD recorded
- [ ] Product version recorded
- [ ] Production capability classification reviewed: `PARTIAL`
- [ ] Important blockers reviewed with customer
- [ ] External production gates assigned owners
- [ ] Server prerequisites approved
- [ ] IPs/FQDNs approved
- [ ] Firewall approved
- [ ] Time sync/NTP approved
- [ ] Persistent storage approved
- [ ] Docker and Compose available
- [ ] Internal registry or offline image path approved
- [ ] No HexShield deployment planned in this run

## Configuration

- [ ] `.env.example` copied to root-owned `.env`
- [ ] No `REPLACE_ME` values remain
- [ ] No `placeholder-*` values remain
- [ ] No production image uses `latest`
- [ ] Manager FQDN and Console FQDN match TLS certificates
- [ ] Management, database, DNS, and optional trust IPs are correct
- [ ] CORS origins are exact and approved
- [ ] Direct DNS apply allowed only for one-time bootstrap
- [ ] Production fail-closed Agent flags preserved

## Secrets And Trust

- [ ] Manager DB password ready
- [ ] PowerDNS DB password ready
- [ ] PowerDNS API key ready
- [ ] PowerDNS writer API key file ready
- [ ] Manager TLS/mTLS files ready
- [ ] Console TLS files ready
- [ ] Desired-state signing private key on VM1 only
- [ ] Desired-state signing public key copied to VM3
- [ ] Manager Agent-cert CA ready on VM1
- [ ] Manager secrets encryption key ready
- [ ] BFF database URL secret file ready
- [ ] BFF session keyring ready
- [ ] BFF rate-limit hash key ready
- [ ] Backup encryption key/policy approved
- [ ] DNSSEC custody decision recorded
- [ ] TSIG custody decision recorded

## Preflight

- [ ] Compose render passes for VM1
- [ ] Compose render passes for VM2
- [ ] Compose render passes for VM3
- [ ] ACME DNS-01 static preflight passes
- [ ] Customer HA/topology inventory validates if applicable
- [ ] Image availability verified
- [ ] Firewall rules verified
- [ ] Port collisions checked
- [ ] Backup destination ready
- [ ] External physical DB backup/restore plan approved

## Startup

- [ ] VM2 database started
- [ ] Manager DB healthy
- [ ] PowerDNS DB healthy
- [ ] VM3 DNS data plane started
- [ ] PowerDNS Authoritative running
- [ ] Unbound running
- [ ] dnsdist running
- [ ] Manager migration passes
- [ ] VM1 Manager API started
- [ ] Admin Console started
- [ ] Initial admin created
- [ ] Test/bootstrap zone registered
- [ ] `HEXDNS_ALLOW_DIRECT_DNS_APPLY=false` after bootstrap
- [ ] VM1 restarted after disabling direct apply
- [ ] Agent healthy if enabled
- [ ] zone-writer healthy if enabled
- [ ] resolver-cache-broker healthy if enabled

## Validation

- [ ] `health-check.sh --skip-trust` passes
- [ ] Manager `/healthz` passes
- [ ] Manager `/readyz` passes
- [ ] Console loads
- [ ] UDP DNS test passes
- [ ] TCP DNS test passes
- [ ] Unknown-zone policy verified
- [ ] Hidden primary/API not exposed to clients
- [ ] Observer pass if enabled
- [ ] Initial portable backup succeeds
- [ ] Backup verification succeeds
- [ ] Restore rehearsal succeeds or expected plan-only result recorded
- [ ] Monitoring/alerts pass if enabled
- [ ] Reboot test passes after backup

## Cutover

- [ ] Production cutover approved by DNS owner
- [ ] Phase 1 internal test zone pass
- [ ] Phase 2 low-risk production record/zone pass
- [ ] Phase 3 broader migration approved
- [ ] Phase 4 full service approved
- [ ] Post-cutover UDP DNS pass
- [ ] Post-cutover TCP DNS pass
- [ ] SOA/NS/A/AAAA/CNAME/TXT/MX checks pass as applicable
- [ ] DNSSEC validation pass if enabled
- [ ] Secondary consistency pass if secondaries exist
- [ ] dnsdist path pass
- [ ] resolver path pass
- [ ] observer/drift pass
- [ ] metrics and alerts pass
- [ ] post-cutover backup pass
- [ ] rollback procedure understood

## HexShield Handoff

- [ ] HexDNS Manager API URL recorded
- [ ] Manager trust CA recorded
- [ ] Manager mTLS requirements recorded
- [ ] Scoped token/service identity process recorded
- [ ] DNS-01 endpoint recorded
- [ ] Application-record endpoint recorded
- [ ] Removal/tombstone process recorded
- [ ] Authoritative DNS VIP recorded
- [ ] Zone(s) recorded
- [ ] HexDNS Console URL recorded
- [ ] Application-record scopes recorded
- [ ] DNS-01 scopes recorded
- [ ] HexDNS release version recorded
- [ ] HexDNS commit recorded
- [ ] Backup status recorded
- [ ] Production health status recorded

