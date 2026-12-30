# Zone Replication

Slice 14 adds zone replication policy and status models for hidden-primary to secondary authoritative DNS topology.

## Policy

Replication policy records:

- zone id and zone name
- source authoritative node
- target authoritative nodes
- TSIG key reference
- mode such as `ixfr`
- status

The API does not return raw TSIG secrets.

## Lab Status

`make lab-zone-replication-smoke` now verifies transfer-based replication between isolated HA primary and secondary PowerDNS backends:

- primary: `127.0.0.1:1155`
- secondary: `127.0.0.1:1255`

The smoke starts the HA authoritative services, configures a runtime TSIG key in each PowerDNS backend, triggers secondary AXFR retrieval, verifies initial SOA serial match, writes a new primary-side record, triggers transfer again, and verifies that the secondary receives the new record and updated SOA serial.

`make lab-tsig-transfer-smoke` verifies:

- the secondary receives the zone through the configured TSIG transfer path
- unauthenticated AXFR from the primary does not expose zone records
- wrong-key AXFR does not expose zone records
- the smoke output does not print the runtime TSIG secret

`make lab-ixfr-smoke` attempts an IXFR-style query and prints either `IXFR_PROVEN` or `IXFR_NOT_PROVEN_DOCUMENTED`. The smoke passes only when the outcome is explicit.

Slice 16 adds replication SLO tracking:

- warning threshold: `HEXDNS_REPLICATION_LAG_WARNING_SECONDS=300`
- critical threshold: `HEXDNS_REPLICATION_LAG_CRITICAL_SECONDS=900`
- APIs: `/api/v1/topology/replication/slo`, `/api/v1/topology/replication/history`, `/api/v1/zones/{id}/replication-history`

## Production Limitations

- TSIG secret encryption-at-rest has a file-key foundation but final production custody is open.
- Transfer ACLs and TSIG rendering are foundations, not a production-approved rollout policy.
- NOTIFY retry policy and production IXFR proof requirements remain open decisions.
- DNSSEC, XFR-over-TLS, and multi-primary conflict handling are deferred.
