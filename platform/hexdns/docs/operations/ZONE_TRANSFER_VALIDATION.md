# Zone Transfer Validation

Slice 15 proves the HA lab transfer path:

```bash
make lab-zone-replication-smoke
make lab-tsig-transfer-smoke
make lab-ixfr-smoke
```

The proof path is:

1. Hidden primary PowerDNS serves `corp.internal.` from an isolated primary PostgreSQL backend.
2. Secondary PowerDNS starts with only secondary zone metadata.
3. A runtime TSIG key is inserted into both PowerDNS backends.
4. The secondary retrieves the zone from the primary through AXFR.
5. A new record is added to the primary and the SOA serial is incremented.
6. The secondary retrieves the updated zone and the smoke verifies the new record and serial.
7. No-key and wrong-key AXFR attempts are checked to ensure zone records are not exposed.

The Manager replication check API can compare primary and secondary SOA serials:

```http
POST /api/v1/zones/{id}/replication-status/check
```

The request includes source/target DNS addresses and returns source serial, target serial, serial-match status, transfer mode, and TSIG-required/validated flags.

Slice 16 adds replication SLO and history APIs:

```http
GET /api/v1/topology/replication/slo
GET /api/v1/topology/replication/history
GET /api/v1/zones/{id}/replication-history
POST /api/v1/topology/replication/check
```

`make lab-ixfr-smoke` is intentionally honest. It prints `IXFR_PROVEN` only when IXFR proof is observed; otherwise it prints `IXFR_NOT_PROVEN_DOCUMENTED` with the reason and still preserves the AXFR proof.

## Limitations

The lab is AXFR-first. IXFR metadata is configured where practical, but IXFR-specific proof may be reported as documented-not-proven depending on the PowerDNS image/config. Production NOTIFY retry and key rollover enforcement policies are still open decisions.

Slice 17 deployment plans include replication verification after hidden-primary and secondary changes. The plan remains dry-run and does not initiate zone transfer or service reload directly.
