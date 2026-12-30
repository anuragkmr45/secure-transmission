# One ERP decision, end to end in software

Use a full clone, Node 24.12.0, Go 1.26.12 and [the local toolchain instructions](VERIFICATION.md). No database credentials, DNS write, live gateway or elevated privileges. With a short private TMPDIR:

```sh
make deps
make pins
make demo
```

The [active regression](../tests/active-interop.test.mjs) calls a routed Go Manager with a synthetic store and HexShield's builder with synthetic query rows. Signed serialized responses cross the VPN polling boundary, then its real runtime and broker handlers. For admitted cases, [the reconciler](../tests/erp-enforcement.mjs) uses a simulated kernel. ACK creation and signature verification are real; root ownership, packet forwarding, mTLS to the origin and actual application access are not tested.

### Read the trace

Look for the JSON diagnostics labelled `synthetic-erp`. Each scenario has independent input; the output is not a chronological live capture. The HTTP column is **assertion issuance**, not the ERP's HTTP response. These results were reproduced with the fixture clock fixed to 2026-08-09T12:00:00Z, approved application generation 1 and registry version 17.

| Scenario | DNS / Shield source generation | Runtime decision | HTTP |
| --- | --- | --- | --- |
| Pending, serial mismatch, contradictory, drift | 1, 3, 4, 5 / 9 | HEXDNS_APPLICATION_RECORD_NOT_LIVE | 503 |
| Expired DNS observation | 2 / 9 | HEXDNS_OBSERVATION_STALE | 503 |
| Active or recovered | 6 or 7 / 9 | EXTERNAL_RUNTIME_READY | 200 |
| xDS or SDS NACK | 6 / 9 | HEXSHIELD_APPLICATION_NOT_ACTIVE | 503 |
| Pending or verified withdrawal | 8 or 9 / 9 | HEXDNS_APPLICATION_RECORD_NOT_LIVE | 503 |

For the failure walkthrough, compare active to SDS NACK: same application, same DNS, same source generations, but different independently built scenarios. A matching DNS answer cannot override a certificate delivery rejection. No grant is issued: the public error is `APPLICATION_EXTERNAL_RUNTIME_NOT_READY`. A repeat generation with changed contents in one persistent stream is independently fenced. Successful cases redeem, verify exactly one TCP application tuple and UDP/TCP relay tuples, then verify the signed applied ACK. The suite also rejects a stale ACK and the wrong policy epoch.

### Measure the right thing

The second half reruns [the benchmark](portfolio/benchmark.mjs). On the development Apple M4, Node 24.12.0 / OpenSSL 3.5.4, 15 warm-ups then 100 batches per row, nearest-rank p95 milliseconds:

| Synthetic sources | Listener only | Listener plus protected DNS |
| ---: | ---: | ---: |
| 1 | 0.211 | 0.212 |
| 100 | 1.189 | 2.969 |
| 300 | 2.885 | 9.049 |

These measure signing, verification and rule compilation, not 300 concurrent VPN users or traffic latency. Compare the [previous capture](portfolio/measurements.json) and [case study](CASE_STUDY.md). Run `make observer tls-interop lab-check` for the optional observer race tests, two-library TLS handshake matrix and offline evidence controls. [Linux lab](ERP_LAB.md) commissioning, failover and paired network measurements remain separate.
