# Implementation checkpoint

Resume at **P0-06** in [ROADMAP.md](../ROADMAP.md). Keep the three builds independent. No C++, live changes or CI/CD yet.

- P0-01–03: verified together because the new active regression failed against both old projections. Routed Go Manager + HexShield SQL-row fixture → signed polling → runtime → VPN assertion issue/redeem. Negative controls include contradictory DNS, expired evidence, mismatched leaf, missing SDS, independent NACKs, retirement overlap, rollback and generation conflict. This does not prove policy installation or traffic.
- Passed: `make check interop vpn shield dns`, tunnel routes and three PostgreSQL 16 migration histories (fresh, resolver 095, projection 095). See [verification](VERIFICATION.md). Release checks still require an approved restored-data rehearsal; Linux writer, isolated network, production approvals and performance measurements remain open.
- P0-04: VPN migration 033, exact approved generation changes, rollback guard, session and one-use assertion invalidation and audit verified against disposable PostgreSQL 16. Registry edits do not move the deployment. No implicit binding of existing applications.
- P0-05: redemption supplies minimum epoch and application/resolver tuple requirements. Admission evidence waits for matching current ACK and established correlation. Verified 170 gateway, 67 firewall, 53 tunnel-route and 24 interop checks, `make check vpn`. Kernel apply is synthetic; privileged Linux enforcement remains open.
- P0-08: count-only XFRM state/policy, allowlisted diagnostics and static guard verified with synthetic iproute2 responses (50 tests). No live target attached.
- Next: P0-06/07, P0-09/10, isolated P0-11, P1 and P2. Check the latest commit and continue from the first unverified step.
