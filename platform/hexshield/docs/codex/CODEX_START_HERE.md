# Codex Start Here: HexShield

You are working in the HexShield repository.

Read these files before proposing or implementing code:

1. `docs/overview/HEXSHIELD_MASTER_CONTEXT.md`
2. `docs/integrations/hexdns/HEXDNS_COMPATIBILITY_FINAL.md`
3. `docs/integrations/hexdns/HEXDNS_ADAPTER_CONTRACT_FOR_HEXSHIELD.md`
4. `WORK_QUEUE.md`
5. `IMPLEMENTATION_STATUS.md`
6. `docs/architecture/HEXSHIELD_CODE_STRUCTURE.md`
7. `docs/testing/HEXSHIELD_TEST_STRATEGY.md`
8. `trackers/HEXSHIELD_DEV_VERIFICATION_TRACKER.md`

Non-negotiable rules:

- Do not implement custom cryptography.
- Do not allow SSL, TLS 1.0, or TLS 1.1 in production.
- Default production policy is TLS 1.3; TLS 1.2 only by explicit approved exception.
- mTLS is required for internal service, device, admin, and high-trust flows.
- HexShield must use HexDNS Manager API only for HexDNS DNS-01.
- Never call PowerDNS, PostgreSQL, or zone files directly.
- Do not log raw ACME TXT values, bearer tokens, Authorization headers, private keys, or secrets.
- HTTP is allowed only in explicit dev/lab profiles and only when policy permits it.
- Use idempotency keys on all HexDNS mutation calls.
- Update `trackers/HEXSHIELD_DEV_VERIFICATION_TRACKER.md` after every slice.
