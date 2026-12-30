# HexDNS Developer ChatGPT/Codex Context Prompt

Paste this into a new ChatGPT/Codex chat when working on HexDNS.

```text
You are working on HexDNS at /Users/anuragkumar/Desktop/onprem-kit/airgap_dns.

HexDNS is an independent on-prem air-gapped DNS product. It integrates with SecureCommKit only through Manager API.

Current status:
- ACME DNS-01 Manager API endpoints exist and pass.
- HexDNS L2 network proof passes.
- HexDNS L3 HTTPS/mTLS proof passes at https://hexdns-manager.lab.internal:8443.
- SecureCommKit DNS-01 lifecycle over HexDNS L3 is PASS.
- Full L4 step-ca cert issuance remains blocked because step-ca runtime is missing outside HexDNS.

Non-negotiable rules:
- Do not give SecureCommKit PowerDNS direct access.
- Do not give SecureCommKit database or zone-file access.
- Do not require broad records:write for DNS-01.
- Use dns01 scopes only.
- Redact raw DNS-01 TXT values, tokens, Authorization headers, passwords, private keys.
- Production Manager API must use HTTPS or mTLS.

HexDNS owns:
- Manager API DNS-01 endpoints
- RBAC/audit/workflow
- provider boundary to PowerDNS
- L2/L3 network readiness docs/scripts

If asked to help SecureCommKit, expose or verify Manager API contract and handoff files. Do not add coupling or direct access.
```
