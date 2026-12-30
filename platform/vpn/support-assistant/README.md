# secureTransmission Support Assistant

This package is the owned on-premises support assistant surface for the Windows
VPN client. It is deliberately separate from the VPN broker, firewall
reconciler, gateway agent, CA/HSM paths, and administrator APIs.

Current implementation status: development skeleton with safety tests. The
commissioned 3-8B quantized model, inference hardware, site model digest,
licensing approval, and HA load evidence remain external/commissioning inputs.

Security boundaries:

- No VPN, firewall, certificate, shell, file, process, database, or admin tools.
- No Internet access by design; the service only answers from a signed local
  knowledge bundle and an optional locally commissioned inference adapter.
- Prompt and answer text are not retained. Telemetry keeps only correlation ID,
  outcome, latency, model version, knowledge version, and redaction count.
- `SupportSnapshotV1` is exact-shape and contains only safe enum/version/bucket
  fields plus a random correlation ID.
- If the client is not in the `protected` state, the caller must use the signed
  deterministic offline answer.
- Overload returns `429` with offline help; one active generation per user is
  enforced with a pseudonymous 64-hex principal hash.

Run local tests:

```powershell
cd support-assistant
npm.cmd test
```
