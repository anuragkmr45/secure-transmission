# Security and lab boundaries

This is a development repository, not a deployment approval. Use synthetic tenants and isolated hosts. Do not point demo scripts at an existing LAN, production DNS or a shared cluster. Component examples are not commissioned configurations.

- Keep private keys, bearer tokens, CA credentials, environment files, database dumps, packet captures and host inventories outside Git. Store only public verification material and synthetic test data here.
- Never paste private artifacts into issues or logs. If a secret was published, revoke or rotate it at the issuer first. Removing a file from the latest tree does not revoke it.
- Avoid raw XFRM state dumps: they can contain active session keys. Until the evidence collectors are hardened, do not run them on a live tunnel. Use only explicitly approved, key-suppressed diagnostics.
- Certificate verification, separate DNS publication and DNS-01 credentials, scope checks and v2 security approval remain mandatory where required. A passing local signature test is not authorization to enable a provider.
- For a security issue, use GitHub private vulnerability reporting if enabled, or contact the maintainer privately before sharing technical details. Do not post credentials or sensitive reproduction data publicly.

See also the [VPN component policy](platform/vpn/SECURITY.md).
