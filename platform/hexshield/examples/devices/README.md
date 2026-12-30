# Device Examples

S16 uses CLI examples instead of checked-in device secrets or certificates.

Plan one device enrollment:

```bash
node cmd/hexshield/hexshield.js device enroll \
  --config examples/config/hexshield.prod-mtls.yaml \
  --device-id player-001 \
  --fleet lobby \
  --site hq \
  --dns-zone prod.infra.local \
  --json
```

Create a targeted denylist record:

```bash
node cmd/hexshield/hexshield.js device revoke \
  --device-id player-001 \
  --fleet lobby \
  --site hq \
  --dns-zone prod.infra.local \
  --reason incident-response \
  --denylist-file /tmp/hexshield-device-denylist.json \
  --json
```

Check whether one device is blocked:

```bash
node cmd/hexshield/hexshield.js device check \
  --device-id player-001 \
  --fleet lobby \
  --site hq \
  --dns-zone prod.infra.local \
  --denylist-file /tmp/hexshield-device-denylist.json \
  --json
```

These examples do not contain private keys, tokens, raw DNS-01 TXT values, or
issued certificates.
