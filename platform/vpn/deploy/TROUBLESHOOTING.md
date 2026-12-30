# Deployment Troubleshooting

Never paste secrets, cookies, bearer tokens, TOTP URIs, private keys, database
rows, or unreviewed raw logs into a ticket. Start with an encrypted support bundle:

```sh
scripts/operations/support-bundle.sh \
  --env-file /etc/secure-transmission/production.env \
  --since 24h
```

The default output directory is the commissioned private
`STATE_DIR/support-bundles` path outside the immutable release tree. Use
`--output-directory` only for an approved private persistent location.

## Preflight fails

- `CHANGE_ME` or site-workbook error: finish commissioning; examples are not safe defaults.
- Site-workbook parse/cross-check error: keep the `.yaml` file in its required
  JSON-compatible form and make its FQDN, bind address, HTTPS port, database
  mode/endpoint, HA exception/design, change ID, named approvals, and UTC approval
  time match the candidate supplied to install/deploy, or canonical
  `/etc/secure-transmission/production.env` during routine operation.
- Secret mode error: remove group/other access (`chmod 0600 FILE`). Do not move
  secrets into the environment file.
- Ed25519 mismatch: stop. Confirm ceremony media, key ID, and fingerprints; never
  generate a replacement during deployment.
- TLS SAN/chain error: confirm the leaf covers `PUBLIC_FQDN`, the full chain order,
  the commissioned CA bundle, and local time.
- Time error: repair the approved local NTP path. Certificate and audit evidence
  is unreliable until synchronized.
- Image missing: load only the verified `deploy/release/images.tar`; never pull
  from an unapproved registry.
- Image binding mismatch: stop. A configured image tag does not resolve to the
  content ID/platform in the signed manifest. Reload the exact signed archive;
  never retag another image to satisfy the check.
- Build exception mismatch: obtain the signed named exception record and set its
  exact ID in `ACCEPT_BUILD_EXCEPTION_ID`, or use a release whose tests and scan passed.

## A container does not start

```sh
docker compose --env-file /etc/secure-transmission/production.env \
  -f compose.yaml --profile local-db ps --all
docker compose --env-file /etc/secure-transmission/production.env \
  -f compose.yaml --profile local-db logs --since 15m SERVICE
```

Omit `--profile local-db` for an external database.

- Exit `126/127`: image/runtime command mismatch or wrong CPU architecture.
- Permission denied under `/run/secrets`: verify host file type/mode and Compose
  secret wiring. Do not relax a private key to world-readable on the host.
- Read-only filesystem error: the application is writing outside `/tmp`; capture
  evidence and correct the application path rather than disabling hardening.
- Restart loop after boot: run preflight and confirm current images and schema;
  boot startup intentionally does not migrate.

## API readiness is unhealthy or returns 503

```sh
docker compose --env-file /etc/secure-transmission/production.env \
  -f compose.yaml --profile local-db exec api-a \
  node -e "fetch('http://127.0.0.1:3000/api/v1/health/ready').then(async r=>console.log(r.status,await r.text()))"
```

Check database DNS/route/port, database TLS CA and clock, credentials, pool
exhaustion, migration output, and disk capacity. Liveness success with readiness
failure normally indicates a dependency/schema problem; do not route traffic by
weakening readiness.

## Public HTTPS returns 503 after restore or rollback

First check both files in the durable recovery gate. Substitute the commissioned
`STATE_DIR` when it is not `/var/lib/secure-transmission`:

```sh
MARKER=/var/lib/secure-transmission/gates/recovery.pending.json
TOKEN=/var/lib/secure-transmission/gates/recovery.validation-token
sudo test -f "$MARKER" && sudo test ! -L "$MARKER"
sudo test -f "$TOKEN" && sudo test ! -L "$TOKEN"
sudo jq '{operation,source_release,target_release,backup_sha256,started_at}' "$MARKER"
sha256sum /approved/exact-same-backup.tar.gz.age
```

Run `jq` only after all four regular/non-symlink tests succeed. These checks must
not read the token. Never `cat`, print, copy, checksum, transmit, or manually use
`recovery.validation-token`, and never set a recovery-token HTTP header. If only
one file exists, either is unsafe, or the pair has unexpected permissions, stop
and escalate as a state-integrity incident; do not repair or delete it manually.
If neither exists, investigate ordinary readiness/NGINX causes instead.

With a valid pair present, the `503` is intentional. Normal start and lifecycle
operations are blocked. Recovery-mode NGINX statically allows only the locked
script's token-scoped validation requests and returns `503` to every ordinary
request on the commissioned public site. Recovery also uses unpublished,
container-internal TLS port `9443`; never expose it on the host, firewall, proxy,
or load balancer. A normal-mode NGINX dynamically returns `503` if either gate
file reappears.

The pair is created before `pg_restore` and survives a partial database change,
process failure, `SIGKILL`, Docker restart, or host restart. Never edit, rename,
move, truncate, copy, or delete either file, even when the database appears
healthy. Manual interference can publish a partially restored database, defeat
the operation/release/backup binding, or disclose the private validation
capability.

For `.operation == "restore"`, resume from the exact target release using the
same canonical environment, encrypted backup bytes, identity, confirmation, and
any originally required compatibility flag:

```sh
cd /opt/secure-transmission/releases/<EXACT_TARGET_RELEASE>
./scripts/operations/restore.sh \
  --env-file /etc/secure-transmission/production.env \
  --backup /approved/exact-same-backup.tar.gz.age \
  --identity /offline-media/backup-age-key.txt \
  --confirm-destructive-restore \
  --resume-recovery
```

For `.operation == "rollback-restore"`, resume the parent rollback workflow;
do not invoke `restore.sh` directly:

```sh
/opt/secure-transmission/current/scripts/operations/rollback.sh \
  --env-file /etc/secure-transmission/production.env \
  --to-version <EXACT_TARGET_RELEASE> \
  --restore-backup /approved/exact-same-backup.tar.gz.age \
  --confirm-rollback \
  --resume-recovery
```

Both commands recompute the encrypted backup SHA-256 and reject a different
operation, release pair, or backup. `--resume-recovery` also rejects when no
marker exists. The scripts retain both files through mandatory internal `9443`
validation and a token-scoped full public smoke while all ordinary requests stay
gated; rollback retains them through canonical activation too. The scripts then
stop the static recovery web edge and verify it is down while both files still
exist. Only afterward do they retire both files, force-recreate web in normal
mode, and run final ordinary smoke without the token. A final-validation failure
recreates the gate, which normal-mode NGINX detects dynamically, and stops
web/API services. Diagnose the failure and repeat the same resume command rather
than removing either file.

Resume does not authorize `--skip-smoke`. On standalone restore, that separately
approved flag skips both public smoke phases, not the mandatory internal `9443`
validation. Rollback has no smoke-skip option. Operators must not invoke
`smoke.sh` with its private recovery-token option themselves.

If the commissioned site is unavailable and both gate files are absent after the
recovery process was interrupted, do not manufacture a new gate or attempt
`--resume-recovery`: resume correctly rejects when its marker is absent. The
static recovery edge is stopped before retirement, so an interruption after
retirement safely leaves no published web edge. Before starting anything,
verify the retained recovery logs show successful internal `9443` validation,
successful token-scoped public smoke (or the separately approved standalone
smoke-skip exception), the static recovery web stop, gate retirement, and—for
rollback—the approved target activation. Also prove that neither a file nor a
symlink exists at either gate path:

```sh
GATE_DIR=/var/lib/secure-transmission/gates
sudo test ! -e "$GATE_DIR/recovery.pending.json" && \
  sudo test ! -L "$GATE_DIR/recovery.pending.json"
sudo test ! -e "$GATE_DIR/recovery.validation-token" && \
  sudo test ! -L "$GATE_DIR/recovery.validation-token"
```

Only when all of that evidence agrees, use the canonical signed startup gate to
launch a fresh normal edge. Then run the ordinary smoke suite without any
recovery token unless the same recorded standalone smoke-skip exception still
applies:

```sh
sudo -u secure-transmission -- \
  /opt/secure-transmission/current/scripts/operations/start.sh \
  --env-file /etc/secure-transmission/production.env
sudo -u secure-transmission -- \
  /opt/secure-transmission/current/scripts/operations/smoke.sh \
  --env-file /etc/secure-transmission/production.env
```

If the ordinary smoke fails, stop web/API traffic and escalate; do not create,
copy, or delete recovery-gate files manually.

## NGINX returns 502 or 504

- Confirm both API containers are healthy and on the `edge` network.
- Check API listen address `0.0.0.0:3000`, not loopback.
- A 502 is usually connect/reset; a 504 is usually timeout or saturation.
- Inspect NGINX structured `upstream` and `upstream_time` fields.
- Do not publish API port 3000 on the host as a workaround.

## TLS or browser failure

```sh
openssl s_client -connect VIP:443 -servername FQDN -showcerts </dev/null
curl --cacert /etc/secure-transmission/tls/ca-chain.pem --resolve FQDN:443:VIP \
  -I https://FQDN/
```

- Name mismatch: use the commissioned FQDN/SNI; unknown hosts are deliberately
  closed with no response.
- Unknown issuer: deploy the campus root/intermediate chain to the client trust
  store through the approved mechanism.
- Expired/not-yet-valid: correct NTP before rotating certificates.
- TLS 1.2 client: obtain a documented compatibility exception, set
  `ALLOW_TLS12=true` and `TLS_PROTOCOLS="TLSv1.2 TLSv1.3"`, redeploy, and record an
  expiry for the exception.
- Missing CSP/HSTS on HTML: run `scripts/operations/smoke.sh`; do not add headers through an
  upstream proxy without testing duplicate/conflicting policy.

## Login fails

Check named identity status, password, TOTP time synchronization, lockout state,
session-secret continuity, browser origin/FQDN, secure cookie handling, and audit
events. Re-running bootstrap is not password reset and intentionally fails for an
existing identity. Use the approved identity recovery procedure.

## An authorized user/device is denied

Trace the exact decision reason and correlation time. Confirm identity status and
groups, device status/group/posture/certificate serial and revocation, application
state/FQDN, source zone, MFA state, policy priority/conditions, and clock. Do not
grant an admin token or broad subnet route to bypass a deny.

## An unknown/default policy case allows

Treat this as a security incident. Suspend the affected application/gateway path,
preserve logs, run the narrow-token policy smoke, verify policy data and artifact
signature/key ID, and escalate to security. The expected result for an unknown
identity, device, or application is `deny`, committed to audit before response.

## Direct server IP remains reachable

The portal cannot fix this. Check core ACLs, inter-VRF routing, security firewall
policy, server VLAN gateway placement, server host firewall, stale alternate
routes, IPv6, and administrator bypass paths. Keep the application unpublished
until direct HTTP and HTTPS are denied from every client VLAN.

## DNS returns NXDOMAIN or the wrong VIP

Check registry publication/approval, authoritative zone and serial, resolver
selection, client search suffix, stale cache/TTL, split-horizon view, and whether
the record points only to the cluster VIP. Public forwarding must remain disabled.

## Logs or audit events are missing

Check disk, container log rotation, SIEM route/TLS trust, collector queue and
backpressure, clock, request IDs, and audit-chain verification. Never delete audit
rows to recover space; archive according to retention and expand capacity.

## Backup fails

- `DATABASE_MODE=external`: this is intentional; use the commissioned HA database
  backup adapter/runbook and record its evidence.
- `age recipient` error: verify the offline recipient and fingerprint.
- Attestation error: confirm the dedicated backup signing key pair and ID. If
  `BACKUP_ATTESTATION_V2_ENABLED=true`, also confirm the `.attestation.v2.json`
  file exists beside the archive, the accepted ML-DSA-65 key ID/provider command
  matches the commissioned ceremony, and the high-water state file was not
  replaced with an older generation.
- `pg_dump` error: confirm local database health, disk space, and PostgreSQL image
  version. Never substitute an unversioned host `pg_dump` silently.

## Restore is rejected

Do not bypass signature, SignedEnvelopeV2 verification, ciphertext hash, entry
allowlist, inner manifest, database identity, schema, generation high-water or
release checks. A release mismatch requires explicit compatibility review.
Confirm the matching age identity, backup signing public key, accepted ML-DSA-65
provider/key ID, target release, high-water state file and migration file.
Restore to an isolated host first when uncertain.

## Upgrade or rollback fails

The old app remains running until migration succeeds. If migration fails, stop the
change and preserve output. If new containers fail after a successful migration,
web/API traffic is stopped and failure evidence is retained. Use code rollback
only when the current and target signed migration-set digests are exactly
identical; otherwise restore the matching local pre-change backup or execute the
external-HA recovery runbook. Confirm the canonical environment and `current`
symlink still name the last successful release. No automated down migration exists.

## One API node fails

NGINX should continue through the healthy process. Confirm health, remove the bad
node from service by stopping it, investigate, and recreate from the verified
image. Failure of the Docker host, database volume, or NGINX still causes outage;
follow the site HA/DR plan rather than calling this two-process topology HA.
