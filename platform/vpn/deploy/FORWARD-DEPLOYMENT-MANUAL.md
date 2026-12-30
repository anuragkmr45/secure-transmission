# Forward Deployment Manual

## Scope and production boundary

This runbook deploys the Secure Transmission **control plane** on hardened Linux
with Docker Compose. NGINX serves the static administration UI and balances two
API processes. PostgreSQL is private to the data network, and only NGINX publishes
a host port.

Two API containers on one Docker host provide process redundancy only. They do
not survive host, storage, kernel, Docker, power, or top-of-rack failure. The
bundled PostgreSQL service is for lab/pilot use or a formally approved single-host
exception. A normal production design uses separate failure domains, a
commissioned HA PostgreSQL service, upstream VIP/load balancer, redundant DNS,
CA/revocation, VPN gateways, firewalls, SIEM, and tested failover.

Application deployment cannot create VLANs, firewall enforcement, server host
rules, CA trust, identity mappings, or direct-IP denial. Commission those controls
under their own approved change records.

## Supported target

- Hardened x86-64 or ARM64 Linux selected and patched through the site's offline process.
- Docker Engine and Docker Compose 2.20 or newer installed from approved media.
- `age`, OpenSSL 3, `curl`, `jq`, GNU `tar`, `sha256sum`, `flock`, `ss`, and `timedatectl`.
- Approved local DNS and synchronized local NTP.
- At least the memory and free disk configured in the target candidate
  environment (or the active `production.env` for routine operations).
- A dedicated deployment account. Membership of the Docker group is effectively
  root-equivalent and must be controlled as privileged access.
- Its numeric UID/GID must equal `DEPLOYMENT_UID`/`DEPLOYMENT_GID`; API and NGINX
  use those IDs to read mode-0600 file-backed secrets without broadening modes.
- Preflight performs a real networkless container read probe, so rootless/userns
  mappings and SELinux/AppArmor labels are supported only when the commissioned
  policy makes that exact probe pass. Never disable MAC globally or relax keys.
- A versioned release extracted under `/opt/secure-transmission/releases/VERSION`
  and a controlled `current` symlink, or an equivalent site-standard layout.

Do not build on the production server. The release contains prebuilt images and
all dependency metadata needed in the air gap.

## Required trust ceremonies

Use separate keys for separate purposes. Record participants, key IDs, public-key
fingerprints, media serials, commands, hashes, custody, and approvals. The deploy
scripts never create or overwrite signing keys.

Create each Ed25519 pair on an approved offline ceremony host:

```sh
umask 077
openssl genpkey -algorithm ED25519 -out private.pem
openssl pkey -in private.pem -pubout -out public.pem
chmod 0600 private.pem
chmod 0644 public.pem
openssl pkey -pubin -in public.pem -outform DER | sha256sum
```

Create distinct pairs for:

1. Policy artifact signing. The private key is mounted only into API/migration
   containers; set `POLICY_SIGNING_*` and a stable, approved key ID. Commission
   every consumer with [the signed-artifact consumer runbook](../Docs/OPERATIONS.md#ref-operations-25-signed-artifact-consumer-runbook); signature, key ID, freshness, monotonic version, rollback, and fail-closed checks occur outside this control plane.
2. Backup attestation signing. The private key is read only by `backup.sh`; set
   `BACKUP_SIGNING_*` and a distinct key ID.
3. Release signing. Keep its private key on the controlled build station. Transfer
   the public key to `/etc/secure-transmission/trust/release-signing-public.pem` by a separate
   authenticated channel and verify its fingerprint out of band.

Create an `age` recovery identity offline. Configure only its recipient on the
server. Keep the private identity offline except during an authorized restore.

## Prepare a release on the controlled build station

Stage the digest-bearing Node, NGINX, and PostgreSQL base/runtime images, the offline Syft
and Grype tools, and a current approved Grype database. Then run:

```sh
scripts/operations/build-offline-bundle.sh \
  --version 1.0.0 \
  --signing-private-key /secure-media/release-private.pem \
  --signing-key-id release-2026-a
```

The builder refuses a base image without a local repository digest and removes
the external Dockerfile frontend, so missing bases fail instead of being silently
authorized by a mutable tag. The build runs locked installs, type checking, backend/frontend tests, image
builds, SPDX SBOM generation, offline vulnerability scans, image export, hashes,
and an Ed25519 signature. Any `--skip-*` flag also requires
`--exception-evidence /approved/change-exception.json`; the signed JSON must name
the exception, change, approver, UTC approval/expiry, and skipped checks. The
target must set the same `ACCEPT_BUILD_EXCEPTION_ID`, otherwise install, deploy,
and reboot fail closed. A skipped gate is not a normal production path.

Transfer the outer archive, its signed transport checksum, detached checksum
signature, and the release public key through approved media and separate trust
channels. Before extracting or executing bundle code, authenticate the checksum
and then the archive:

```sh
openssl pkeyutl -verify -rawin -pubin \
  -inkey /etc/secure-transmission/trust/release-signing-public.pem \
  -in secure-transmission-1.0.0.tar.gz.sha256 \
  -sigfile secure-transmission-1.0.0.tar.gz.sha256.sig
sha256sum --strict --check secure-transmission-1.0.0.tar.gz.sha256
```

Do not invoke `verify-release.sh` or any other bundle script until those checks
succeed. Extract as the dedicated unprivileged deployment account into a new,
empty version directory.

## Commission the target

1. After authenticating the outer archive as above, extract the single archive
   root into the exact version directory. Never overlay an existing release:

   ```sh
   sudo test ! -e /opt/secure-transmission/releases/1.0.0
   sudo install -d -m 0700 -o secure-transmission -g secure-transmission \
     /opt/secure-transmission/releases/1.0.0
   sudo -u secure-transmission -- tar -xzf secure-transmission-1.0.0.tar.gz \
     -C /opt/secure-transmission/releases/1.0.0 \
     --strip-components=1 --no-same-owner --no-same-permissions
   ```

   Omitting `--strip-components=1` creates a nested layout that preflight
   rejects. Run install from the exact directory; `current` advances only after
   validation succeeds.
2. Provision configuration, state, and backup paths outside every immutable release:

   ```sh
   sudo install -d -m 0700 -o secure-transmission -g secure-transmission \
     /opt/secure-transmission /opt/secure-transmission/releases \
     /etc/secure-transmission /etc/secure-transmission/candidates \
     /etc/secure-transmission/secrets \
     /etc/secure-transmission/tls /etc/secure-transmission/trust \
     /var/lib/secure-transmission /var/backups/secure-transmission
   ```

3. Stage the target release as a separate candidate. For an initial install,
   copy `.env.example`; for an upgrade, copy the active canonical environment as
   the baseline. Never edit or overwrite `production.env`:

   ```sh
   VERSION=1.0.0
   CANDIDATE_ENV=/etc/secure-transmission/candidates/${VERSION}.env
   sudo test ! -e "$CANDIDATE_ENV"
   sudo test ! -L "$CANDIDATE_ENV"
   SOURCE_ENV=.env.example
   # For an upgrade, use instead:
   # SOURCE_ENV=/etc/secure-transmission/production.env
   sudo install -m 0600 -o secure-transmission -g secure-transmission \
     "$SOURCE_ENV" "$CANDIDATE_ENV"
   sudo test -f "$CANDIDATE_ENV" && sudo test ! -L "$CANDIDATE_ENV"
   ```

   Apply `deploy/release/release.env` and release-specific changes only to the
   candidate. Set `RELEASES_DIR`, `CURRENT_RELEASE_LINK`, and
   `CANONICAL_ENV_FILE=/etc/secure-transmission/production.env` to their
   commissioned absolute paths and resolve every placeholder. The candidate
   must remain a regular, non-symlink file, mode `0600`, owned by
   `secure-transmission`.
   Keep `DEPLOYMENT_USER=secure-transmission` and
   `DEPLOYMENT_GROUP=secure-transmission`; run every lifecycle command below as
   that account (for example, prefix it with
   `sudo -u secure-transmission --`). This account's controlled Docker access is
   root-equivalent.
4. Copy `deploy/site-config.example.yaml` to
   `/etc/secure-transmission/site-config.yaml`; resolve every placeholder and collect all
   approvals. The file is deliberately JSON-compatible YAML. Preflight parses it
   with `jq` and cross-checks FQDN, bind address, HTTPS port, TLS protocol set,
   database mode/endpoint, HA design, named approvals, change ID, and approval
   time. Single-host and TLS 1.2 exceptions require non-expired UTC deadlines.
   Set `METRICS_ALLOW_CIDR` to the narrow monitoring/management network; NGINX
   denies the metrics endpoint to all other sources.
   For the VPN gateway/firewall production path, validate the workbook before
   any production acceptance claim:

   ```sh
   node scripts/assurance/run-onprem-site-workbook-guard.mjs \
     --workbook /etc/secure-transmission/site-config.yaml \
     --require-no-sentinels
   ```

   This guard rejects local-compose/single-host topology, fewer than four
   paired VPN gateway/firewall instances, fewer than three failure domains,
   missing N+1 300-session surviving capacity, local demo IdP, non-HA
   PostgreSQL, and retained secret-bundle/PFX/private-key names.
5. Put the campus TLS full chain, private key, and CA chain under
   `/etc/secure-transmission/tls`. The leaf certificate must cover `PUBLIC_FQDN`.
6. Put the out-of-band trusted release key under `/etc/secure-transmission/trust`.
   Rollback history,
   operation locks, environment snapshots, and backups must survive changes to the
   `current` release symlink.
7. Generate only ordinary random application secrets:

   ```sh
   scripts/operations/generate-secrets.sh \
     --env-file /etc/secure-transmission/candidates/1.0.0.env
   ```

   This is an initial-install action. On an upgrade the referenced persistent
   secret files already exist, and the helper correctly refuses to replace
   them.

8. Install the policy and backup signing pairs from their ceremonies. Private
   files must be mode `0600` or stricter; public files must not be writable by
   group/other.
9. For an external HA database, set `DATABASE_MODE=external`, the commissioned
   host/port, `DATABASE_SSL=verify-full`, `DATABASE_SSL_SERVER_NAME` to the exact
   DNS name or IP SAN in the server certificate, `DATABASE_NETWORK_INTERNAL=false`,
   and its CA. This deliberately enables container egress only for the commissioned
   DB path and rejects a CA-valid certificate for any other database identity;
   host/network policy must still restrict the path. The bundled backup/restore
   scripts deliberately refuse external mode; execute the approved HA-database
   backup/restore runbook instead.
10. Do not run the full preflight before the verified runtime images are loaded;
    it deliberately rejects missing images. `install.sh` performs verification,
    image load, and full preflight in that order. If the images were already loaded
    through an approved process, run `scripts/operations/preflight.sh --env-file /etc/secure-transmission/candidates/<version>.env`
    separately and do not bypass NTP, TLS, placeholder, key, or permission
    failures.

The ordinary software workflow must preserve the site's persistent identity and
data contract from the active environment: Compose project; database
name/user/mode/endpoint/TLS and storage identity; deployment account IDs; state,
backup, release, current-link, and canonical-env paths; database/session/field
secret paths and contents; policy/backup signing keys and key IDs; backup/support
recipients; release trust root; public FQDN/TLS identity; and commissioned site
identity. Do not rotate or substitute any of them in a release candidate. Only
signed release fields and explicitly approved resource/log changes belong in a
routine overlay. Any persistent identity, key, credential, DNS/PKI, or storage
change is a separate site/data migration requiring its own backup, recovery,
re-encryption or trust-distribution procedure, consumer coordination, and
approval evidence.

## Verify and install

`install.sh` re-verifies the signed checksum manifest and exact file allowlist against the out-of-band
trusted key every time. Its marker includes the exact checksum manifest,
signature, image archive, manifest, version, and trusted-key fingerprint. After
load, every configured image reference must resolve to the content ID and platform
in the signed manifest. `deploy.sh` and boot repeat release/image verification, so
a stale marker, retagged image, or direct deploy cannot bypass authorization.

```sh
scripts/operations/install.sh \
  --env-file /etc/secure-transmission/candidates/1.0.0.env \
  --trusted-public-key /etc/secure-transmission/trust/release-signing-public.pem \
  --connect-address 127.0.0.1
```

The sequence is: verify, load offline images, preflight the candidate, take an upgrade backup
using the still-active previous release, prepare the target database, apply migrations as a one-shot job,
start both API processes and NGINX, wait for readiness, run TLS/Host/header and
negative-auth smoke checks, atomically activate the canonical environment/current
release link, and record the successful release. If a post-start check fails, the
script retains state evidence and stops web/API traffic; it never attempts an
automatic database rollback.

Only successful activation copies the validated candidate to
`/etc/secure-transmission/production.env`; no preparation step writes that
canonical file. Preserve the candidate with the change evidence. After
activation, boot and routine operational commands use `production.env`.

For a later local-database release whose verified images are already loaded, run
the deployment from the target version directory against its candidate:

```sh
scripts/operations/deploy.sh \
  --env-file /etc/secure-transmission/candidates/<version>.env \
  --trusted-public-key /etc/secure-transmission/trust/release-signing-public.pem
```

For external database mode, complete and record the external backup first, then
append `--skip-backup` to that candidate-based command from the target version
directory.
The flag records that the bundled local backup was intentionally bypassed; it is
not a substitute for the completed external backup.

## First named administrator and gateway credential

There is no default account or persistent broad bootstrap token. Create one named
administrator once, with a protected password file:

```sh
umask 077
scripts/operations/bootstrap-admin.sh \
  --env-file /etc/secure-transmission/production.env \
  --username alice.admin \
  --display-name "Alice Admin" \
  --password-file /secure-input/alice.password
```

The command fails if the identity exists and displays the TOTP enrollment URI
once. Record enrollment through the approved dual-control process; do not save it
in shell history or tickets.

Create the VPN/gateway integration token separately:

```sh
umask 077
scripts/operations/bootstrap-gateway-token.sh \
  --env-file /etc/secure-transmission/production.env \
  --name gateway-a \
  --expires-in-days 90 \
  > /etc/secure-transmission/secrets/gateway-a-policy-token
chmod 0600 /etc/secure-transmission/secrets/gateway-a-policy-token
```

It has only `policy:decide`, is emitted once, expires, and fails on name reuse.
It is not an administrator token. Point `SMOKE_GATEWAY_TOKEN_FILE` at a protected
narrow token only when the policy default-deny smoke test is authorized.

Create the monitoring collector credential through the named-admin UI/API with
no role and only the explicit `metrics:read` permission, an owner, and an expiry
of at most 365 days. Restrict `METRICS_ALLOW_CIDR` to the collector/management
network, store the raw token at mode `0600`, set `METRICS_TOKEN_FILE` to that
path, and validate both controls together:

```sh
scripts/operations/smoke.sh --check-metrics \
  --env-file /etc/secure-transmission/production.env \
  --metrics-token-file /etc/secure-transmission/secrets/metrics-read-token
```

Never reuse an administrator or gateway policy token for metrics collection.

## Service startup at boot

Review `deploy/systemd/secure-transmission.service`, particularly paths and the
privileged deployment account, then install it through the site's configuration
management. Enable it only after a successful manual deployment:

```sh
sudo install -m 0644 deploy/systemd/secure-transmission.service \
  /etc/systemd/system/secure-transmission.service
sudo systemctl daemon-reload
sudo systemctl enable --now secure-transmission.service
```

The unit always reads `/etc/secure-transmission/production.env` and the controlled
`current` symlink. Boot startup re-verifies signed files and loaded image IDs,
reruns full configuration/site/TLS/time preflight, and then starts containers;
Docker restart policy cannot publish traffic before that gate. Boot never runs
migrations. Upgrades must stage a new candidate without editing
`production.env`, then run `deploy.sh --env-file /etc/secure-transmission/candidates/<version>.env --trusted-public-key /etc/secure-transmission/trust/release-signing-public.pem`
in a change window.
The unit orders after the host time-sync target and retries a bounded number of
times while NTP or Docker becomes ready; a persistent preflight failure remains
fail-closed and requires correction rather than bypass.
Enabling the unit also installs it as a Docker wanted unit; `PartOf=docker.service`
stops it before Docker and Docker startup reruns the signed gate. A daemon restart
therefore restores service only after verification/preflight, not by container
auto-start.

## Routine operations

```sh
docker compose --env-file /etc/secure-transmission/production.env \
  -f compose.yaml --profile local-db ps --all
scripts/operations/smoke.sh --env-file /etc/secure-transmission/production.env
scripts/operations/backup.sh --env-file /etc/secure-transmission/production.env --reason scheduled
scripts/operations/support-bundle.sh --env-file /etc/secure-transmission/production.env --since 24h
```

Backup output is age-encrypted, then attested with a dedicated Ed25519 key. Keep
the `.age`, `.attestation`, and `.attestation.sig` files together. The backup
script never deletes retained backups.
Backup, deploy, migration, rollback, and restore share one persistent exclusive
operation lock, so a scheduled dump cannot race a schema or recovery change.
For external database mode, omit `--profile local-db`, do not run `backup.sh` or
`restore.sh`, and use the commissioned HA database backup/recovery commands.

## Durable destructive-recovery gate

Before a local `pg_restore` can change the database, the workflow durably creates
two mode-`0600` files under `STATE_DIR/gates` and flushes them to disk:

- `recovery.pending.json` records the operation (`restore` or
  `rollback-restore`), source and target release, exact encrypted-backup SHA-256,
  and start time. It contains no secret or decryption key.
- `recovery.validation-token` is a private, randomly generated recovery
  capability used only by the locked scripts while the public edge is gated.

Treat the files as one indivisible recovery gate. Normal start, deploy, backup,
and other lifecycle operations fail closed while either file remains. A web
container started with the pair present verifies that both are regular,
non-symlink files, then enters static recovery mode: ordinary requests to the
commissioned HTTPS site receive `503`, while only the recovery script's
token-scoped requests can pass. An incomplete, unsafe, or malformed pair makes
web startup fail. Unknown Host/SNI remains independently closed.

Recovery first runs mandatory portal and dependency-aware readiness checks on
container-internal TLS port `9443`; Compose does not publish that listener and it
must never be added to host ports, a proxy, or a load balancer. Unless a
standalone restore has a separately approved `--skip-smoke` exception, the
script then runs its full public smoke suite with the private token while every
ordinary public request remains gated. Engineers must never display, copy,
transmit, or manually use the token, set its HTTP header, or invoke the private
token option of `smoke.sh`.

The marker and token survive a partial restore, process kill, Docker failure,
`SIGKILL`, or host loss. A standalone restore retains both through migrations,
the unpublished `9443` checks, and token-scoped public smoke. A
rollback-with-restore also retains both through target release activation. Only
after those required checks pass does the workflow stop the static recovery web
edge and verify it is no longer running while both gate files still exist. It
then retires both files, force-recreates web in normal mode, and runs a final
ordinary, unscoped public smoke. Normal-mode NGINX dynamically returns `503` if
either gate file reappears. If final validation fails, the workflow recreates the
gate before stopping web/API services.

This ordering makes every interruption fail closed: before retirement the pair
remains resumable, while after retirement the static edge is already stopped and
canonical `start.sh` can launch a fresh normal edge. Never recover or reuse an
embedded token. Follow the evidence-gated restart procedure in
`deploy/TROUBLESHOOTING.md` when an interruption occurs in this transition.

Never edit, move, copy, truncate, or delete either recovery file manually. Doing
so can expose a partially restored database or disclose the validation
capability. Resume only the operation named by the marker, with the same target
release and the exact same encrypted backup bytes. The workflow recomputes the
backup hash and rejects any mismatch. Ordinary production recovery commands
must use canonical `/etc/secure-transmission/production.env`; candidate
environments are only for install or software upgrade.

Test restore regularly only on a dedicated isolated validation host/project. It
must have its own active canonical release, its own
`/etc/secure-transmission/production.env`, database, state, keys, and network
boundary. Never point a second environment file at the production Compose
project or production database:

```sh
/opt/secure-transmission/current/scripts/operations/restore.sh \
  --env-file /etc/secure-transmission/production.env \
  --backup /approved/backup.tar.gz.age \
  --identity /offline-media/backup-age-key.txt \
  --confirm-destructive-restore
```

Restore verifies sender signature before decryption, ciphertext hash, an exact
regular-file archive allowlist, inner hashes, database name, release, and schema
compatibility before stopping traffic or invoking `pg_restore`.

If a standalone production restore is interrupted, run the same release and
backup command again with `--resume-recovery`:

```sh
cd /opt/secure-transmission/releases/<EXACT_TARGET_RELEASE>
./scripts/operations/restore.sh \
  --env-file /etc/secure-transmission/production.env \
  --backup /approved/exact-same-backup.tar.gz.age \
  --identity /offline-media/backup-age-key.txt \
  --confirm-destructive-restore \
  --resume-recovery
```

Repeat any originally required compatibility approval flag. Do not use
`--resume-recovery` to select a different restore point; it also fails when no
pending marker exists. `--resume-recovery` does not authorize a validation skip.
On standalone restore, separately approved `--skip-smoke` skips both the
token-scoped public recovery smoke and the final ordinary public smoke; the
unpublished `9443` recovery validation always remains mandatory. Rollback does
not offer a smoke-skip option.

For code-only rollback, prove database backward compatibility:

```sh
scripts/operations/rollback.sh --env-file /etc/secure-transmission/production.env \
  --confirm-rollback --confirm-db-compatible
```

Code-only rollback additionally requires the current and target signed migration
set digests to be exactly identical. Otherwise supply the matching pre-deploy
backup for local mode, or execute the external-HA recovery runbook. Successful
rollback atomically activates the target environment and `current` symlink;
failure reverts canonical activation and keeps failed traffic out of service. No
script attempts a down migration.

Resume an interrupted rollback-with-restore only with the target release and
backup recorded in the marker:

```sh
/opt/secure-transmission/current/scripts/operations/rollback.sh \
  --env-file /etc/secure-transmission/production.env \
  --to-version <EXACT_TARGET_RELEASE> \
  --restore-backup /approved/exact-same-backup.tar.gz.age \
  --confirm-rollback \
  --resume-recovery
```

A `restore` marker cannot be resumed through `rollback.sh`, and a
`rollback-restore` marker cannot be resumed as a standalone restore.

## Commissioning evidence

Retain release signature and checksums, SBOMs, vulnerability results, completed
site workbook, preflight output, backup attestation, migration output, Compose
status, smoke results, DNS/TLS tests, firewall/VPN/CA/SIEM evidence, direct-IP
denial results, failover tests, approvers, change ID, rollback point, and final
configuration hashes.

See `deploy/TROUBLESHOOTING.md` for symptom-based diagnosis.
