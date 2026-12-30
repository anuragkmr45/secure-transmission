# Linux gateway operations

## Prerequisites and network contract

Use a dedicated Linux gateway node or host. Before enabling application routes:

1. The VPN interface exists (sample name `st-vpn0`).
2. The protected routed interface exists (sample name `st-app0`).
3. Application VIPs are routed addresses visible unchanged at the nftables
   forward hook.
4. Client networks have no route to application VIPs except through the VPN
   gateway VIP.
5. Backend and upstream firewalls accept application traffic only from the
   gateway path.
6. Time is synchronized from the approved on-premises NTP source.
7. A separate host-input firewall protects SSH, Kubernetes, metrics, tunnel
   handshakes, DNS, PKI, and identity-provider endpoints.

The reconciler's forward-chain policy drops forwarding on interfaces beyond
the two named interfaces as well. Run it only on a gateway dedicated to this
role.

Install the target distribution's maintained `nftables` and
`conntrack-tools` packages and use Node.js 22 or later. Pin and test the exact
OS/kernel/package build used in production.

## Files and permissions

Suggested layout:

```text
/opt/secure-transmission/firewall-reconciler/   root:root, read-only
/etc/secure-transmission/firewall.json          root:root, 0600
/etc/secure-transmission/policy-keys.json        root:root, 0644
/etc/secure-transmission/secrets/firewall-ack-private-key.pem
                                                root:root, 0400
/etc/secure-transmission/firewall-ack-keyring.json
                                                root:root, 0400
/var/lib/secure-transmission/firewall/           root:root, 0700, persistent
/run/secure-transmission/gateway-policy.json     root:root, 0600
/run/secure-transmission/firewall-apply-ack.json root:st-firewall-ack, 0640
```

The state directory must be on durable local storage. Do not put it on an
ephemeral Kubernetes volume. Backup/restore must preserve the highest
generation. Restoring an older state file is a policy rollback vulnerability;
after disaster recovery, issue a generation greater than every generation
previously used.

Copy `examples/firewall.example.json`, replace every environment-specific
value, and copy `examples/keyring.example.json` with real public keys. Validate
JSON before starting the unit. The example uses a one-second watchdog so a
snapshot written after the gateway agent's three-second conditional poll is
normally committed inside the five-second application-revocation target.
Filesystem scheduling, signature verification, nftables commit, and conntrack
cleanup must all be included in the measured result.

Set `minimumPolicyEpoch` to the latest commissioned control-plane policy epoch
for that gateway fleet, and ratchet it forward after site restore or promotion
if older signed snapshots may still exist. Production configuration evidence
requires `minimumPolicyEpoch >= 1`; the reconciler rejects a validly signed
snapshot whose payload `policyEpoch` is below the configured floor, even when
its generation is otherwise newer.

Create one static `st-firewall-ack` group per host and add only the gateway
agent service account. Generate a unique local key for each gateway:

```text
openssl genpkey -algorithm Ed25519 \
  -out /etc/secure-transmission/secrets/firewall-ack-private-key.pem
openssl pkey \
  -in /etc/secure-transmission/secrets/firewall-ack-private-key.pem \
  -pubout -out /etc/secure-transmission/firewall-ack-public-key.pem
chmod 0400 /etc/secure-transmission/secrets/firewall-ack-private-key.pem
```

Copy only the public key into the agent's acknowledgement keyring with the
same unique `keyId` and a bounded validity window. The policy-signing and
firewall-acknowledgement keys must be unrelated. The acknowledgement private
key never leaves the gateway and is available only to the root firewall
service through `LoadCredential`.

For rotation, first add the new public key with an overlapping validity window
to the agent keyring, restart the agent, switch the firewall `keyId` and private
key, confirm new signed acknowledgements, and only then remove the old public
key after its maximum acknowledgement staleness and every old process are
gone.

## Startup ordering

The deny-all table must be installed before the VPN service starts accepting
clients or the protected interface gains a usable route. A sample unit is in
`examples/secure-transmission-firewall.service`.

At startup, `watch`:

1. takes an exclusive root-owned lock;
2. reads and validates durable state;
3. converts an interrupted `reserved` update or expired state to deny-all;
4. atomically reasserts the persisted policy (or deny-all);
5. fsyncs a signed applied/degraded/fail-closed acknowledgement; and
6. only then reads candidate snapshots.

Make the VPN gateway service declare:

```text
Requires=secure-transmission-firewall.service
After=secure-transmission-firewall.service
```

and add an explicit readiness check for a successful firewall startup. Do not
rely only on service ordering in Kubernetes: a gateway pod/node must not become
an advertised BGP/LoadBalancer endpoint until the firewall is ready.

For a rolling upgrade from the delivery-only release, deploy the new firewall
binary, acknowledgement private key, group, config, and systemd unit first.
Confirm that `firewall-apply-ack.json` is refreshed every watchdog interval,
then deploy the acknowledgement keyring and acknowledgement-enabled gateway
agent. Legacy firewall configuration without `acknowledgement` remains
accepted only for this staged order and must not be left in production.

Before promoting a gateway, run the local production-configuration guard and
retain its JSON evidence:

```text
node scripts/assurance/run-firewall-production-config-guard.mjs
```

It rejects missing acknowledgement configuration, missing
`acknowledgement.signedEnvelopeV2`, malformed ML-DSA-65 provider command
configuration, policy/ACK key-ID overlap, ACK private-key path reuse, an
unpinned signed-policy epoch floor, and watchdog intervals slower than one
second. This is configuration-shape evidence only; target-host service
ordering, DAC, secret distribution, commissioned ML-DSA provider custody, and
kernel-state monitoring still require commissioned evidence.

Schema-v1 durable firewall state has no policy payload digest. On its first
candidate after upgrade, the reconciler can adopt a digest only when the
currently valid signed envelope has exactly the already-applied generation,
expiry, and canonical tuple set. Any difference or subsequent duplicate is a
replay. Until adoption, no applied acknowledgement is issued.

## Reconciliation outcomes

- `applied`: policy and required conntrack removals completed.
- `applied-degraded`: the policy is enforced, but one or more already-denied
  conntrack records could not be removed. The list remains durable and retries.
- `rejected`: signature, schema, target, time, or generation failed. A valid
  current baseline stays enforced; otherwise it is deny-all.
- `fail-closed`: no application tuple is allowed.
- fatal exit: the process could not confirm the kernel state or durable state.
  Withdraw the gateway from service and alert; do not advertise it as healthy.

The signed acknowledgement maps `applied` to ready, `applied-degraded` to
`degraded`, and deny-all/reserved state to `failClosed`. The gateway agent
accepts only a fresh exact `applied` acknowledgement. An acknowledgement write,
fsync, signing-key, or directory safety failure is fatal even when nftables
commit succeeded: silently reporting an unacknowledged kernel state is not
allowed.

Every fatal exit, replay, invalid signature, expiry, fail-closed transition, and
pending conntrack deletion must be shipped to the on-premises monitoring and
audit system. This slice emits structured JSON but does not ship logs itself.

## HA deployment

Each gateway has:

- its own `gatewayId`;
- an independently durable high-water state;
- the same trusted signing roots where appropriate;
- a snapshot explicitly addressed to that gateway;
- an independent readiness/route-advertisement decision.
- its own acknowledgement private key and key ID; never copy a private
  acknowledgement key between gateways.

Never share an nftables table between two reconcilers. The table name is
exclusive to this process, and only one process may manage it on a host.

In Kubernetes, manipulating host nftables requires host-network namespace
access and `CAP_NET_ADMIN`; those permissions are powerful. Prefer a
node-resident, systemd-managed agent on dedicated tainted gateway workers.
If packaging it as a privileged DaemonSet, perform a separate pod-security,
host-namespace, upgrade-ordering, and CNI interaction review. Ordinary
Kubernetes NetworkPolicy is not a substitute for this gateway policy or the
physical no-bypass firewall.

## Acceptance gates

Before production approval, add a privileged Linux network-namespace test and
prove all of the following on the actual kernel/package build:

- `nft --check` accepts generated IPv4, TCP, UDP, empty, and maximum-size
  policies. If `allowIpv6Tuples` is enabled for a future site, add generated
  IPv6 policy checks plus retained IPv6 tunnel-pool, packet-path, conntrack,
  no-bypass, and HA failover evidence before production approval.
- Allowed request and response packets pass; every tuple mismatch and every
  direct/non-tunnel path drops.
- A removed tuple stops passing on the atomic commit and its matching conntrack
  entry disappears; from committed control-plane policy change through
  conntrack deletion, the shipped three-second poll/one-second watchdog profile
  meets the five-second target under peak accepted load.
- Snapshot expiry becomes deny-all within the watchdog interval.
- Kill/restart at every reservation/apply/persist boundary never restores an
  older policy.
- Invalid signatures, unknown keys, wrong gateway IDs, replay, malformed JSON,
  stale signed policy epochs, and state corruption never add access.
- Acknowledgement signature/payload/file tampering, old-generation replay,
  wrong gateway, stale/future apply time, expired keys, and payload-digest
  substitution never create gateway readiness.
- Killing the firewall watcher, blocking acknowledgement publication, forcing
  degraded conntrack cleanup, and installing deny-all withdraw the
  control-plane gateway lease and stop new CONNECT authorization within the
  configured bounds; disabled administrator state also drains established
  sessions.
- Crash/restart between nftables commit, durable applied-state save, and
  acknowledgement rename never publishes a false applied generation.
- Control-plane outage retains only an unexpired signed policy, then denies.
- The target 300-tunnel/N-1 workload meets the project's throughput, latency,
  flow-count, reconnect, rekey, failover, and 24–72 hour soak thresholds.
- CNI, kube-proxy, load-balancer/BGP, host-input firewall, and this base chain
  compose without a bypass.
- Upgrade and rollback preserve the high-water mark and never expose the
  protected interface before deny-all is ready.

The rule-per-tuple compiler is intentionally clear and auditable. If benchmark
results require nftables concatenated sets, implement that as a reviewed
compiler change and rerun every behavioral and crash-safety gate; do not weaken
the policy to gain throughput.
