# Agent Runtime Packaging Implementation

## Scope and classification

This checkpoint delivers the bounded Docker packaging portion of `HDNS-B0012` / ADR-0027. It does not claim production activation, mandatory mTLS, signed per-zone fencing, certificate renewal supervision, or independent DNS serving continuity.

Classification: `VERIFIED_CODE`, `VERIFIED_CONFIGURATION`, `VERIFIED_TEST`, `PARTIAL`.

## Implemented

- `services/agent/Dockerfile` builds the Go Agent with `CGO_ENABLED=0`, injects the canonical product version, and validates the copied `VERSION` file in both build and runtime stages.
- The runtime image is Alpine-based, runs as UID/GID `10001:10001`, exposes only the local health port, creates a writable `/var/lib/hexdns-agent` state directory, and declares a container health check for `/healthz`.
- `deploy/onprem/docker-compose.vm3-dns-data-plane.yml` adds an opt-in `agent` profile on the DNS data-plane network. The profile uses a read-only root filesystem, dropped capabilities, `no-new-privileges`, bounded pids/memory/CPU, a no-exec `/tmp`, bounded log rotation, and a named state volume.
- The profile forces `allowApply`, service reload, and service restart off. It is a shadow/observation profile until node identity, typed activation brokers, and production mTLS policy are supplied.
- `HEXDNS_AGENT_LISTEN_ADDR` is now an explicit environment override so a container can bind its health endpoint to the container interface rather than the loopback-only development default.
- `deploy/onprem/scripts/build-dev-images.sh` builds the Agent image alongside Manager and Console images; `.env.example` documents the image input.

Evidence:

- `services/agent/Dockerfile`
- `services/agent/internal/config/config.go:112-118`
- `services/agent/internal/config/config_test.go:17-55`
- `deploy/onprem/docker-compose.vm3-dns-data-plane.yml:9-51`
- `deploy/onprem/scripts/build-dev-images.sh:51-80`

## Verification

The following current-worktree checks passed:

- `make test-agent`
- `docker build --provenance=false --pull=false --build-arg VERSION="$(python3 scripts/release/product_version.py)" -f services/agent/Dockerfile -t hexdns/agent:local-current .`
- Disposable container smoke with `--read-only`, `--cap-drop ALL`, `no-new-privileges`, bounded resources, a named state volume, and `HEXDNS_AGENT_LISTEN_ADDR=0.0.0.0:18080`: `/healthz` returned `200` with `status=ok`, image user was `10001:10001`, and Docker reported `ReadonlyRootfs=true`.
- `docker compose --env-file /dev/null -f deploy/onprem/docker-compose.vm3-dns-data-plane.yml --profile agent config`
- `python3 scripts/quality/check_compose.py` rendered all 11 maintained Compose sets; the existing non-strict hardening baseline remains separate and reports retained findings for other services.

The same current worktree also passed `make frontend-quality-image` and `make frontend-quality-all` as run `t0395-d518801c-20933` on the shared `linux/arm64` daemon: all 41 migrations, PostgreSQL BFF custody 16/16, BFF/session/OIDC 101/101, SSR/CSP 24 Bun plus 6 Node tests, lint across 194 files with zero errors, and 144/144 browser/API/mock contracts with zero skipped/flaky/unexpected outcomes. The Manager image was `sha256:618ae9fb9f85d1b1de547bbc8fc60ce4d6f2b28c70a4187cd2b7763255b1b2a1`, PostgreSQL `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`, quality image `sha256:3c2b46990b26e5ff7146f0081e56cff8b2508aff5439b918f1fd75472d80a8e3`, source fingerprint `15605b97857ee5184a961264dbfdcc54fa05027ed01c9eab6f2fcfca1d4682b7`, and retained evidence SHA-256 `7bf96953332266cf5ef199554a467a857a175bb2622ac8c5d9031ef80b5f0e30`. Exact cleanup and source stability passed. This aggregate is same-daemon evidence only and does not close clean-target `HDNS-T0398`.

## Remaining boundary

The image/profile is packaging and shadow-runtime evidence only. No Agent config file or node credential is baked into the image. The image and on-prem VM3 profile default to explicit mTLS and fail closed without a node identity; production still must provide node identity and CA/client material through the approved secret/configuration path. The Agent still lacks the ADR-0027 typed activation broker, effective PowerDNS/Unbound/dnsdist read-back, mandatory signed desired-state policy, per-zone writer fencing, supervised certificate renewal proof, and independent outage/restart or serving-continuity evidence. `HDNS-B0012` therefore remains `In Progress`; product, release, production, and GA remain `NO-GO / UNVERIFIED`.
