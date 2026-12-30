#!/usr/bin/env python3
"""Static contract checks for the on-prem signed desired-state boundary."""

from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
COMPOSE = ROOT / "deploy/onprem/docker-compose.vm1-management.yml"
AGENT_COMPOSE = ROOT / "deploy/onprem/docker-compose.vm3-dns-data-plane.yml"
ENV_EXAMPLE = ROOT / "deploy/onprem/.env.example"
README = ROOT / "deploy/onprem/README.md"
DOCKERFILE = ROOT / "services/agent/Dockerfile"


def require_all(source: str, tokens: tuple[str, ...], label: str) -> None:
    missing = [token for token in tokens if token not in source]
    if missing:
        raise SystemExit(f"{label} is missing required signed-state contract: {missing}")


def main() -> int:
    manager = COMPOSE.read_text(encoding="utf-8")
    agent = AGENT_COMPOSE.read_text(encoding="utf-8")
    env = ENV_EXAMPLE.read_text(encoding="utf-8")
    readme = README.read_text(encoding="utf-8")
    dockerfile = DOCKERFILE.read_text(encoding="utf-8")

    require_all(
        manager,
        (
            'HEXDNS_DESIRED_STATE_SIGNING_ENABLED: "true"',
            "HEXDNS_DESIRED_STATE_SIGNING_PRIVATE_KEY_FILE: ${HEXDNS_DESIRED_STATE_SIGNING_PRIVATE_KEY_FILE:-/manager-signing/manager-signing.key}",
            "HEXDNS_DESIRED_STATE_SIGNING_PUBLIC_KEY_FILE: ${HEXDNS_DESIRED_STATE_SIGNING_PUBLIC_KEY_FILE:-/manager-signing/manager-signing.pub}",
            'HEXDNS_DESIRED_STATE_SIGNING_DEV_AUTO_CREATE: "false"',
            'HEXDNS_DESIRED_STATE_EXPIRY_ENFORCED: "true"',
            'HEXDNS_REQUIRE_AGENT_ZONE_DELIVERY_FENCES: "true"',
            'HEXDNS_ENABLE_AGENT_ZONE_RECORD_SETS: "true"',
            "HEXDNS_SECRETS_ENCRYPTION_MODE: ${HEXDNS_SECRETS_ENCRYPTION_MODE:-file-key}",
            "HEXDNS_SECRETS_KEY_FILE: ${HEXDNS_SECRETS_KEY_FILE:-/manager-secrets/secrets.key}",
            "HEXDNS_SECRETS_KEY_ID: ${HEXDNS_SECRETS_KEY_ID:-manager-primary}",
            'HEXDNS_SECRETS_DEV_AUTO_CREATE: "false"',
            "HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE: ${HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE:-true}",
            "HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER: ${HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER:-${HEXDNS_DNS_IP:-10.20.10.30}}",
            "HEXDNS_ACME_DNS01_AUTHORITATIVE_PORT: ${HEXDNS_ACME_DNS01_AUTHORITATIVE_PORT:-53}",
            "HEXDNS_ACME_DNS01_AUTHORITATIVE_PROTOCOL: ${HEXDNS_ACME_DNS01_AUTHORITATIVE_PROTOCOL:-tcp}",
            "HEXDNS_ACME_DNS01_AUTHORITATIVE_TIMEOUT_MS: ${HEXDNS_ACME_DNS01_AUTHORITATIVE_TIMEOUT_MS:-2000}",
            ":/manager-signing:ro",
            ":/manager-secrets:ro",
        ),
        "VM1 Manager compose",
    )
    require_all(
        agent,
        (
            "HEXDNS_AGENT_RUNTIME_PROFILE: ${HEXDNS_AGENT_RUNTIME_PROFILE:-production}",
            "HEXDNS_AGENT_AUTH_MODE: ${HEXDNS_AGENT_AUTH_MODE:-mtls}",
            'HEXDNS_AGENT_REQUIRE_MTLS: "true"',
            'HEXDNS_AGENT_VERIFY_DESIRED_STATE_SIGNATURE: "true"',
            'HEXDNS_AGENT_DESIRED_STATE_EXPIRY_ENFORCED: "true"',
            'HEXDNS_AGENT_DESIRED_STATE_SIGNING_PUBLIC_KEY_FILE: "/etc/hexdns-agent/keys/manager-signing.pub"',
            "HEXDNS_AGENT_CERTIFICATE_RENEWAL_ENABLED: ${HEXDNS_AGENT_CERTIFICATE_RENEWAL_ENABLED:-true}",
            "HEXDNS_AGENT_CERTIFICATE_KEY_ROTATION_ENABLED: ${HEXDNS_AGENT_CERTIFICATE_KEY_ROTATION_ENABLED:-true}",
            "Node-identity certificate and key renewal are mandatory in the production Agent",
        ),
        "VM3 Agent compose",
    )
    require_all(
        env,
        (
            "HEXDNS_AGENT_RUNTIME_PROFILE=production",
            "HEXDNS_AGENT_AUTH_MODE=mtls",
            "HEXDNS_AGENT_REQUIRE_MTLS=true",
            "HEXDNS_AGENT_ALLOW_INSECURE_HTTP=false",
            "HEXDNS_AGENT_CERTIFICATE_RENEWAL_ENABLED=true",
            "HEXDNS_AGENT_CERTIFICATE_KEY_ROTATION_ENABLED=true",
            "HEXDNS_MANAGER_SIGNING_KEY_DIR=",
            "HEXDNS_DESIRED_STATE_SIGNING_PRIVATE_KEY_FILE=",
            "HEXDNS_DESIRED_STATE_SIGNING_PUBLIC_KEY_FILE=",
            "HEXDNS_DESIRED_STATE_EXPIRY_ENFORCED=true",
            "HEXDNS_REQUIRE_AGENT_ZONE_DELIVERY_FENCES=true",
            "HEXDNS_ENABLE_AGENT_ZONE_RECORD_SETS=true",
            "HEXDNS_MANAGER_SECRETS_DIR=",
            "HEXDNS_SECRETS_ENCRYPTION_MODE=file-key",
            "HEXDNS_SECRETS_KEY_FILE=/manager-secrets/secrets.key",
            "HEXDNS_SECRETS_DEV_AUTO_CREATE=false",
            "HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE=true",
            "HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER=",
            "HEXDNS_ACME_DNS01_AUTHORITATIVE_PROTOCOL=tcp",
        ),
        "on-prem environment example",
    )
    require_all(
        readme,
        (
            "fail-closed",
            "private key remains on VM 1",
            "copy only the matching public key to VM 3",
            "auto-create disabled",
            "HEXDNS_ENABLE_AGENT_ZONE_RECORD_SETS=true",
            "HEXDNS_SECRETS_ENCRYPTION_MODE=file-key",
            "openssl rand -base64 32",
            "HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE=true",
            "approved authoritative server or",
            "certificate and key renewal are mandatory",
            "HTTPS `authMode=mtls`",
        ),
        "on-prem README",
    )
    require_all(
        dockerfile,
        (
            "ENV HEXDNS_AGENT_RUNTIME_PROFILE=production",
            "ENV HEXDNS_AGENT_AUTH_MODE=mtls",
            "ENV HEXDNS_AGENT_REQUIRE_MTLS=true",
            "ENV HEXDNS_AGENT_CERTIFICATE_RENEWAL_ENABLED=true",
            "ENV HEXDNS_AGENT_CERTIFICATE_KEY_ROTATION_ENABLED=true",
            "ENV HEXDNS_AGENT_VERIFY_DESIRED_STATE_SIGNATURE=true",
            "ENV HEXDNS_AGENT_DESIRED_STATE_EXPIRY_ENFORCED=true",
            "ENV HEXDNS_AGENT_REQUIRE_ZONE_DELIVERY_FENCES=true",
        ),
        "Agent Dockerfile",
    )
    if 'HEXDNS_DESIRED_STATE_SIGNING_DEV_AUTO_CREATE: "true"' in manager:
        raise SystemExit("VM1 Manager compose must not enable signing-key auto-create")

    print("on-prem signed desired-state contract: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
