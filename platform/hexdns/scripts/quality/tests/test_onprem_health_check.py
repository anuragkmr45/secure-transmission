#!/usr/bin/env python3
"""Static contract checks for the on-prem certificate-validating health probe."""

from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "deploy/onprem/scripts/health-check.sh"


def main() -> int:
    source = SCRIPT.read_text(encoding="utf-8")
    syntax = subprocess.run(["sh", "-n", str(SCRIPT)], check=False)
    if syntax.returncode:
        raise SystemExit("health-check.sh failed POSIX shell syntax validation")

    forbidden = ("--insecure", "curl_args", "curl $curl_args")
    for token in forbidden:
        if token in source:
            raise SystemExit(f"health-check.sh contains forbidden insecure invocation: {token}")

    required = (
        "HEXDNS_CONSOLE_CA_FILE",
        "HEXDNS_POWERDNS_API_URL",
        "HEXDNS_POWERDNS_CA_FILE",
        "valid_powerdns_server_id",
        "PowerDNS server ID is invalid",
        "--cacert",
        "PowerDNS API key is a placeholder; skipping API probe",
        "HTTPS CA bundle is missing; refusing an insecure probe",
    )
    for token in required:
        if token not in source:
            raise SystemExit(f"health-check.sh is missing required TLS probe contract: {token}")

    print("on-prem health-check TLS contract: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
