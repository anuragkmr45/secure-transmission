# HexDNS Bruno API Clients

These collections are repo-native Bruno OpenCollection YAML clients generated from:

- `services/manager-api/openapi/openapi.yaml`
- `contracts/hexdns-hexshield/v1/openapi.yaml`

Collections:

- `manager/`: full Manager API operation inventory plus `_qa-smoke` requests.
- `hexshield/`: full HexShield contract API operation inventory plus `_qa-smoke` requests.

Environments:

- `local`: `http://localhost:8080`
- `docker-lab`: `http://127.0.0.1:18080`
- `ci`: `http://manager-api:8080`

Secrets are intentionally empty. Supply credentials or tokens at runtime:

```sh
make bruno-manager-public-smoke

BRUNO_MANAGER_USERNAME=... \
BRUNO_MANAGER_PASSWORD=... \
make bruno-manager-auth-smoke

BRUNO_HEXSHIELD_TOKEN=... \
make bruno-hexshield-smoke
```

Set `BRUNO_REPORT_DIR=.bruno-reports` to write local JSON/JUnit reports. The report directory is ignored by Git.
