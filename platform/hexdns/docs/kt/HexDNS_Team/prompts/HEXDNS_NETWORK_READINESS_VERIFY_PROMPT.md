# Prompt: Production Network Portability Hardening

Run at `/Users/anuragkumar/Desktop/onprem-kit`.

```text
Goal: audit and harden both products so the integration works on a real on-prem air-gapped network, not only this development machine.

Production model:
SecureCommKit host/pod/VM -> HTTPS/mTLS -> HexDNS Manager API internal FQDN or IP -> DNS-01 -> authoritative DNS -> step-ca.

Reject production use of:
- localhost
- 127.0.0.1
- host.docker.internal
- lab-only names
- http://
- insecureSkipVerify
- NODE_TLS_REJECT_UNAUTHORIZED=0

Accept production use of:
- FQDN with valid SAN and trusted CA
- IP endpoint only if cert contains IP SAN
- mTLS client certificate where required

Tasks:
1. Search both repos for localhost/lab hardcoding.
2. Classify occurrences as test-only, docs lab example, runtime bug, production config bug, or unknown.
3. Fix runtime/production bugs.
4. Ensure SecureCommKit production config requires HTTPS/mTLS, CA bundle, server verification, and no insecure bypass.
5. Ensure HexDNS production docs/config support bind address, TLS/mTLS cert paths, and internal FQDN/IP SAN.
6. Add/update docs/testing/NETWORK_PORTABILITY_TEST_PLAN.md.
7. Run tests in changed repos.
8. Commit separately per repo.

Final output:
CROSS_REPO_NETWORK_PORTABILITY_RESULT:
OVERALL_STATUS:
HEXDNS_CHANGED:
SECURECOMMKIT_CHANGED:
PRODUCTION_LOCALHOST_REJECTED:
PRODUCTION_HTTP_REJECTED:
FQDN_HTTPS_SUPPORTED:
IP_HTTPS_SUPPORTED:
MTLS_CONFIG_SUPPORTED:
SAN_VERIFICATION_REQUIRED:
LAB_PROFILE_STILL_SUPPORTED:
FILES_CHANGED_HEXDNS:
FILES_CHANGED_SECURECOMMKIT:
COMMITS_HEXDNS:
COMMITS_SECURECOMMKIT:
TEST_COMMANDS_RUN_HEXDNS:
TEST_COMMANDS_RUN_SECURECOMMKIT:
TESTS_PASSED:
TESTS_FAILED:
SECURITY_RESULT:
PRODUCTION_NETWORK_READINESS:
BLOCKERS:
NEXT_ACTION:
```
