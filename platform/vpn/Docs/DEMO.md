# Secure Transmission Demo

Consolidated on 21 September 2026. This is the standalone demonstration guide: topology, prerequisites, setup, enrollment, presentation, negative checks, recovery and cleanup. All commands are future instructions. No demo, Docker command, installer or test was run during consolidation.

## Choose the demonstration lane

| Lane | What it can demonstrate | What it cannot establish |
| --- | --- | --- |
| Read-only walkthrough | Architecture, code, portal/client flow and acceptance plan | Any running behavior; use this lane on a PC without Docker or the toolchains |
| Stage 1 device-mTLS gateway | Named-user/MFA login, certificate-derived device, explicit application grant and protected application proxy | An IKE/IPsec tunnel, Windows bypass resistance or production HA |
| Integrated IKE opt-in | Broker admission → strongSwan/VICI → XFRM → signed exact-tuple firewall and ACK, on a supported host | Production acceptance without target Windows, Linux, capacity and failure evidence |
| Split application host | The same workflow with the backend on a separate PC and an explicitly restricted relay | Physical no-bypass unless every alternate route and backend host firewall is checked |

Use one topology consistently. Addresses in older reference chapters are examples from different labs, not detected settings for this PC. The maintained launcher is `scripts/demo-windows.ps1`, which forwards to `scripts/demo/demo-windows.ps1`. The current management listener is TCP 8446 restricted to the selected management device; TCP 8443 serves the user/access path. Earlier chapters describing administration on 8443 are historical compatibility procedures.

## Example topology and prerequisites

Use DHCP reservations or static addresses approved for the demo. Example: control-plane host `192.168.50.10`, optional application PC `192.168.50.20`, clients on `192.168.50.0/24`, and management device `192.168.50.40`. A host address such as `192.168.50.10/24` is not a network CIDR.

| Endpoint | Example purpose |
| --- | --- |
| `https://secure-transmission.local:8446/` | Administrator UI, exact management source only |
| `https://secure-transmission.local:8443/access/` | Approved user's activation/signup/download |
| TCP 9444 | Device-mTLS catalog/broker |
| TCP 9443 | Stage 1 protected application gateway |
| TCP 9445, UDP 500/4500 | Admission and IKE/NAT-T, only for explicitly enabled integrated IKE |
| Docker-only `10.81.0.10:8444` | Embedded demonstration backend |

The host needs Windows PowerShell, a working Linux-container Docker/Compose installation, locked build dependencies or approved offline artifacts, private LAN connectivity and an authenticator. Building client releases additionally requires the pinned .NET/Java/Gradle/WiX toolchains. Each physical client needs the supported Windows x64 build, TPM for the intended key path and an administrator for installation. Installed packaged clients should not need developer toolchains.

Do not expose API TCP 3000 or PostgreSQL TCP 5432 to the LAN. Do not create wildcard firewall rules. Use the maintained scoped firewall/host-preparation helpers and their conflict checks. Name resolution and public CA trust must match the generated certificate SANs.

## First setup and restart

From the repository root on the equipped demo host:

```powershell
.\scripts\demo-windows.ps1 setup -LanAddress 192.168.50.10 -LanCidr 192.168.50.0/24 -ManagementDeviceIp 192.168.50.40
.\scripts\demo-windows.ps1 status
```

Setup creates/validates isolated demo trust, protected runtime secrets and `.env.demo`, applies scoped LAN/management rules, starts the database/migrations/APIs/web edge and bootstraps the named administrator. Follow its credential prompts; do not place passwords or activation codes in command history. View the protected administrator MFA QR locally, enroll the authenticator and remove the QR after verifying login.

An existing configuration uses:

```powershell
.\scripts\demo-windows.ps1 start -LanAddress 192.168.50.10 -LanCidr 192.168.50.0/24 -ManagementDeviceIp 192.168.50.40
.\scripts\demo-windows.ps1 logs
.\scripts\demo-windows.ps1 stop
```

`stop` preserves data. Do not regenerate certificates or delete database volumes as a routine restart. `-ReuseValidatedCertificates` is limited to the launcher's guarded interrupted-bootstrap recovery; it is not permission to reuse unknown or expired material. A changed LAN address requires consistent certificate/configuration/client replacement using the full reconfiguration procedure below.

## Administrator and physical-device onboarding

1. Choose exactly one management device for this lab and log in on TCP 8446 with named administrator credentials and MFA. Credentials do not override the network restriction.
2. On each client, collect the physical hostname, reserved IPv4 address and active physical adapter MAC. Use **Download computer details app** and export CSV, or **Add one computer manually**. Exclude virtual VPN/WSL/Docker adapters.
3. In **Computers**, preview and import the records. New inventory is quarantined/unknown until approval; inventory discovery is not certificate enrollment.
4. Select **Approve and create setup code** for the exact computer. Keep the display-once activation code and the separate six-digit uninstall key in controlled custody.
5. Prepare the device-bound package using its downloaded commissioning record and the Windows release builder/batch builder. Deliver only the matching archive and verify release hashes/publisher trust. Copying Device A's archive to Device B must fail.
6. On the approved client, open `/access/`, redeem activation, create the named user, confirm TOTP and obtain the approved package. Where the retained generic demo flow is deliberately selected, use its source-bound activation contract; do not mix package types or commissioning records.
7. Run the delivered `Install-LocalWindowsClient.cmd` through the approved installation process. The service creates a non-exportable machine key, submits a CSR, validates the returned device certificate and writes protected configuration.
8. Assign the exact user/user group and device/device group to the application. Require MFA, the appropriate source zone and accepted current posture.

| Value | Meaning |
| --- | --- |
| TOTP | Short-lived login code for the named account |
| Activation code | High-entropy, expiring, separately one-use onboarding/commissioning authorization |
| Uninstall key | Administrator-controlled six-digit removal authorization, with versioned verifier |
| Package device UUID | Record binding, not hardware attestation by itself |

Demo issuance may allow an unattested CSR. A TPM-backed key is not proof of remote TPM/AIK attestation. Public CA certificates may be distributed through the controlled trust process; CA private keys, session secrets, database passwords and `.env.demo` must remain on the host.

## Application publication and presentation

For the embedded app, keep the backend Docker-only. For a separate application PC, deliberately select `compose.demo-split-app.yaml`, configure the exact external address, restrict the application host firewall to the intended intermediary and prove denial from the client. Do not assume a proxy prevents direct access to a LAN backend.

Register the application UUID, FQDN, protected VIP/listener, backend, owner and certificate profile. Use **Firewall policies** / **Edit firewall policy** or the matching access-rule workflow to add exact grants. Live changes require the approved change-request ID and current resource versions where enforced. Refresh the catalog after changes.

A ten-minute presentation:

1. Explain the client → authenticated gateway → exact firewall tuple → application path and show the selected lane.
2. Show the imported computer, approval, user and application assignment without exposing secrets.
3. Sign in through the installed client with the named user's MFA. Show only the authorized application catalog.
4. Open the permitted application and correlate user/device/application/session evidence.
5. Show denial for an unassigned user/device and direct backend access.
6. Revoke the exact grant/device, observe withdrawal, then restore only through a new authorized action.
7. Sign out and show that the old session cannot be reused. End with the explicitly unproven production gates.

## Required negative and failure checks

| Scenario | Expected result |
| --- | --- |
| Approved user/device/application, current MFA/posture | Allow through the selected protected lane |
| Missing certificate, wrong device, revoked/expired certificate | Deny |
| Unassigned user on approved device | Deny |
| Wrong package on another PC | Reject installation/commissioning |
| Wrong source, quarantined device or stale posture | Deny |
| Suspended/unpublished app or external runtime not ready | Deny/unavailable |
| Direct backend IP, unapproved port, alternate route | Deny |
| Reused activation/admission/assertion | Reject |
| Logout, revocation, policy expiry or invalid firewall ACK | Withdraw/contain; no stale permissive path |
| Loss of gateway/DNS/control-plane readiness | Declared fail-closed behavior; no public DNS or cleartext escape |
| Management login from ordinary client | Network/identity denial |

Record actual results and timestamps. `run-lan-mvp-acceptance.mjs --mode contract` validates contracts; it is not live packet-path proof. Any unexpected allow stops the demonstration until corrected.

## Integrated IKE and PQC

Integrated IKE is an explicit `-IntegratedIke` opt-in. Run the host's `test-integrated-ike-host.ps1` prerequisite procedure only in the equipped lab; XFRM interface/kernel support and UDP port ownership are hard gates. Releasing Windows IKE ports can affect other VPN use and requires the planned host configuration. Keep the Stage 1 mode if the host does not satisfy the IKE requirements.

The six independent gates are runtime wiring; user/device admission; IKE transport evidence; exact tuple enforcement; bounded withdrawal; and the live negative matrix. A Linux container path does not establish installation/commissioning acceptance on a physical Windows 11 client. A capability summary or signed TLS harness result must not enable a live-connection hybrid badge. Strict IKE PQC still needs RFC 9370/ML-KEM negotiation and downgrade rejection from the actual client/gateway pair.

## HexDNS and split-host variants

When HexDNS is selected, configure the launcher with its explicit resolver/name-resolution mode, publish the exact portal/broker/application records and prove both UDP and TCP DNS. A router-separated appliance needs correct routes, return paths and service rules. Do not substitute a hosts entry for an authoritative-DNS acceptance test. The `verify-hexdns` action checks the selected contract.

Optional snapshot polling requires the real provider endpoint, pinned CA/client identity, allowed signer and signed source/scope/generation. Successful DNS lookup alone does not prove the snapshot integration or HexShield application readiness.

## Troubleshooting and cleanup

Diagnose in order: host/runtime → TCP/UDP reachability → DNS → TLS/SAN/trust/time → identity/MFA → device/certificate/posture → exact grant → broker/admission → firewall ACK → backend. Use scoped diagnostics and correlation IDs. Keep raw credential files and MFA QR material out of reports.

If an installed client blocks connectivity, follow the supported recovery helper and exact recorded package/configuration. Authorized removal uses `Uninstall-SecureTransmissionVpnClient.ps1` and the administrator's uninstall key. The service has distinct `--wfp-break-glass-cleanup` and `--wfp-uninstall-cleanup` operations; follow their preconditions. Do not reset all Windows firewall policy or remove unrelated VPN controls.

Before destructive lab reset, identify the absolute generated directories, confirm the recorded topology, retain any required evidence and back up data. Remove only the disposable demo's scoped firewall/trust/configuration artifacts. Stop is sufficient when a later restart is intended.

## Detailed demo procedures

The chapters below retain exact multi-PC setup, package-building, recovery, HexDNS, IKE and rehearsal procedures. Select the matching topology; older single-host and PFX/browser demonstrations are labeled compatibility material and must not be combined with the current per-device production-target flow. The opening listener and production boundaries override older examples. No previously recorded pass count is a result from this review.

## Reference chapter navigation

- [Secure Application Tunnel Demo](#ref-demo-27-secure-application-tunnel-demo)
- [LAN Demo MVP Operator Runbook](#ref-demo-44-lan-demo-mvp-operator-runbook)
- [Demo Setup Guide](#ref-demo-45-demo-setup-guide)
- [Current Demo End-to-End Guide](#ref-demo-46-current-demo-end-to-end-guide)
- [HexDNS Integrated Demo Runbook](#ref-demo-47-hexdns-integrated-demo-runbook)
- [Windows LAN Demo](#ref-demo-windows-lan-demo)
- [End-to-End Windows LAN Access Guide](#ref-operations-26-end-to-end-windows-lan-access-guide)
- [Secure Transmission Demo Runbook](#ref-demo-runbook)
- [Integrated IKEv2 demo data path](#ref-deploy-local-strongswan-integrated-demo)
- [Demo scripts](#ref-scripts-demo-readme)

<!-- reference-chapter:ref-demo-27-secure-application-tunnel-demo -->
<a id="ref-demo-27-secure-application-tunnel-demo"></a>

## Secure Application Tunnel Demo

> Planning or earlier lab reference. Apply the current boundaries at the beginning of this guide.


This demo exposes an isolated application only through a device-aware mutual-TLS gateway. Every client has a different certificate. The gateway evaluates the current application policy on every request, so approving, quarantining, losing, revoking, or retiring a device changes its access immediately.

The demo uses two independently validated encrypted connections:

1. Client browser to policy gateway: mutual TLS 1.3, including a unique device certificate.
2. Policy gateway to isolated application: server-authenticated TLS 1.3.

This is an application-scoped encrypted tunnel, not a general-purpose VPN for
all device traffic. The repository's VPN gateway, firewall, and Windows-client
foundations are not exercised by this demo; production NAC, managed device
certificate lifecycle, CRL/OCSP, and site networking also remain
commissioning integrations.

<a id="ref-demo-27-secure-application-tunnel-demo-urls-and-ports"></a>
### URLs and ports

- Administrator portal: `https://192.168.0.8:8443/`
- Protected demo application: `https://192.168.0.8:9443/`
- The application backend listens only on an internal Docker network and has no LAN-published port.

Keep the administrator PC address stable with a DHCP reservation. The current
helper deliberately rejects an in-place address change because the existing
certificate, allowed Host value, listener bind, firewall rule, and client
bundles were commissioned together. An address change therefore requires a
separately reviewed cleanup and full recommissioning procedure, including new
trust material and redistributed client bundles; simply rerunning setup with a
different address is unsupported.

<a id="ref-demo-27-secure-application-tunnel-demo-initial-setup-or-restart-existing-disposable-material"></a>
### Initial setup or restart existing disposable material

This setup requires the base demo configuration, database, API pair, web
service, administrator password, and TOTP enrollment. On a fresh checkout, run
the base setup first from the same repository root:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\scripts\demo-windows.ps1 setup -LanAddress 192.168.0.8
```

If the demo will include other physical PCs, register each one before creating
the secure-application bundles. On the client PC, read its active LAN adapter
details:

```powershell
hostname
Get-NetAdapter |
  Where-Object Status -eq Up |
  Format-Table Name, MacAddress -AutoSize
```

Then, on the administrator host, register that exact PC. The command prompts
for the `demo.admin` password and the current six-digit authenticator code;
it stores both only in short-lived protected files mounted into the
registration container:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\scripts\demo-windows.ps1 register-device `
  -LanAddress 192.168.0.8 `
  -DeviceIp 192.168.0.21 `
  -DeviceMac "AA-BB-CC-DD-EE-FF" `
  -DeviceHostname CLIENT-PC-1
```

Repeat `register-device` once for every physical client PC. Every new device
starts quarantined; registration only makes it eligible for a distinct bundle.

After all devices are registered, generate the protected application policy
and per-device bundles:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\scripts\demo\setup-secure-app-demo.ps1 `
  -Action setup -LanAddress 192.168.0.8
```

Before changing Docker state, setup verifies that the requested address exactly
matches every commissioned listener value and invokes the firewall helper
below. It then publishes `restricted-app.campus.internal`, creates its
registered-device allow policy, issues a least-privilege gateway token, creates
one certificate bundle per registered device, and starts the gateway and
backend.

If you register another PC after this setup has already run, rerun
`setup-secure-app-demo.ps1 -Action setup -LanAddress 192.168.0.8` so
`devices.tsv` and the bundle directory include that new device. Transfer only
that device's matching directory. Reusing the administrator host bundle on a
different PC deliberately misidentifies the device and invalidates the test.

This command is not an in-place credential-renewal procedure. It preserves an
existing 30-day gateway token and existing 30-day client PFX bundles, while
regenerating the gateway/backend leaf certificates under the retained demo CA.
For a normal restart, start `demo-windows.ps1` first and then use
`-Action start` here. Before every demo, check the token and certificate expiry
dates. If a token or client certificate is expired,
revoked, compromised, or near expiry, stop the demo, revoke the old token,
retire the old client material, and perform a clean, reviewed recommissioning.
Do not delete or replace live credentials merely to make a failed demo start.

Rerun the helper to verify or repair both listener rules without rebuilding the
demo:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\scripts\demo\configure-demo-firewall.ps1 `
  -LanAddress 192.168.0.8 `
  -LanCidr 192.168.0.0/24
```

The helper uses stable rule identifiers, narrows the administration listener on
TCP 8443 and protected listener on TCP 9443, verifies the effective Private
profile and active interface, and rejects broader conflicting rules that could
apply to Docker. When invoked from a non-elevated terminal it requests Windows
UAC elevation; approve that prompt only on the administrator host.

Operational commands:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 -Action status
.\scripts\demo\setup-secure-app-demo.ps1 -Action logs
.\scripts\demo\setup-secure-app-demo.ps1 -Action stop
.\scripts\demo-windows.ps1 start
.\scripts\demo\setup-secure-app-demo.ps1 -Action start
```

After a reboot or a complete stop, start the base stack first and then the
secure application. Starting only the secure-application compose path may
bring up one API and its database dependency, but it does not restore the
complete base pair or administrator web portal.

<a id="ref-demo-27-secure-application-tunnel-demo-install-one-client"></a>
### Install one client

Client bundles are under:

```text
deploy\runtime\tunnel\clients\<device-external-id>\
```

Each directory contains only that registered device's certificate. Match the directory to the hostname/external ID shown on the administrator portal. Never give the same directory to two PCs.

Each disposable bundle includes both a modern AES-protected PFX and a compatibility PFX for older supported Windows builds. The installer reads the bundled demo password, tries the modern file first, and automatically falls back when Windows cannot decode that PFX profile. Keeping a PFX and its password together is acceptable only for this isolated demonstration; it is not the production enrollment design.

If you are validating the production no-PFX/no-password requirement instead of
the disposable demo, run the copied bundle with the production guard switch and
expect it to fail before any import:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\install-secure-app-client.ps1 `
  -RequireProductionEnrollment
```

That failure is intentional: production enrollment uses the signed VPN client
service, a non-exportable LocalMachine key, CSR/TPM attestation, and the
machine certificate store. It must not import these demo PFX files.

1. Copy the matching client directory to that PC.
2. Predeploy `tunnel-ca.cer` through the demo lab's GPO/MDM (or have an
   administrator install only that root), then run the bundle installer as the
   target browser user. If that same account is a local administrator, it may
   instead elevate the one-time installer under the same account. Do not
   elevate with a different administrator identity: the PFX is imported into
   the invoking account's personal certificate store. Ordinary users must
   never be asked to approve an unknown root certificate.
3. On the client PC, run the no-import diagnosis first:

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass `
     -File .\install-secure-app-client.ps1 `
     -ServerAddress 192.168.0.8 `
     -DiagnoseOnly
   ```

   The diagnosis confirms the copied bundle is complete, the bundled password
   opens at least one PFX with a private key, the demo root trust status, and
   TCP reachability to the admin portal on `8443` and protected application on
   `9443`. It does not import a certificate.

   The administrator can run the same no-import diagnosis from the repository
   before copying or against a copied folder:

   ```powershell
   .\scripts\demo\setup-secure-app-demo.ps1 diagnose-client-bundle `
     -DeviceExternalId demo-client-01

   .\scripts\demo\setup-secure-app-demo.ps1 diagnose-client-bundle `
     -ClientBundlePath C:\Temp\demo-client-01
   ```

   For the final prompt-free client rehearsal, add the strict root-trust gate:

   ```powershell
   .\scripts\demo\setup-secure-app-demo.ps1 diagnose-client-bundle `
     -ClientBundlePath C:\Temp\demo-client-01 `
     -RequirePromptFreeDemoRoot
   ```

   That command intentionally fails until `prompt_free_demo_root_ready` is
   true, so you can prove the live client will not be asked to approve a root
   certificate prompt.

   A successful helper result reports `required_evidence_present: true`,
   `integrity_manifest_verified: true`, and
   `pfx_password_matches_any_bundle: true`. For a live browser demo, it must
   also report `required_demo_tcp_reachability_present: true` and
   `ready_for_browser_demo: true`. It also reports
   `prompt_free_demo_root_ready`; if that field is false, predeploy the demo CA
   through GPO/MDM or run the installer from an elevated PowerShell as the same
   Windows user who will browse the protected app before the certificate
   install. Do not ask an ordinary user to approve an unknown root-certificate
   prompt.
4. Then install the disposable demo client certificate:

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass `
     -File .\install-secure-app-client.ps1 -ServerAddress 192.168.0.8
   ```

5. No PFX password or root-trust dialog is requested. If Edge or Chrome asks
   for a client certificate, select the certificate labeled for that PC.
6. Delete the transferred bundle directory after the certificate is installed.

If PowerShell reports that the PFX requires a password or Active Directory
Principal membership, do not guess a password. The usual cause is an incomplete,
stale, or mismatched copied directory. Copy the full
`deploy\runtime\tunnel\clients\<device-external-id>\` directory again and make
sure it contains `tunnel-ca.cer`, `device-client.pfx`,
`device-client-compatible.pfx`, `demo-bundle-password.txt`,
`client-bundle-manifest.sha256`, and `install-secure-app-client.ps1`. If the
compatibility PFX or manifest is missing, rerun
`.\scripts\demo\setup-secure-app-demo.ps1 setup` on the administrator PC and copy the
fresh per-device directory.

The same-user elevated fallback trusts the demo tunnel CA for the local machine
and imports that device's non-exportable-by-default private certificate into
that user's personal certificate store. For a standard user, deploy the root
first and run the installer unelevated as that user. Production uses centrally
predeployed trust and a LocalSystem service with a TPM-backed key, not this PFX
fixture.

<a id="ref-demo-27-secure-application-tunnel-demo-grant-access"></a>
### Grant access

On the administrator PC:

1. Open `https://192.168.0.8:8443/` and sign in as `demo.admin`.
2. To create a local demo user, open **Identities**, choose **Add identity
   mapping**, set **Kind** to `user`, enter a password of at least 15
   characters, and keep **Generate a one-time Google Authenticator QR code**
   selected. After saving, scan the displayed QR immediately. If scanning fails,
   use the read-only manual `otpauth://` URI shown under the QR. This enrollment
   material is returned once and should not be stored.
3. To change that local demo user's password later, view the identity and use
   **Local test password**. Enter and confirm a new password of at least 15
   characters. The reset revokes that user's active sessions.
4. Open **Devices**.
5. Locate the client PC and choose **View**.
6. Under **Administrator device control**, choose **Approve and activate**.
7. Click **Apply device control** and confirm.
8. On the client, open or refresh `https://192.168.0.8:9443/`.

The protected page must display **SECURE TUNNEL ACTIVE**, the device UUID,
policy correlation ID, and TLS details.

To prove selected-user access from the browser, open:

```text
https://192.168.0.8:9443/login
```

Enter the local demo username, password, and current Google Authenticator code.
The gateway accepts the already-installed device certificate first,
authenticates the user over the same TLS 1.3 tunnel path through the API login
route, stores only a short-lived `HttpOnly; Secure; SameSite=Strict` demo
gateway cookie, and then sends that logged-in identity to the policy decision.
The protected page shows **Authenticated user**, **User identity ID**, and
**Identity source**. Without a login cookie, the gateway keeps using the
configured `demo.admin` identity so unattended bundle-verification commands
remain repeatable.

<a id="ref-demo-27-secure-application-tunnel-demo-remove-access"></a>
### Remove access

On the same device record, choose any non-active state:

- **Move to quarantine** for temporary isolation.
- **Mark as lost** for a missing device.
- **Revoke device** to revoke its registry certificate state.
- **Retire device** for permanent decommissioning.

Refresh the application on that client. The next request must return `403 Access denied by device policy`. The gateway checks policy on every request; restarting the client or gateway is unnecessary.

To restore demo access, choose **Approve and activate** again. In a production PKI, a genuinely revoked certificate should be replaced rather than un-revoked.

<a id="ref-demo-27-secure-application-tunnel-demo-verify-encryption-and-enforcement"></a>
### Verify encryption and enforcement

An allowed page reports both hops as TLS 1.3. Browser developer tools also show these response headers:

- `x-secure-tunnel-decision: allow`
- `x-secure-tunnel-id: <correlation UUID>`
- `x-secure-tunnel-policy: <policy UUID>`
- `x-secure-gateway-policy-epoch: <epoch observed by the policy decision>`
- `x-secure-tunnel-protocol: TLSv1.3`
- `x-secure-backend-protocol: TLSv1.3`
- `x-secure-backend-cipher: TLS_AES_256_GCM_SHA384` or another negotiated TLS 1.3 AEAD cipher

The administrator PC can first run the no-client-certificate denial test:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 verify-direct-denied
```

This proves a direct request without an enrolled device certificate is rejected
before protected application access. Then prove the enrolled-device encrypted
tunnel path:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 verify-tunnel `
  -DeviceId '<device-id-from-access-list>' `
  -ExpectedDecision allow `
  -ExpectedGatewayPolicyEpoch '<gateway_policy_epoch-from-grant-or-check-output>'
```

For a removed device, run the same proof with the expected fail-closed policy
result:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 verify-tunnel `
  -DeviceId '<device-id-from-access-list>' `
  -ExpectedDecision deny `
  -ExpectedGatewayPolicyEpoch '<gateway_policy_epoch-from-revoke-or-check-output>'
```

If `-ExpectedGatewayPolicyEpoch` is supplied, the verifier requires the tunnel
gateway response to carry that exact policy epoch.

For a short live demo, run the complete toggle proof in one command. It grants
the device after first proving direct no-certificate access fails closed,
verifies allow over TLS 1.3 with the grant epoch, revokes it, then verifies
deny over TLS 1.3 with the revoke epoch:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 prove-access-toggle `
  -DeviceId '<device-id-from-access-list>'
```

You can use `-DeviceExternalId '<client-bundle-directory-name>'` instead of
`-DeviceId`; the helper resolves it through `deploy\runtime\tunnel\devices.tsv`.

To prove the entire generated bundle inventory, run:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 verify-all-bundles
```

The helper proves no-certificate direct access fails closed, then checks each
registered demo device against policy and verifies its matching client bundle
over the encrypted tunnel with the expected allow or deny result.

For a single evidence collection command, run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\scripts\demo\run-secure-app-demo-acceptance.ps1 `
  -LanAddress 192.168.0.8
```

For the final “nothing asked on the client PC” rehearsal, make that acceptance
sweep strict:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\scripts\demo\run-secure-app-demo-acceptance.ps1 `
  -LanAddress 192.168.0.8 `
  -RequirePromptFreeDemoRoot
```

This fails until every generated bundle proves prompt-free demo-root readiness.

By default this does not grant or revoke access. It refreshes the demo images,
applies pending demo database migrations, waits for the API, gateway, and
backend health checks, records `status` and `access-list`, proves direct
no-certificate access fails closed, and runs `verify-all-bundles`. It writes
`summary.json` plus one log per step under
`deploy\runtime\tunnel\evidence\demo-acceptance-<UTC timestamp>\`.

To include the live tunnel-login proof in that evidence set, first ensure the
selected identity is allowed by the current policy, then run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\scripts\demo\run-secure-app-demo-acceptance.ps1 `
  -LanAddress 192.168.0.8 `
  -IncludeTunnelLoginProof `
  -DeviceExternalId '<client-bundle-directory-name>' `
  -IdentityId '<selected-identity-id>' `
  -LoginUsername '<selected-identity-username>' `
  -LoginPasswordFile '.\secure-input\selected-user-password.txt' `
  -LoginTotpSecretFile '.\secure-input\selected-user-totp.txt'
```

That optional step posts to `/login` over the same device-certificate TLS 1.3
tunnel, follows the returned secure demo gateway cookie, and requires the
protected response to report `x-secure-tunnel-identity-source: demo-login` and
the selected identity ID. For retained evidence, prefer `-LoginTotpSecretFile`
over `-LoginMfaCode`: the helper reads a regular non-symlink TOTP-secret file
and derives the current six-digit MFA code immediately before login, without
placing the code on the command line.

After the acceptance collector finishes, the shortest local proof-pack path is:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\scripts\assurance\run-local-proof-pack.ps1 `
  -UseDockerHelm
```

To refresh demo acceptance and carry the MFA tunnel-login proof into the same
proof pack, run the proof pack with the same selected-device and selected-user
inputs:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\scripts\assurance\run-local-proof-pack.ps1 `
  -UseDockerHelm `
  -RefreshDemoAcceptance `
  -IncludeTunnelLoginProof `
  -DeviceExternalId '<client-bundle-directory-name>' `
  -IdentityId '<selected-identity-id>' `
  -LoginUsername '<selected-identity-username>' `
  -LoginPasswordFile '.\secure-input\selected-user-password.txt' `
  -LoginTotpSecretFile '.\secure-input\selected-user-totp.txt'
```

This runs the route-level server gateway-policy materialization gate, the
300-session gateway revocation-latency gate, the 300-session firewall
tuple-removal and conntrack-cleanup gate, the 300-session signed
revoke-to-firewall policy handoff gate, the gateway/firewall production-config
and ACK-rotation guards, the Linux/Kubernetes/Windows/static production
handoff guards, the production dossier/preflight/suite-proof gates, writes the
one-file evidence manifest inside the proof-pack directory, verifies every hash
and machine-readable claim in that manifest, and writes
`deploy\runtime\tunnel\evidence\local-proof-pack-<UTC timestamp>\summary.json`.
The manifest itself is retained at
`deploy\runtime\tunnel\evidence\local-proof-pack-<UTC timestamp>\demo-evidence-manifest\manifest.json`.

If you want to run the same steps manually, run:

```powershell
$env:GATEWAY_REVOCATION_LATENCY_SESSIONS = '300'
node .\scripts\assurance\run-server-gateway-policy-materialization-gate.mjs
node .\scripts\assurance\run-gateway-revocation-latency-gate.mjs
Remove-Item Env:\GATEWAY_REVOCATION_LATENCY_SESSIONS
node .\scripts\assurance\run-firewall-tuple-removal-gate.mjs
node .\scripts\assurance\run-revoke-to-firewall-policy-gate.mjs
node .\scripts\assurance\run-firewall-production-config-guard.mjs
node .\scripts\assurance\run-gateway-production-config-guard.mjs

powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\scripts\assurance\write-demo-evidence-manifest.ps1 `
  -UseDockerHelm

powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\scripts\assurance\verify-demo-evidence-manifest.ps1
```

For a proof-pack handoff, the verifier also accepts the proof-pack directory
directly:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\scripts\assurance\verify-demo-evidence-manifest.ps1 `
  -ManifestPath .\deploy\runtime\tunnel\evidence\local-proof-pack-<UTC timestamp>
```

The manifest indexes and hashes the latest demo acceptance summary, the latest
strongSwan/IKEv2/IPsec target packet-path/rekey artifact, the latest PostgreSQL capacity gate,
the latest server gateway-policy materialization gate, the latest 300-session
gateway revocation-latency gate, the latest 300-session firewall tuple-removal
and conntrack-cleanup gate, the latest 300-session signed revoke-to-firewall
policy handoff gate, the latest firewall production-config guard, the latest
gateway production-config guard, the Kubernetes HA render validation output,
the production acceptance dossier guard, and the Kubernetes production-promotion
guard output unless `-SkipHaRender` is supplied. It always writes `manifest.json` and
`packet-path-verifier.log`; when HA rendering is not skipped it also writes
`ha-render.log` and `production-guard.log` under
`deploy\runtime\tunnel\evidence\demo-evidence-manifest-<UTC timestamp>\`.

To include state-changing live proofs, add `-IncludeAccessToggle` with a
device selector or `-IncludeUserScopeToggle` with the selected identity and
another active username. The access toggle intentionally leaves the selected
device revoked at the end of that proof.

To demonstrate user-scope control in one command, provide the selected identity
id plus two active usernames. The helper grants the device, proves another user
is allowed under `ANY_AUTHENTICATED_ON_DEVICE`, restricts the policy to the
selected identity, then proves the selected user is allowed and the other user
is denied:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 prove-user-scope-toggle `
  -DeviceExternalId demo-client-01 `
  -IdentityId '<selected-identity-id>' `
  -IdentityUsername '<selected-identity-username>' `
  -OtherIdentityUsername '<other-active-identity-username>'
```

To demonstrate user-scope control from the administrator terminal, switch the
demo policy between all authenticated users on the allowed device and one exact
identity:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 allow-any-user-on-device

.\scripts\demo\setup-secure-app-demo.ps1 restrict-to-identity `
  -IdentityId '<identity-id-from-portal-or-bootstrap-output>'
```

`access-list` includes the current `user_scope`. To prove a selected-user
restriction, run `check-access` for another demo username before and after
changing the scope:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 check-access `
  -DeviceExternalId demo-client-01 `
  -IdentityUsername finance.user
```

The same policy-only decision can be demonstrated in the portal. Open
**Policies -> Application access check**, click **List demo devices**, then
click **Use device** beside the target PC to populate the device UUID,
registered certificate serial, and posture automatically. Enter the demo
identity id, application FQDN, source zone `demo-tunnel`, and MFA state, then
compare the portal decision with the `verify-tunnel` result, including the
gateway policy epoch. The same panel also has **Grant this device**, **Revoke
this device**, **Allow any user on device**, **Restrict to identity**, and
**List demo devices** controls for the demo exact-device allowlist and user
scope. **Allow any user on device** maps to
`ANY_AUTHENTICATED_ON_DEVICE`; **Restrict to identity** maps to
`SELECTED_IDENTITIES` for the entered identity UUID. Those controls call
`/api/v1/demo/device-access` and work only when the API was started with
`DEMO_BOOTSTRAP_ENABLED=true` and the administrator browser session is
MFA-authenticated. The response includes `gateway_policy_epoch`; after a real
grant, revoke, or user-scope change this value should advance, proving the
control plane has published a fresh policy-change signal for gateways.

Expected results:

- Active, compliant, certificate-matched device: HTTP 200, decision `allow`,
  and both TLS protocols report `TLSv1.3`.
- Quarantined, lost, registry-revoked, retired, registry-expired, or
  certificate-mismatched device: HTTP 403 and decision `deny` while its
  presented TLS certificate is otherwise valid.
- An actually expired or CA-revoked X.509 client certificate: TLS handshake
  failure before HTTP.
- No client certificate or a certificate from another CA: TLS handshake failure before HTTP.
- Policy API unavailable: HTTP 503; the gateway fails closed.

<a id="ref-demo-27-secure-application-tunnel-demo-demo-security-boundary"></a>
### Demo security boundary

The CA private key, gateway token, and PFX password are stored under ignored `deploy/runtime/tunnel/` paths for this local demonstration. Do not copy this demo PKI or its shared bundle password into production. Production should issue hardware-backed per-device keys, use managed revocation, protect gateway credentials with the approved secret system, and restrict management access to the management network.

<a id="ref-demo-27-secure-application-tunnel-demo-remove-demo-credentials-from-a-client"></a>
### Remove demo credentials from a client

Run this as the same target browser user. Review the exact subjects, issuers,
and thumbprints before removal:

```powershell
$demoRootSubjects = @(
  'CN=Secure Transmission Demo CA',
  'CN=Secure Transmission Demo Tunnel CA'
)
$userRoots = @(
  Get-ChildItem Cert:\CurrentUser\Root |
    Where-Object {
      $_.Subject -in $demoRootSubjects -and $_.Issuer -eq $_.Subject
    }
)
$userLeaves = @(
  Get-ChildItem Cert:\CurrentUser\My |
    Where-Object {
      $_.Issuer -eq 'CN=Secure Transmission Demo Tunnel CA' -and
      $_.HasPrivateKey
    }
)
$userRoots + $userLeaves |
  Format-Table Subject, Issuer, Thumbprint, NotAfter -AutoSize

# After confirming every row belongs to this disposable demo:
$userRoots + $userLeaves |
  ForEach-Object { Remove-Item -LiteralPath $_.PSPath }
```

If either root was installed for the whole machine, open an elevated
PowerShell, review the exact rows, and remove only those exact self-issued demo
roots:

```powershell
$demoRootSubjects = @(
  'CN=Secure Transmission Demo CA',
  'CN=Secure Transmission Demo Tunnel CA'
)
$machineRoots = @(
  Get-ChildItem Cert:\LocalMachine\Root |
    Where-Object {
      $_.Subject -in $demoRootSubjects -and $_.Issuer -eq $_.Subject
    }
)
$machineRoots |
  Format-Table Subject, Issuer, Thumbprint, NotAfter -AutoSize

# After confirming every row belongs to this disposable demo:
$machineRoots |
  ForEach-Object { Remove-Item -LiteralPath $_.PSPath }
```

Finally delete the transferred bundle directory. Server-side token revocation,
PKI retirement, and runtime-material destruction are separate administrator
actions and must occur only after the demo is stopped.


<!-- reference-chapter:ref-demo-44-lan-demo-mvp-operator-runbook -->
<a id="ref-demo-44-lan-demo-mvp-operator-runbook"></a>

## LAN Demo MVP Operator Runbook

> Detailed reference. Apply the topology, trust and acceptance preconditions stated in this guide.


This is the presentation runbook for the implemented Secure Transmission LAN
MVP. It keeps the demonstrated claims aligned with the path that is actually
running: bulk device onboarding, named-user password/TOTP authentication,
device-bound client delivery, an mTLS-bound application catalog, and the
Stage 1 protected-application gateway. Integrated IKEv2 exact-tuple enforcement
is an explicit opt-in with its own host preflight and readiness gate. Commands
that omit `-IntegratedIke` remain the safe Stage 1 default.

For a clean installation using separate VPN/control-plane, application, and
client PCs, use
[DEMO.md#ref-demo-45-demo-setup-guide](#ref-demo-45-demo-setup-guide).

<a id="ref-demo-44-lan-demo-mvp-operator-runbook-1-demo-outcome"></a>
### 1. Demo outcome

Use this sequence during the demonstration:

```text
Administrator signs in with password + TOTP
  -> imports LAN devices from CSV into quarantine
  -> approves a device and issues its display-once activation code
  -> prepares and registers a generic MSI or a personalized device package
  -> approved device redeems the activation in /access/ from its registered LAN address
  -> user creates a named account and confirms TOTP
  -> the integrity-checked Windows client download appears
  -> generic first run consumes the same activation's commissioning use once
  -> administrator assigns that user and device to the demo application
  -> client signs in as that user and loads the mTLS-bound catalog
  -> Stage 1 gateway proves assigned-user + assigned-device application access
  -> client Sign out clears its session and reopens /access/ for fresh credentials
```

Self-signup creates a regular user. The one demo administrator is created only
by the bootstrap procedure and uses TOTP for administration.

<a id="ref-demo-44-lan-demo-mvp-operator-runbook-2-commissioned-demo-map"></a>
### 2. Commissioned demo map

The checked-in `.env.demo` currently commissions the host on
`192.168.0.9/24`. If the host address changes, rerun setup with the reserved
address and regenerate packages; do not edit a commissioned package in place.

| Surface | Demo address | Purpose and boundary |
| --- | --- | --- |
| Administrator and access portal | `https://secure-transmission.local:8443/` and `/access/` | LAN HTTPS entry point; device activation is bound to the imported source address. |
| Device control-plane broker | `https://secure-transmission.local:9444/` | Client-certificate mTLS only; catalog, portal-launch, OIDC session bridge, signout, renewal, and revocation use this boundary. |
| Stage 1 protected application gateway | TCP `9443` on the commissioned LAN host | Disposable device-mTLS presentation path. It evaluates the named user and the verified device certificate before proxying. |
| Published application name | `restricted-app.campus.internal:9443` | Name shown in the application grant and catalog. |
| Tunnel-visible application tuple | `10.80.0.10:9443/TCP` | Exact private VIP and listener recorded by the application wizard. |
| Isolated backend tuple | `10.81.0.10:8444/TCP` | Docker-internal application process; it is not published to the LAN. |
| IKEv2 transport ports | UDP `500` and `4500` | Reserved for the integrated strongSwan path; use only after the IKE readiness gate passes. |
| API and PostgreSQL | container TCP `3000` and `5432` | Private services; never add LAN firewall rules for them. |

Add `secure-transmission.local` to the controlled demo DNS/hosts configuration
so it resolves to `192.168.0.9`. The Stage 1 gateway is reached on the host's
published TCP `9443`; the integrated path will resolve the protected
application name to private VIP `10.80.0.10` through protected DNS.

<a id="ref-demo-44-lan-demo-mvp-operator-runbook-3-start-and-preflight-the-host"></a>
### 3. Start and preflight the host

Open PowerShell in the repository. On first setup:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\demo-windows.ps1 setup -LanAddress 192.168.0.9
```

This is the safe Stage 1 default. It does not select the Compose
`integrated-ike` profile, start the strongSwan/gateway-agent/firewall services,
or authorize an integrated-IKE presentation claim.

Import and approve the physical devices before the first
`setup-secure-app-demo.ps1 -Action setup` run if its Stage 1 helper bundles
must cover those same devices. The public portal is available after
`demo-windows.ps1 setup`; Section 4.5 starts the protected application path.

For a retained setup after a restart:

```powershell
.\scripts\demo-windows.ps1 start -LanAddress 192.168.0.9
.\scripts\demo\setup-secure-app-demo.ps1 -Action start -LanAddress 192.168.0.9
.\scripts\demo-windows.ps1 status
.\scripts\demo\setup-secure-app-demo.ps1 -Action status
```

The host network profile must be **Private**. From a host-administrator
PowerShell, apply only the repository's address- and subnet-scoped rules:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\scripts\demo\configure-demo-firewall.ps1 `
  -LanAddress 192.168.0.9 `
  -LanCidr 192.168.0.0/24
```

This elevated host step must create and verify
`SecureTransmission.Demo.Broker.9444` as an inbound TCP allow bound to local
address `192.168.0.9`, remote subnet `192.168.0.0/24`, and the Private profile.
Do not replace it with an Any-address, Any-remote, or Any-profile rule. The
same helper narrowly commissions TCP `8443` and `9443`.

From each proposed client PC, verify the three intended TCP listeners:

```powershell
Test-NetConnection secure-transmission.local -Port 8443
Test-NetConnection secure-transmission.local -Port 9444
Test-NetConnection 192.168.0.9 -Port 9443
```

If a command fails, use the two `logs` actions before changing firewall or TLS
settings:

```powershell
.\scripts\demo-windows.ps1 logs
.\scripts\demo\setup-secure-app-demo.ps1 -Action logs
```

<a id="ref-demo-44-lan-demo-mvp-operator-runbook-integrated-ike-opt-in-and-host-hard-gate"></a>
#### Integrated-IKE opt-in and host hard gate

Do not add `-IntegratedIke` merely to make the services appear in status
output. First run the shipped kernel capability preflight against the exact
Docker engine that would host strongSwan:

```powershell
.\scripts\demo\test-integrated-ike-host.ps1
```

The preflight creates a disposable XFRM interface in a capability-restricted
container. A zero exit and the explicit `Integrated IKE host preflight passed`
message prove only that this engine exposes the XFRM-interface primitive. An
`Error: Unknown device type` result, or any nonzero exit, is a hard stop: the
kernel does not expose `CONFIG_XFRM_INTERFACE` to the container. Leave Stage 1
running, do not start the integrated profile, do not release UDP `500`/`4500`,
and do not set live acceptance to `wired` on that host.

Only after the preflight passes may an operator deliberately opt in:

```powershell
.\scripts\demo-windows.ps1 setup `
  -LanAddress 192.168.0.9 `
  -IntegratedIke
```

The launcher reruns the preflight before starting integrated services. On a
dedicated Windows demo server where `IKEEXT` owns UDP `500`/`4500`, the
additional `-ReleaseWindowsIkePorts` switch is permitted only together with
`-IntegratedIke`; it temporarily disables Windows-native IPsec/VPN for that
boot. Prefer a dedicated Linux host or VM with the required kernel support.
Passing this preflight is not physical Windows-client/Linux-gateway packet-path
acceptance; Section 8 retains that separate live-evidence boundary.

<a id="ref-demo-44-lan-demo-mvp-operator-runbook-4-administrator-onboarding-flow"></a>
### 4. Administrator onboarding flow

<a id="ref-demo-44-lan-demo-mvp-operator-runbook-41-sign-in-and-import-the-device-csv"></a>
#### 4.1 Sign in and import the device CSV

Open `https://secure-transmission.local:8446/`, sign in as the bootstrapped
administrator with the current TOTP, then open **Computers**. Computer setup,
bulk import, approval, and installer preparation all live on this page; there
is no separate guided-setup page.

The CSV has a header row, at most 100 device rows, and this shape:

```csv
hostname,ipv4_address,mac_address,label
finance-01,192.168.0.21,AA-BB-CC-DD-EE-01,Finance demo PC
engineering-01,192.168.0.22,AA-BB-CC-DD-EE-02,Engineering demo PC
```

Prefer **Download computer details app** on **Computers** instead of finding
these values manually. Double-click the app on each Windows client, review the
displayed details, select **Save CSV**, and then select all saved CSV files
together on **Computers**. `hostname`, `ipv4_address`, and `mac_address` are required;
`label` is optional. The preview and server reject malformed addresses, rows outside
`192.168.0.0/24`, duplicates within the file, registry conflicts, and batches
over 100 rows. Select **Add computers** only after the preview is valid.

An already discovered inventory-only computer appears in the same table when
its LAN identity is unique and it is still marked `certificate-required`.
For a separate client classified as `endpoint` or `client`, verify its exact
hostname, IPv4 address, and MAC address, then select **Use this computer**. The
server preserves its device UUID but version-checks the record, requires no
existing tunnel credential, and resets it to the onboarding quarantine before
approval. A computer classified `demo-host` is the VPN/control-plane host and
is deliberately ineligible: use a separate client PC and never install the
Secure Transmission Windows client on the control-plane host.

The MAC address is inventory evidence. Browser requests are never authenticated
by a caller-supplied MAC address.

<a id="ref-demo-44-lan-demo-mvp-operator-runbook-42-approve-the-exact-device"></a>
#### 4.2 Approve the exact device

Select **Approve and create setup code** for the physical PC. Record the
display-once activation code and its expiry. Download the installer build file
if a personalized Stage 1 package will be built.

The activation code is one high-entropy value with two separately recorded,
one-time purposes:

- is stored by hash;
- expires after 24 hours;
- is first redeemed once by `/access/activate` to create the browser onboarding
  session;
- after password signup and successful TOTP confirmation, is presented again
  by generic-client first run and consumed once by
  `/access/client-commissioning`; and
- is bound in both uses to the approved device and imported `ipv4_address`.

The browser redemption does not consume the installer-commissioning purpose,
and a second browser redemption is rejected independently. The installer
exchange is rejected before the onboarding session reaches its authenticated
state, after its own one-time use, after expiry, from a different source
address, or while the device is not active and compliant.
The exchange returns a separate device-bound bootstrap authorization with at
most a 10-minute lifetime; that value is consumed once by certificate
enrollment and is never shown to the operator.

Give the code only to the operator at that physical PC. The PC must use its
registered address when activating and when performing its first certificate
enrollment. Keep the display-once code in controlled operator custody until
generic commissioning succeeds, then dispose of it. Never put it in a command,
file, screenshot, retained evidence, ticket, or log. A code presented from
another LAN address is rejected without consuming the valid attempt.

<a id="ref-demo-44-lan-demo-mvp-operator-runbook-43-prepare-the-client-download"></a>
#### 4.3 Prepare the client download

The download resolver prefers a registered personalized package for the
activated device and otherwise uses the registered generic fallback. In both
branches the server resolves the file beneath `DEMO_CLIENT_RELEASES_DIR`,
recomputes its filename, SHA-256, and byte size, and verifies those values at
download time.

The client release is bound to the demo host address. If that address changes,
reserve the new address in DHCP, rerun `demo-windows.ps1 setup` and
`setup-secure-app-demo.ps1 -Action setup` with the new `-LanAddress`, regenerate
the commissioning records, choose a new `$productVersion`, and rebuild the
release. Do not reuse packages built for the previous address.

Fastest branch — generic fallback:

1. Choose a new three-part MSI version and build the current generic
   pre-enrollment release. This demo command selects the explicit local-CA
   hardware-key assurance profile; it does not embed a device id, activation
   code, bootstrap authorization, private key, PFX, or commissioned
   certificate selector.

   ```powershell
   $productVersion = Read-Host 'New three-part MSI version'
   if ($productVersion -notmatch '^\d+\.\d+\.\d+$') {
     throw 'A three-part numeric MSI version is required.'
   }

   .\scripts\windows\build-windows-client-release.ps1 `
     -ProductVersion $productVersion `
     -LanAddress 192.168.0.9 `
     -PinnedServerName secure-transmission.local `
     -BrokerServerName secure-transmission.local `
     -BrokerPort 9444 `
     -AdmissionPort 9445 `
     -DemoGatewayId demo-gateway-1 `
     -ApplicationFqdn restricted-app.campus.internal `
     -ApplicationVip 10.80.0.10 `
     -ApplicationPort 9443 `
     -ProtectedNetwork 10.80.0.0/24 `
     -ProtectedDnsAddress 10.80.0.53 `
     -GenericPreEnrollment `
     -DemoLocalCaHardwareKeyAssurance `
     -LocalDevTrustedSigning
   ```

2. Use the new release directory printed by that command. Verify its
   `release-manifest.json`, and register the manifest-bound
   `installer/SecureTransmission.Client.Installer.msi` from that same release.
   In **Register generic Windows client fallback**, enter the MSI path relative
   to `client/windows/artifacts/release`; do not copy it to a different
   directory or substitute a loose MSI/ZIP. The server requires the matching
   generic release manifest, pre-enrollment metadata, verification record,
   signed activation helper, and recorded MSI digest.
3. Select **Register generic client fallback** and retain the displayed
   filename, SHA-256, byte size, release label, and manifest SHA-256 as
   non-secret release evidence.

The generic artifact carries no activation material. Its installed first-run
launcher prompts for the same display-once activation code used in `/access/`
and passes it to the elevated commissioning executable over standard input,
not on a process command line. If this branch is being demonstrated, do not
also register a personalized package for that device: the resolver prefers a
device-specific package over the generic fallback.

Personalized Stage 1 branch — build once, package per device:

1. Save each downloaded commissioning JSON under an access-controlled folder
   inside this workspace, for example `deploy/runtime/tunnel/commissioning/`.
2. Run the batch builder. Select the three-part version for this build:

   ```powershell
   $records = @(Get-ChildItem `
     .\deploy\runtime\tunnel\commissioning\*.json -File)

   .\scripts\windows\build-windows-client-release-batch.ps1 `
     -CommissioningPath $records.FullName `
     -ProductVersion $productVersion `
     -LanAddress 192.168.0.9 `
     -PinnedServerName secure-transmission.local `
     -BrokerServerName secure-transmission.local `
     -BrokerPort 9444 `
     -ApplicationFqdn restricted-app.campus.internal `
     -ApplicationPort 9443 `
     -ProtectedNetwork 10.80.0.0/24 `
     -ProtectedDnsAddress 10.80.0.53 `
     -LocalDevTrustedSigning
   ```

3. Confirm `payload_compile_count` is `1`, every device has a distinct
   archive, and each archive matches its checksum in
   `package-registration-manifest.json`.
4. For optional automatic registration, rerun with
   `-AdminApiBaseUri https://secure-transmission.local:8446/api/v1` plus
   protected `-AdminSessionCookiePath` and `-AdminCsrfTokenPath` files created
   for that administrator session. Do not place either value on the command
   line or in the build manifest.

The batch builder never overwrites an existing batch directory. Re-approve a
device and create a fresh record if its one-time commissioning authorization
has expired.

<a id="ref-demo-44-lan-demo-mvp-operator-runbook-44-activate-self-sign-up-and-confirm-totp"></a>
#### 4.4 Activate, self-sign up, and confirm TOTP

On the approved PC, open:

```text
https://secure-transmission.local:8443/access/
```

Then:

1. Enter the 24-hour activation code.
2. Create a unique username, display name, and password of at least 15
   characters.
3. Scan the one-time authenticator QR or enter its manual setup value.
4. Enter the current six-digit TOTP to confirm enrollment.
5. Select **Download Windows client** and compare the response/package checksum
   with the registered value.
6. For the generic branch, keep the activation code in controlled operator
   custody only until the installed first-run launcher consumes its distinct
   commissioning use in Section 5. Do not attempt to redeem `/access/` again.

Duplicate usernames, an invalid TOTP, expired or replayed activation, another
source address, another device-bound session, and package path/integrity
changes are rejected. Do not retain the password, QR, setup URI, TOTP seed, or
activation code in screenshots or logs. Dispose of the activation code as soon
as generic commissioning completes.

<a id="ref-demo-44-lan-demo-mvp-operator-runbook-45-assign-the-user-and-device"></a>
#### 4.5 Assign the user and device

Return to the administrator portal after signup. Create or select the protected
application on **Applications**, then create its exact allow policy on
**Access rules**:

1. Enter the application display name.
2. Confirm the read-only tuple is VIP `10.80.0.10`, TCP port `9443`, backend
   `10.81.0.10`, backend port `8444`.
3. Select the newly created user and the approved device.
4. Save the application and its access rule.

The server creates or safely reuses `restricted-app.campus.internal` and writes
the application plus exact user/device allow policy in one audited
transaction. It rejects a different VIP, listener, or backend tuple for this
single-PC demo.

Now commission/start the disposable Stage 1 protected gateway. This run also
creates one matching Stage 1 helper bundle for each device currently in the
registry:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 -Action setup `
  -LanAddress 192.168.0.9
```

<a id="ref-demo-44-lan-demo-mvp-operator-runbook-5-windows-client-and-protected-application-flow"></a>
### 5. Windows client and protected-application flow

Install the downloaded package on the matching approved PC. For the generic
MSI branch:

1. Verify the downloaded filename, SHA-256, and byte size against the portal's
   registered values, then install that MSI. Do not extract a helper from an
   old release or substitute another installer.
2. From the Start menu, launch **Activate Secure Transmission VPN Client**.
   Enter the same display-once activation code already redeemed in
   `/access/`; use only the launcher's protected prompt, never a command-line
   argument or file.
3. The elevated first-run launcher confirms control-plane-only WFP protection,
   enforced by the installed LocalSystem service, then its elevated
   commissioning process posts the code to
   `/api/v1/access/client-commissioning` from the approved LAN source. The
   server requires the completed password/TOTP onboarding session and consumes
   this commissioning purpose atomically.
4. The service uses the returned short-lived, device-bound authorization to
   create a non-exportable LocalMachine hardware key in Microsoft Platform
   Crypto Provider, enroll the machine certificate, commission the issuing
   trust anchor, and atomically replace pre-enrollment state with
   `client-service.json`. The launcher starts the client only after those
   checks succeed.

If any step fails, do not work around the pre-enrollment WFP posture or edit a
configuration by hand. The package remains limited to control-plane enrollment
traffic; re-approval is required after the activation expires or its
commissioning purpose has been consumed. A personalized Stage 1 package uses
the separately issued bootstrap material in its registered device bundle and
does not run this generic activation exchange.

After enrollment, the machine certificate is authoritative for device
identity; a request body cannot select another device.

In the Secure Transmission client:

1. Select sign in. The client creates a short portal-launch token through the
   mTLS broker and opens `/access/`; the token is carried in the URL fragment,
   then removed before credential entry.
2. Enter that user's own username, password, and current TOTP. The demo OIDC
   provider uses Authorization Code with PKCE, short single-use codes, and
   short-lived tokens.
3. Open **Applications**. The client fetches the catalog through TCP `9444`
   using the enrolled machine certificate. The server evaluates the current
   user, certificate-derived device, assignment, and security state before
   returning cards.
4. Refresh after sign-in or policy changes. The client also refreshes when the
   Applications tab opens and every 15 seconds while active.

For the current presentation, demonstrate application access through the
Stage 1 device-mTLS gateway. It is a separate protected-path proof from the
integrated IKEv2 data-plane gate:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 -Action verify-direct-denied `
  -LanAddress 192.168.0.9

.\scripts\demo\setup-secure-app-demo.ps1 -Action verify-tunnel-login `
  -LanAddress 192.168.0.9 `
  -DeviceExternalId <device-external-id> `
  -IdentityId <assigned-user-uuid> `
  -LoginUsername <assigned-username> `
  -LoginPasswordFile .\secure-input\assigned-user-password.txt `
  -LoginTotpSecretFile .\secure-input\assigned-user-totp.txt `
  -ExpectedDecision allow
```

Repeat with another user or another device and require `-ExpectedDecision
deny`. Keep credential input files outside retained evidence and delete them
after the controlled run. Replace every angle-bracket placeholder in the
example with the corresponding registry value before running it.

<a id="ref-demo-44-lan-demo-mvp-operator-runbook-sign-out-and-change-users"></a>
#### Sign out and change users

Select **Sign out** in the Windows client. A successful signout disconnects
the tunnel process, restores disconnected WFP protection, revokes the server
authentication session, clears cached tokens and application cards, and opens
`/access/?prompt=login`. The next person must enter their own password and
TOTP; the previous user's identity is not inherited from the device.

The five-second tuple removal and tunnel-session termination claim belongs to
the integrated IKE readiness gate below. During the Stage 1 presentation,
show session revocation and catalog clearing separately from the component
latency evidence.

<a id="ref-demo-44-lan-demo-mvp-operator-runbook-6-trust-boundaries-to-explain"></a>
### 6. Trust boundaries to explain

- **Before enrollment:** the activation is hash-stored and checked against the
  approved device and exact LAN source address. Its browser-onboarding use and
  generic-installer commissioning use are distinct one-time database
  transitions over the same display-once value. MAC remains inventory
  evidence.
- **Certificate enrollment:** only completed password/TOTP onboarding enables
  the second activation use. The resulting short-lived bootstrap authorization
  is device-specific, never exposed to the operator, and consumed atomically
  with certificate issuance.
- **After enrollment:** TCP `9444` requires the enrolled device certificate.
  The API derives the device from that certificate and checks its current
  status and credential state.
- **User identity:** password plus TOTP establishes a named user session. A
  device certificate alone never supplies an administrator or previous user's
  identity.
- **Application authorization:** both the named user and certificate-derived
  device must match the current application assignment.
- **Backend isolation:** `10.81.0.10:8444` exists only on the isolated Docker
  network. The protected application is represented to clients by
  `restricted-app.campus.internal` and VIP `10.80.0.10:9443`.
- **Tokens and audit:** activation, onboarding, authorization-code, and
  portal-launch values are stored as hashes. Audit records issuance,
  redemption, signup, download, sign-in, grant, denial, logout, and revocation
  without recording the values themselves.

<a id="ref-demo-44-lan-demo-mvp-operator-runbook-7-pqc-grade-architecture-presentation-and-evidence"></a>
### 7. PQC-grade architecture presentation and evidence

Every demo surface displays the **PQC-grade architecture** badge. Hover or
focus shows a short explanation; activating the badge opens the accessible
drawer titled **How PQC-grade protection is delivered**. The drawer covers:

- X25519 plus ML-KEM-768 hybrid key establishment;
- AES-256-GCM traffic protection, rekey evidence, and classical-only downgrade
  rejection;
- the external QRNG/CA/HSM provider contract and ML-DSA signing provider;
- offline trust roots, audited rotation, and fail-closed proposal policy.

The UI displays **Hybrid-PQC capability verified** only while a fresh,
independently verified, hash-bound capability record satisfies every required
field. Treat this as capability-harness evidence. It is separate from the
active Secure Transmission application connection and does not satisfy the
integrated IKE gate.

The independent verifier signs a reviewed harness result with its evidence
key. The 24-hour envelope is authenticated with Ed25519 solely to protect the
record and its artifact hash; ML-DSA production signing remains a separate
provider integration gate:

```powershell
node .\scripts\assurance\sign-verified-pqc-capability-evidence.mjs `
  --artifact .\evidence-input\result.json `
  --private-key .\evidence-input\verifier-private.pem `
  --output .\evidence-input\capability-verification.json `
  --verifier-name independent-demo-verifier `
  --verifier-key-id independent-demo-verifier-2026-08
```

Import only the exact reviewed artifact, its new verification envelope, and
the matching pre-trusted public key. Mount them read-only into the API job:

```powershell
$artifact = (Resolve-Path .\evidence-input\result.json).Path
$verification = (Resolve-Path `
  .\evidence-input\capability-verification.json).Path
$verifierKey = (Resolve-Path `
  .\deploy\runtime\trust\pqc-evidence-verifier-public.pem).Path

docker compose --env-file .env.demo `
  -f compose.yaml -f compose.build.yaml -f compose.demo-access.yaml `
  --profile local-db run --rm --no-deps `
  -v "${artifact}:/evidence/result.json:ro" `
  -v "${verification}:/evidence/verification.json:ro" `
  -v "${verifierKey}:/evidence/verifier-public.pem:ro" `
  api-a node dist/cli/import-pqc-evidence.js `
  --artifact /evidence/result.json `
  --verification /evidence/verification.json `
  --verifier-public-key /evidence/verifier-public.pem
```

Verify the public, read-only summary before presenting the badge:

```powershell
curl.exe --cacert .\deploy\runtime\tls\demo-ca.pem `
  --resolve secure-transmission.local:8443:192.168.0.9 `
  https://secure-transmission.local:8443/api/v1/pqc-evidence/latest
```

Do not turn the live-connection hybrid badge on from the capability summary.
That badge requires trusted active-connection telemetry showing the exact
approved proposal, ML-KEM-768 as the additional exchange, and a positive
downgrade-rejection result for that same connection.

<a id="ref-demo-44-lan-demo-mvp-operator-runbook-8-acceptance-commands-and-readiness-gates"></a>
### 8. Acceptance commands and readiness gates

Run the focused software and documentation checks:

```powershell
node --test `
  .\web\tests\onboarding.test.mjs `
  .\scripts\tests\generic-windows-client-release.test.mjs `
  .\scripts\tests\build-windows-client-release-batch.test.mjs `
  .\scripts\tests\integrated-demo-topology.test.mjs `
  .\scripts\tests\windows-client-device-control-plane.test.mjs `
  .\scripts\tests\run-lan-mvp-acceptance.test.mjs `
  .\scripts\tests\lan-mvp-operator-runbook.test.mjs

node .\scripts\demo\run-lan-mvp-acceptance.mjs --mode contract
```

The contract runner proves the two-user/two-device policy matrix and the
gateway-agent/firewall-reconciler component contracts. Its retained JSON marks
live packet-path claims as `false`; present it as deterministic component and
route evidence.

These commands do not constitute installation/commissioning acceptance on a
physical Windows 11 client, Linux XFRM gateway acceptance, a live IKE packet
capture, or a two-physical-device test. The runbook does not claim those have
passed. Retain separately executed target-host and live acceptance evidence
before marking either the generic-first-run or integrated-IKE gate ready.

Use this gate table before choosing demo wording:

The integrated IKE statement requires all six gates together:

1. **Runtime wiring:** `test-integrated-ike-host.ps1` passes on the exact engine,
   proving the `CONFIG_XFRM_INTERFACE` primitive is available; only then are
   the gateway agent, firewall reconciler, strongSwan, and their
   signed-policy/apply-ack channels running in the same demo topology with
   current readiness leases.
2. **User/device admission:** the fresh password/TOTP authentication session,
   enrolled device certificate, and VICI IKE/Child-SA lifecycle correlate to
   one canonical user, device, gateway session, and tunnel address.
3. **IKE transport evidence:** the Windows client and strongSwan establish the
   commissioned IKEv2/IPsec path, and retained target-host observations bind
   that SA to the same authenticated session without a fallback identity.
4. **Exact tuple enforcement:** the signed materialized policy produces only
   `(tunnel IP, 10.80.0.10, TCP, 9443)` for the assignment, and the independent
   tuple observer sees that rule applied before access is reported ready.
5. **Bounded withdrawal:** logout, user disablement, device quarantine,
   certificate revocation, and assignment removal terminate the related
   session and remove the exact tuple and established flow within five
   seconds.
6. **Live negative matrix:** User A/User B and Device A/Device B, direct VIP,
   direct backend, reconnect, and logout cases pass the state-changing live
   acceptance run with `ike_exact_tuple_enforcement=wired`.

| Gate | Ready when | Presentation meaning |
| --- | --- | --- |
| Onboarding/control plane | CSV, first `/access/` activation use, signup/TOTP, package, catalog, signout, and negative tests pass | Present the full administrator and user journey. |
| Stage 1 protected path | Direct no-certificate denial and assigned/other user/device mTLS gateway checks pass | Present the disposable protected-application access proof. |
| Hybrid-PQC capability | Fresh signed record imports and `/api/v1/pqc-evidence/latest` reports the complete verified summary | Present **Hybrid-PQC capability verified** as the separate capability proof. |
| Integrated IKE exact tuples | The exact engine passes the XFRM preflight; gateway agent and firewall reconciler run in the opt-in demo topology; VICI admission binds the authenticated user/device; the tuple observer sees `(tunnel IP, 10.80.0.10, TCP, 9443)`; all revoke/logout cases remove it within five seconds; separately retained live acceptance declares `ike_exact_tuple_enforcement=wired` | Present the Windows application card as an end-to-end IKEv2 enforced application connection. |
| Generic first run | The manifest-bound generic MSI is installed on the target; after password/TOTP onboarding it consumes the same activation code's distinct commissioning use once, creates the non-exportable Platform Crypto Provider key, enrolls the certificate, commissions trust, and atomically writes configuration; the operator retains the target result | Present generic-package first-run commissioning as complete for that tested target. |

The checked-in live acceptance example deliberately declares
`ike_exact_tuple_enforcement=unwired`. Leave the strongSwan forwarding policy
closed and use the Stage 1 mTLS path until the integrated gate passes. Contract
mode, unit tests, or a capability-harness record do not replace that live gate.
Likewise, source/tests showing the generic ceremony do not replace running the
downloaded MSI on the intended Windows target.

<a id="ref-demo-44-lan-demo-mvp-operator-runbook-9-suggested-ten-minute-presentation"></a>
### 9. Suggested ten-minute presentation

1. Show healthy services and the **PQC-grade architecture** drawer.
2. Sign in as the administrator with TOTP and open **Computers**.
3. Select the collector CSV files and show both computers waiting for approval.
4. Approve Device A; point out the display-once, source-bound activation.
5. On Device A, redeem the activation in `/access/`, create User A, confirm
   TOTP, and download the generic client.
6. Install it, launch **Activate Secure Transmission VPN Client**, and enter
   the same activation through the protected prompt. Dispose of the code after
   commissioning succeeds.
7. Refresh the admin page and grant User A + Device A the fixed application.
8. Sign in from the client and show that only the assigned card is returned.
9. Run the Stage 1 direct-denial and assigned-user/device allow proof; then show
   User B or Device B denied.
10. Select **Sign out**, show the empty catalog, and show `/access/` asking the
    next user for password and TOTP. Then show the read-only fresh PQC
    capability summary and state the integrated
    IKE and generic-first-run readiness gates exactly as listed above.

Stop without deleting retained database or evidence volumes:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 -Action stop
.\scripts\demo-windows.ps1 stop
```


<!-- reference-chapter:ref-demo-45-demo-setup-guide -->
<a id="ref-demo-45-demo-setup-guide"></a>

## Demo Setup Guide

> Detailed reference. Apply the topology, trust and acceptance preconditions stated in this guide.


This runbook prepares the Secure Transmission MVP on as many physical Windows
client PCs as the demonstration needs. The smallest useful layout has three
PCs, but **three is not a limit**:

1. One **VPN/control-plane PC** — access portal, policy API, PostgreSQL,
   device-mTLS broker, Stage 1 protected gateway, and the optional integrated
   IKE services. It also hosts a separate management-only HTTPS listener.
2. One **Application PC** — the protected HTTPS demo application process.
3. One or more **Client PCs** — separately inventoried and approved Windows 11
   devices on which users sign up, install a package issued for that device,
   sign in, view assigned applications, and sign out.

Choose exactly one **management device** when the VPN server is set up or
started. That device may be the VPN/control-plane PC itself or a separate
administrator workstation with a reserved address. Windows Firewall admits its
exact address to the dashboard on TCP `8446`. Every other LAN/enrolled device
gets only `https://secure-transmission.local:8443/access/`; the public root
redirects there and the public listener has no administrator API route.

Use one inventory row, approval, commissioning record, device package, and
access-policy selection for every physical client. The supported batch builder
accepts 1–100 commissioning records per invocation; repeat it with new records
and a new output directory for a larger fleet. The real gateway and LAN capacity
still have to be measured before claiming a production client count.

<a id="ref-demo-45-demo-setup-guide-immediate-action-restore-internet-access-and-remove-the-vpn-client"></a>
### Immediate action: restore internet access and remove the VPN client

Use this section on an affected client now. It starts with the current
personalized release and contains a tightly gated branch for an older installed
build. Open **Windows PowerShell as Administrator**. Do not use
`netsh advfirewall reset`, `netsh int ip reset`, `netsh winsock reset`, disable
Base Filtering Engine, or delete unrelated WFP objects; those actions broaden
the outage and destroy evidence.

<a id="ref-demo-45-demo-setup-guide-recover-internet-access-without-bypassing-the-uninstall-key"></a>
#### Recover internet access without bypassing the uninstall key

This is an audited break-glass operation. It stops and disables the client
service, resets the commissioned interface's IPv4 and IPv6 DNS settings to
DHCP, disconnects/removes the managed all-user IKEv2 profile and its processes,
then transactionally deletes only Secure Transmission's managed WFP filters,
sublayer, and provider. It does **not** uninstall the client or authorize future
use without policy.

Run the signed service command as LocalSystem in Windows session zero using the
built-in Scheduled Tasks API:

```powershell
$serviceName = 'Secure Transmission VPN Client'
$exe = Join-Path $env:ProgramFiles `
  'Secure Transmission\SecureTransmission.VpnClient.Service.exe'

if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
  throw 'The installed Secure Transmission service executable was not found.'
}
$signature = Get-AuthenticodeSignature -LiteralPath $exe
if ($signature.Status -ne 'Valid') {
  throw "Refusing to run an untrusted service image: $($signature.Status)."
}

$installedService = Get-Service `
  -Name $serviceName `
  -ErrorAction SilentlyContinue
if ($installedService) {
  Stop-Service -Name $serviceName -Force
  Set-Service -Name $serviceName -StartupType Disabled
}

function Invoke-SecureTransmissionSystemCleanup {
  param([Parameter(Mandatory)][string]$Argument)

  $taskName = 'SecureTransmission Internet Recovery ' +
    [guid]::NewGuid().ToString('N')
  $action = New-ScheduledTaskAction `
    -Execute $exe `
    -Argument $Argument
  $principal = New-ScheduledTaskPrincipal `
    -UserId 'SYSTEM' `
    -LogonType ServiceAccount `
    -RunLevel Highest
  $result = $null
  try {
    Register-ScheduledTask `
      -TaskName $taskName `
      -Action $action `
      -Principal $principal | Out-Null
    $initialLastRunTime =
      (Get-ScheduledTaskInfo -TaskName $taskName).LastRunTime
    Start-ScheduledTask -TaskName $taskName

    $deadline = (Get-Date).AddMinutes(2)
    while ($true) {
      $task = Get-ScheduledTask -TaskName $taskName
      $info = Get-ScheduledTaskInfo -TaskName $taskName
      if ($info.LastRunTime -gt $initialLastRunTime -and
          $task.State -notin @('Running', 'Queued')) {
        break
      }
      if ((Get-Date) -ge $deadline) {
        throw 'Internet recovery did not finish within two minutes.'
      }
      Start-Sleep -Seconds 1
    }
    $result = $info.LastTaskResult
  }
  finally {
    Unregister-ScheduledTask `
      -TaskName $taskName `
      -Confirm:$false `
      -ErrorAction SilentlyContinue
  }
  return $result
}

$legacyCompatibility = $false
$taskResult = Invoke-SecureTransmissionSystemCleanup `
  -Argument '--wfp-break-glass-cleanup'

if ($taskResult -ne 0) {
  $uninstallHelper = Join-Path $env:ProgramFiles `
    'Secure Transmission\Uninstall-SecureTransmissionVpnClient.ps1'
  $authorizationManifest = Join-Path $env:ProgramData `
    'Secure Transmission\uninstall-authorization.json'
  if ((Test-Path -LiteralPath $uninstallHelper) -or
      (Test-Path -LiteralPath $authorizationManifest)) {
    throw "Current-client recovery failed with code $taskResult; do not use the legacy path."
  }

  # Legacy compatibility only: older signed builds exposed this cleanup without
  # a receipt. A current build rejects it when no authorized receipt exists.
  $legacyCompatibility = $true
  $taskResult = Invoke-SecureTransmissionSystemCleanup `
    -Argument '--wfp-uninstall-cleanup'
  if ($taskResult -ne 0) {
    throw "Legacy Secure Transmission recovery failed with code $taskResult."
  }

  # Version 0.1.x could leave protected DNS on the physical adapter even after
  # its signed WFP cleanup succeeded. Reset only adapters that currently own an
  # IPv4 default route. If this site deliberately uses static DNS, replace this
  # reset with the site-approved internal DNS server addresses.
  $defaultRouteInterfaces = @(
    Get-NetRoute `
      -AddressFamily IPv4 `
      -DestinationPrefix '0.0.0.0/0' `
      -ErrorAction Stop |
      Where-Object NextHop -NE '0.0.0.0' |
      Select-Object -ExpandProperty InterfaceIndex -Unique
  )
  if ($defaultRouteInterfaces.Count -eq 0) {
    throw 'No physical default-route interface was available for DNS recovery.'
  }
  foreach ($interfaceIndex in $defaultRouteInterfaces) {
    Set-DnsClientServerAddress `
      -InterfaceIndex $interfaceIndex `
      -ResetServerAddresses
  }
  Clear-DnsClientCache

  $profileName = 'Secure Transmission Classical IKEv2'
  $dnsRows = @(Get-DnsClientServerAddress `
    -InterfaceAlias $profileName `
    -ErrorAction SilentlyContinue)
  if ($dnsRows.Count -gt 0) {
    $dnsRows | Set-DnsClientServerAddress -ResetServerAddresses
  }

  $vpn = Get-VpnConnection `
    -Name $profileName `
    -AllUserConnection `
    -ErrorAction SilentlyContinue
  if ($vpn -and $vpn.ConnectionStatus -eq 'Connected') {
    & "$env:SystemRoot\System32\rasdial.exe" `
      $profileName '/disconnect' | Out-Null
    if ($LASTEXITCODE -ne 0) {
      throw 'The exact legacy Secure Transmission IKEv2 profile did not disconnect.'
    }
  }
  if ($vpn) {
    Remove-VpnConnection `
      -Name $profileName `
      -AllUserConnection `
      -Force
  }

  $ipsecExe = Join-Path $env:ProgramFiles `
    'Secure Transmission\SecureTransmission.IpsecClient.exe'
  Get-CimInstance Win32_Process `
    -Filter "Name='SecureTransmission.IpsecClient.exe'" |
    Where-Object ExecutablePath -EQ $ipsecExe |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
}
```

`LastTaskResult` must be `0`. For the current break-glass command, that success
means both network restoration and zero residual managed filters/provider/
sublayer. In the legacy branch it means the old signed WFP cleanup succeeded;
the exact DNS/profile cleanup above and all checks below must also succeed.
Verify the read-only filter count while the signed executable still exists:

```powershell
$inspectionJson = & $exe '--wfp-enumeration-self-check'
if ($LASTEXITCODE -ne 0) {
  throw 'The Secure Transmission WFP inspection failed.'
}
$inspection = $inspectionJson | ConvertFrom-Json
$inspection | Format-List `
  IsValid,ManagedLayerCount,ManagedFilterCount,StatusCode
if (-not $inspection.IsValid -or
    $inspection.ManagedLayerCount -ne 4 -or
    $inspection.ManagedFilterCount -ne 0 -or
    $inspection.StatusCode -cne 'ok') {
  throw 'Secure Transmission WFP filters remain; preserve evidence and escalate.'
}
```

The required result is `IsValid: True`, `ManagedLayerCount: 4`,
`ManagedFilterCount: 0`, and `StatusCode: ok`. Independently confirm the owned
provider `{8f1a09d4-2306-4658-824b-4479d76d0e6e}`, sublayer
`{178565a7-118f-4927-82ea-e3487b2782ca}`, and display prefix
`Secure Transmission kill switch` are absent from a fresh Windows WFP state
capture:

```powershell
$wfpState = Join-Path $env:TEMP `
  ("secure-transmission-wfp-{0}.xml" -f [guid]::NewGuid().ToString('N'))
try {
  & "$env:SystemRoot\System32\netsh.exe" `
    wfp show state "file=$wfpState" | Out-Null
  if ($LASTEXITCODE -ne 0 -or
      -not (Test-Path -LiteralPath $wfpState -PathType Leaf)) {
    throw 'Windows could not capture WFP state.'
  }
  $ownedObjects = Select-String `
    -LiteralPath $wfpState `
    -SimpleMatch `
    -Pattern @(
      '8f1a09d4-2306-4658-824b-4479d76d0e6e',
      '178565a7-118f-4927-82ea-e3487b2782ca',
      'Secure Transmission kill switch'
    )
  if ($ownedObjects) {
    $ownedObjects
    throw 'Secure Transmission-owned WFP state is still present.'
  }
}
finally {
  Remove-Item -LiteralPath $wfpState -Force -ErrorAction SilentlyContinue
}

$auditPath = Join-Path $env:ProgramData `
  'Secure Transmission\uninstall-audit.jsonl'
$auditExists = Test-Path -LiteralPath $auditPath -PathType Leaf
if ($auditExists) {
  Get-Content -LiteralPath $auditPath -Tail 5
}
if (-not $auditExists -and -not $legacyCompatibility) {
  throw 'The current client did not retain its break-glass audit event.'
}
Get-DnsClientServerAddress -AddressFamily IPv4,IPv6
Resolve-DnsName www.microsoft.com
Test-NetConnection www.microsoft.com -Port 443
```

On an intentionally air-gapped LAN, replace the last two public checks with the
site's normal internal DNS name and HTTPS endpoint. Preserve the audit lines. If
recovery fails, do not replace it with a blanket firewall or Winsock reset; save
the task result, WFP capture, and audit log for administrator review.

If and only if `$legacyCompatibility` is `True`, both current authorization
files above are still absent, the cleanup result is `0`, and both WFP absence
checks succeeded, remove the legacy MSI by its exact installed product record:

```powershell
if ($legacyCompatibility) {
  $currentHelper = Join-Path $env:ProgramFiles `
    'Secure Transmission\Uninstall-SecureTransmissionVpnClient.ps1'
  $currentAuthorization = Join-Path $env:ProgramData `
    'Secure Transmission\uninstall-authorization.json'
  if ((Test-Path -LiteralPath $currentHelper) -or
      (Test-Path -LiteralPath $currentAuthorization) -or
      $taskResult -ne 0 -or
      $inspection.ManagedFilterCount -ne 0 -or
      $ownedObjects) {
    throw 'Direct removal is forbidden for this installation.'
  }

  $products = @(
    @(
      'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
      'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    ) | ForEach-Object {
      Get-ItemProperty -Path $_ -ErrorAction SilentlyContinue
    } | Where-Object {
      [string]$_.DisplayName -ceq 'Secure Transmission VPN Client' -and
      [string]$_.PSChildName -match
        '^\{[A-Fa-f0-9]{8}(?:-[A-Fa-f0-9]{4}){3}-[A-Fa-f0-9]{12}\}$'
    }
  )
  if ($products.Count -ne 1) {
    throw 'Exactly one legacy Secure Transmission MSI was not found.'
  }

  $legacyProduct = $products[0]
  $legacyProductCode = [string]$legacyProduct.PSChildName
  $legacyMsiRecoveryProperties = @()
  if ([string]$legacyProduct.DisplayVersion -ceq '0.1.42') {
    # Version 0.1.42 calls its cleanup a second time during MSI removal. Once
    # the signed SYSTEM recovery above has proved zero filters and the separate
    # provider/sublayer check is clean, that duplicate action can crash with
    # CLR code 0xe0434352 and roll back the uninstall. Reproduce only the MSI's
    # internal major-upgrade removal condition so that one defective duplicate
    # action is skipped. The current-helper/current-manifest checks, exact
    # version check, and WFP checks above forbid this path for current clients.
    $legacyMsiRecoveryProperties = @(
      "UPGRADINGPRODUCTCODE=$legacyProductCode"
    )
  }

  # Keep the verbose log outside the MSI-owned product directory. Version
  # 0.1.x may remove that directory before a failed transaction can be
  # diagnosed.
  $legacyLog = Join-Path $env:TEMP `
    ('SecureTransmission-legacy-uninstall-' +
      [guid]::NewGuid().ToString('N') + '.log')
  $arguments = @(
    '/x',
    $legacyProductCode
  ) + $legacyMsiRecoveryProperties + @(
    '/passive',
    '/norestart',
    'REBOOT=ReallySuppress',
    '/l*v',
    ('"' + $legacyLog + '"')
  )
  $removal = Start-Process `
    -FilePath "$env:SystemRoot\System32\msiexec.exe" `
    -ArgumentList $arguments `
    -Wait `
    -PassThru
  if ($removal.ExitCode -notin @(0, 3010)) {
    $failure = Select-String `
      -LiteralPath $legacyLog `
      -Pattern 'Return value 3' `
      -Context 30,30 `
      -ErrorAction SilentlyContinue |
      Select-Object -First 1
    if ($failure) {
      $failure.Context.PreContext
      $failure.Line
      $failure.Context.PostContext
    }
    throw (
      "Legacy MSI removal failed with code $($removal.ExitCode). " +
      "Preserve this log: $legacyLog")
  }
}
```

This is not an uninstall-key bypass: it is compatibility for an installed build
that predates both the key manifest and helper. On a current build, direct MSI
removal remains denied and only the authorized helper below is valid.

<a id="ref-demo-45-demo-setup-guide-authorized-uninstall-with-the-administrators-six-digit-key"></a>
#### Authorized uninstall with the administrator's six-digit key

Ask the administrator for the display-once uninstall key recorded for this
exact device and key version. Use **Start > Secure Transmission > Uninstall
Secure Transmission VPN Client**, approve UAC, and type the six digits into the
non-echoing prompt. The simplest equivalent elevated command is:

```powershell
$uninstallHelper = Join-Path $env:ProgramFiles `
  'Secure Transmission\Uninstall-SecureTransmissionVpnClient.ps1'
$signature = Get-AuthenticodeSignature -LiteralPath $uninstallHelper
if ($signature.Status -ne 'Valid') {
  throw "Refusing to run an untrusted uninstall helper: $($signature.Status)."
}
& $uninstallHelper
```

Do not append the key to this command and do not call `msiexec /x` directly.
The helper consumes the key through an administrator/SYSTEM-only temporary file;
the MSI verifies the device-bound PBKDF2-SHA256 verifier before stopping the
service, then its LocalSystem `--wfp-uninstall-cleanup` custom action restores
managed network state, removes the managed WFP filters then sublayer then
provider, and only then removes files. Five failed keys cause a 15-minute
lockout. If the administrator lost the key, generate a fresh release for the
exact device, download the new v2 commissioning record, rebuild, register, and
install it before relying on the rotated key.

After the helper reports success, verify that the service and program directory
are gone and repeat the `netsh wfp show state` absence check above. Retain these
two files for the authorized cleanup record:

```powershell
Get-Service -Name 'Secure Transmission VPN Client' -ErrorAction SilentlyContinue
Test-Path -LiteralPath "$env:ProgramFiles\Secure Transmission"
Get-Content `
  -LiteralPath "$env:ProgramData\Secure Transmission\uninstall-audit.jsonl" `
  -Tail 10
Get-Content `
  -LiteralPath "$env:ProgramData\Secure Transmission\uninstall-msi.log" `
  -Tail 40
```

The service query must return nothing and `Test-Path` must be `False`. An
authorized uninstall is the normal final action after break-glass recovery; do
not re-enable the disabled service unless an administrator has repaired or
reinstalled the current device-bound client and verified fail-closed policy.

The fastest presentation uses the implemented Stage 1 device-mTLS path. The
Windows client handles activation, signin, the assigned catalog, and signout;
the matching disposable Stage 1 browser certificate opens the protected
application. The application runs on the application PC; a non-published raw
TLS relay preserves the commissioned policy backend `10.81.0.10:8444` inside
the VPN server. The application PC accepts its real listener only from the VPN
server IP. The integrated IKE profile remains a separate opt-in gate in
Section 18.

<a id="ref-demo-45-demo-setup-guide-1-final-scalable-demo-topology"></a>
### 1. Final scalable demo topology

Reserve addresses before installing anything. The examples below use:

| Role | Example address | Software |
| --- | --- | --- |
| VPN/control-plane PC | `192.168.50.10/24` | Windows 11, WSL 2, Docker Desktop, Git, Node.js 24; .NET 10 SDK and JDK 25 only if rebuilding the MSI |
| One management device | `192.168.50.40/24` | The only source allowed to TCP `8446`; may instead be the VPN PC at `.10` |
| Application PC | `192.168.50.20/24` | Windows 11 and Node.js 24 |
| Client PC 01 | `192.168.50.30/24` | Windows 11 x64 with TPM 2.0; receives only its device package |
| Client PC 02 | `192.168.50.31/24` | Optional additional client; use a unique address, hostname, and MAC |
| Client PC 03…N | `192.168.50.32/24`… | Add unique client rows as needed; build in batches of at most 100 records |
| Portal name | `secure-transmission.local` | Resolves only to the VPN server, `192.168.50.10` |
| Protected application name | `restricted-app.campus.internal` | Catalog name; Stage 1 reaches the VPN server gateway on TCP `9443` |
| Policy-visible VIP | `10.80.0.10:9443/TCP` | Private protected address for integrated IKE |
| Policy-visible backend | `10.81.0.10:8444/TCP` | Non-published raw TLS relay inside Docker |
| Real application origin | `192.168.50.20:8444/TCP` | Application PC; permits only the VPN server source |
| Integrated client pool | `10.82.0.0/24` | Assigned only by the integrated IKE gateway |

Data flow for the presentation:

```text
One selected management device
  -> HTTPS 8446 on VPN PC: administrator dashboard and control-plane API

Each Client PC
  -> HTTPS 8443 on VPN PC: /access/, readiness, initial enrollment, and CRL
  -> mTLS 9444 on VPN PC: enrolled-device catalog and session controls
  -> browser mTLS 9443 on VPN PC: disposable Stage 1 device proof + user login
  -> Docker-only 10.81.0.10:8444 raw TLS relay
  -> HTTPS 8444 on Application PC
```

Keep the two certificate demonstrations distinct when presenting them. The
JavaFX client on TCP `9444` proves use of the commissioned machine identity
whose private key is generated in the Windows client/TPM path. Chromium on TCP
`9443` uses the separate, disposable `CurrentUser\My` Stage 1 browser leaf; do
not describe that browser handshake as use of the TPM-backed machine key.

The relay does not decrypt the gateway-to-application connection. The
application PC presents the commissioned application certificate, and the
gateway validates that certificate against the tunnel CA.

This checked-in split-host overlay exposes one protected application origin.
Additional application PCs require separately commissioned application/VIP,
certificate, backend-relay, and firewall definitions; this guide does not claim
that repeating only `DEMO_EXTERNAL_APP_ADDRESS` creates multiple application
origins.

<a id="ref-demo-45-demo-setup-guide-2-required-equipment"></a>
### 2. Required equipment

- At least three x64 PCs connected to one trusted private switch or Wi-Fi
  network: one control-plane PC, one application PC, and one or more clients.
- Router/DHCP access so every participating address can be reserved.
- An administrator account on every PC.
- One phone with an offline-capable TOTP authenticator for the administrator.
- A second authenticator enrollment for each demo user. One phone can hold both
  demo entries if needed.
- A USB drive or another controlled transfer method for the demo CA,
  application bundle, and exact device archives.
- Internet during initial preparation to install tools, restore build
  dependencies, and pull container images. The rehearsed LAN demo itself does
  not depend on public internet access.

Practical VPN-server capacity is 16 GB RAM and at least 40 GB free disk. Docker
Desktop itself requires supported Windows hardware and virtualization; use its
current official requirements rather than an old cached installer.

<a id="ref-demo-45-demo-setup-guide-3-software-installation-matrix"></a>
### 3. Software installation matrix

<a id="ref-demo-45-demo-setup-guide-vpncontrol-plane-pc"></a>
#### VPN/control-plane PC

Install:

1. Windows 11 Enterprise 25H2 x64 with current security updates is the
   repeatable demo baseline. Record the exact edition, build, and cumulative
   update used for rehearsal.
2. WSL 2. From an administrator PowerShell:

   ```powershell
   wsl --install
   wsl --update
   ```

   Restart when requested, then verify:

   ```powershell
   wsl --version
   wsl --list --verbose
   ```

3. Docker Desktop configured for **Linux containers** and the WSL 2 backend.
   Use a current Docker Compose release that supports the `!reset` merge tag;
   the split-host overlay uses it to remove the embedded application's published
   port and secret mounts. Verify the rendered topology in Section 15 before
   starting the demo.
4. Git for Windows, or transfer a clean source checkout without generated
   runtime material.
5. Node.js `24.18.0` x64. The repository supports Node 22 or newer, but using
   the recorded baseline reduces demo-day variation. Containers remain pinned
   separately to Node `22.23.1` by the Dockerfile.
6. Only when building a new Windows installer on this PC:

   - .NET SDK `10.0.302`, matching `client/windows/global.json`.
   - Eclipse Temurin JDK 25 with `javac` and `jpackage`; set `JAVA_HOME`.

Official installation references:

- [Install WSL](https://learn.microsoft.com/windows/wsl/install)
- [Install Docker Desktop on Windows](https://docs.docker.com/desktop/setup/install/windows-install/)
- [Git for Windows](https://git-scm.com/install/windows)
- [Node.js downloads](https://nodejs.org/en/download)
- [Install .NET on Windows](https://learn.microsoft.com/dotnet/core/install/windows)
- [Install Eclipse Temurin](https://adoptium.net/installation/)
- [Windows 11 specifications and requirements](https://www.microsoft.com/windows/windows-11-specifications)

Verify from a new PowerShell window:

```powershell
docker version
docker compose version
node --version
git --version

# Required only for a fresh MSI build:
dotnet --version
javac -version
jpackage --version
```

The runbook/configuration checks were performed with Docker Desktop `4.83.0`,
Docker CLI `29.6.2`, Docker Compose `5.3.1`, WSL `2.7.10`, Node `24.18.0`, and
Temurin `25.0.4`. The Windows installer build is pinned to .NET SDK `10.0.302`
(with `latestPatch` roll-forward) and JDK major 25. Record the exact output of
every version command with the rehearsal evidence.

<a id="ref-demo-45-demo-setup-guide-application-pc"></a>
#### Application PC

Install the same Windows 11 baseline and Node.js `24.18.0` x64. Docker, Java,
and .NET are not
required for the application-host procedure in this guide.

Verify:

```powershell
node --version
```

<a id="ref-demo-45-demo-setup-guide-every-client-pc"></a>
#### Every Client PC

Use Windows 11 x64 with Secure Boot and TPM 2.0 enabled. No separate Docker,
Node.js, Java, or .NET installation is required because the MSI contains the
self-contained service, IPsec process, JavaFX UI, and Java runtime.

Verify TPM readiness in PowerShell:

```powershell
Get-Tpm | Select-Object TpmPresent,TpmReady,TpmEnabled,TpmActivated
```

All four values must be `True` for hardware-backed device commissioning.

<a id="ref-demo-45-demo-setup-guide-4-network-preparation"></a>
### 4. Network preparation

1. Reserve `192.168.50.10` and `.20`, one address for the selected management
   device (the examples use `.40`), then one unique address for each client
   (`.30`, `.31`, `.32`, and so on), or choose stable addresses in another
   private **/24**. This demo launcher derives the LAN from the VPN PC's first
   three octets; non-/24 LANs are outside this runbook.
2. Mark the active Windows network profile **Private** on every participating
   PC.
3. Disable Wi-Fi client/AP isolation for this controlled demo SSID.
4. Do not use guest Wi-Fi.
5. Confirm each PC has exactly one active interface using its commissioned
   address. Record a unique hostname, IPv4 address, and physical MAC for every
   client. Disable unused VPN adapters during rehearsal if they create
   ambiguous routes.
6. Do not forward or publish TCP `3000`, TCP `5432`, protected DNS `53`, VIP
   `10.80.0.10`, or Docker backend `10.81.0.10` onto the LAN.
7. Keep a DHCP reservation for the management device. Its TCP `8446` firewall
   rule is deliberately an exact host address, not the whole client subnet.

On each PC:

```powershell
Get-NetConnectionProfile
Get-NetIPAddress -AddressFamily IPv4 |
  Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' }
```

Use your real values in all later commands. On another /24, replace every
`192.168.50` example consistently and pass that exact network address as
`-LanCidr`.

<a id="ref-demo-45-demo-setup-guide-41-integrate-a-real-dns-appliance-or-its-web-interface-behind-a-second-router"></a>
#### 4.1 Integrate a real DNS appliance or its web interface behind a second router

The checked-in local demo cannot dynamically deploy an arbitrary application
record to DNS, a reverse proxy, the second router, or the backend firewall.
Registering or approving an application creates catalog and review state only;
it does not make a direct backend unreachable. A real appliance therefore
needs a separately commissioned VIP/proxy, DNS record, route, and no-bypass
firewall design before it can be described as protected.

First identify which service is being protected:

- A **DNS resolver** answers DNS over both UDP and TCP port `53`. It requires a
  commissioned protected resolver/forwarder path and is not represented by a
  TCP `80` application record in this local demo.
- A **web administration UI** normally uses TCP `80` or `443`. It can be placed
  behind an HTTPS gateway/proxy, but clients must open the protected frontend
  name and VIP rather than the appliance's backend address. Permit plain HTTP
  to the backend only when TLS terminates at the approved proxy; use `mtls`
  only when the backend actually presents and verifies mTLS.

The following addresses are examples from one observed layout, not defaults:

| Example role | Example address |
| --- | --- |
| VPN/control-plane PC, management-side Wi-Fi | `192.168.0.9` |
| Same VPN PC, protected-side Ethernet | `192.0.2.121` |
| DNS appliance/backend | `192.0.2.101` |

For a protected web name such as `dns.campus.example`, client DNS must resolve
the name to a **separate protected VIP**, never directly to example backend
`192.0.2.101`. The gateway/proxy owns the frontend certificate and listener,
performs the policy decision, and then connects to the exact backend port. The
backend host firewall must permit that admin port only from the commissioned
gateway/proxy source and deny client sources.

Router ACLs protect traffic only when the traffic crosses that router. If any
client has a `192.168.1.x` address on the backend's `/24`, its traffic to
`192.0.2.101` is switched directly at Layer 2 and a router ACL cannot see it.
Enforce the deny on the backend host firewall or place clients and the backend
in separate VLANs/subnets with an ACL between them. In routed/WAN mode, also
commission explicit forward and return routes; do not use a broad port forward
as a substitute for the protected VIP.

Do **not** enable Windows IP forwarding or Internet Connection Sharing (ICS) on
`192.168.0.9` to work around missing routes. Use an approved router/firewall or
the commissioned gateway data plane. These read-only commands help record the
current state without changing any adapter, route, DNS, or firewall setting:

```powershell
# Run on the VPN PC and a client; these commands do not change network state.
$protectedName = 'dns.campus.example'
$backendIp = '192.0.2.101' # Example only
$backendAdminPort = 80       # Use the appliance's reviewed admin port

Get-NetIPConfiguration
Get-NetRoute -AddressFamily IPv4 |
  Sort-Object DestinationPrefix,RouteMetric |
  Select-Object DestinationPrefix,NextHop,InterfaceAlias,RouteMetric
Get-NetIPInterface -AddressFamily IPv4 |
  Select-Object InterfaceAlias,ConnectionState,Forwarding
Get-Service -Name SharedAccess -ErrorAction SilentlyContinue |
  Select-Object Name,Status,StartType
Get-NetNat -ErrorAction SilentlyContinue

Resolve-DnsName $protectedName -Type A -DnsOnly
Test-NetConnection $protectedName -Port 443 -InformationLevel Detailed
Test-NetConnection $backendIp -Port $backendAdminPort -InformationLevel Detailed
tracert.exe -d $backendIp
```

For an actual DNS resolver, use a known internal test record and test both DNS
transports from an explicitly approved diagnostic host:

```powershell
$resolverIp = '192.0.2.101' # Example only
$knownInternalRecord = 'known-record.campus.example'

Resolve-DnsName $knownInternalRecord -Server $resolverIp -DnsOnly
Resolve-DnsName $knownInternalRecord -Server $resolverIp -DnsOnly -TcpOnly
Test-NetConnection $resolverIp -Port 53 -InformationLevel Detailed
```

Do not apply a copied firewall command blindly. The appliance owner must review
the exact management port, gateway/proxy source address, recovery console, and
rollback path before creating the backend allow-and-deny rules.

Readiness checklist:

- [ ] The service is classified correctly as DNS resolver UDP/TCP `53` or web
      administration UI TCP `80`/`443`.
- [ ] The protected application name resolves only to its separate VIP, not
      example backend `192.0.2.101`.
- [ ] An active gateway/proxy and an applied Firewall Policy protect the VIP;
      an application catalog status alone is not accepted as evidence.
- [ ] The gateway/proxy can reach the exact backend port and has a valid return
      route through the second-router topology.
- [ ] Every client and every same-subnet peer is denied when connecting
      directly to the backend admin port; example `192.0.2.121` remains the
      gateway/proxy's protected-side address, not a client address.
- [ ] Only the commissioned gateway/proxy source is allowed by the backend
      host firewall; same-subnet bypass is prevented by host rules or VLANs.
- [ ] Windows forwarding and ICS remain disabled on example VPN PC
      `192.168.0.9`.
- [ ] One authorized user/device succeeds through the protected VIP and one
      unauthorized user/device fails; both results and the direct-backend deny
      are retained as evidence.

<a id="ref-demo-45-demo-setup-guide-5-prepare-a-clean-repository-on-the-vpn-pc"></a>
### 5. Prepare a clean repository on the VPN PC

Prefer a clean Git checkout. Generated material from another site must not be
reused.

```powershell
git clone <your-secure-repository-url> secureTransmission
Set-Location .\secureTransmission
```

If the source must be transferred offline, exclude these generated paths from
the source bundle:

```text
.env.demo
deploy/runtime/
deploy/state/
client/windows/artifacts/release/<old-site-releases>/
```

The new PC must create its own TLS keys, tunnel CA, signing keys, database
secrets, and client release. Never copy `.env.demo`, `deploy/runtime/secrets`,
or a tunnel CA private key from a different demo environment.

<a id="ref-demo-45-demo-setup-guide-6-first-vpncontrol-plane-setup"></a>
### 6. First VPN/control-plane setup

Open PowerShell in the repository root. Normal PowerShell is sufficient; the
firewall helper will request elevation separately.

<a id="ref-demo-45-demo-setup-guide-61-create-a-fresh-configuration-and-certificates-for-a-new-lan-address"></a>
#### 6.1 Create a fresh configuration and certificates for a new LAN address

The certificate and `.env.demo` are created together and are bound to the
commissioned VPN/control-plane address. If `.env.demo` already contains a
different `HTTPS_BIND_ADDRESS`, `demo-windows.ps1` stops instead of silently
reusing a certificate for the wrong address. For example, an existing
configuration for `192.168.0.9` cannot be changed to `192.168.50.10` merely by
passing a different `-LanAddress`.

If the old environment must be retained, stop here and keep its DHCP
reservation. To replace it with a completely new demo environment, first
export any evidence or releases that must be retained. The following reset
permanently removes the demo database volume, administrator and user records,
device inventory, grants, generated client releases, runtime secrets, signing
keys, old web certificate, and old tunnel CA.

Open PowerShell in the repository root and run:

```powershell
Set-ExecutionPolicy -Scope Process Bypass

# Stop the old configuration using its recorded address, then remove its
# Compose containers and database volume.
.\scripts\demo-windows.ps1 stop
docker compose --env-file .env.demo `
  -f compose.yaml `
  -f compose.demo-access.yaml `
  -f compose.build.yaml `
  --profile local-db `
  --profile integrated-ike `
  down --volumes --remove-orphans
if ($LASTEXITCODE -ne 0) {
  throw 'The old demo containers and volumes were not removed.'
}

# Delete only repository-generated demo configuration and artifacts.
$generatedDemoPaths = @(
  '.env.demo',
  'deploy\runtime',
  'deploy\state',
  'client\windows\artifacts\release'
)
foreach ($relativePath in $generatedDemoPaths) {
  $target = Join-Path (Get-Location) $relativePath
  if (Test-Path -LiteralPath $target) {
    Remove-Item -LiteralPath $target -Recurse -Force
  }
}

npm.cmd --prefix server ci
.\scripts\demo-windows.ps1 setup `
  -LanAddress 192.168.50.10 `
  -LanCidr 192.168.50.0/24 `
  -ManagementDeviceIp 192.168.50.40
```

Use the VPN PC's real reserved IPv4 address and its actual CIDR. The setup run
creates a new 30-day demo web CA and server certificate whose SAN contains
`DNS:secure-transmission.local` and `IP:192.168.50.10`. It also creates a new
tunnel CA and gateway certificate for `192.168.50.10`, plus new application,
signing, database, and session material. Consequently, reinstall the new
`deploy/runtime/tls/demo-ca.pem` on controlled demo PCs and rebuild/reissue all
client and application bundles; artifacts from the old CA will no longer be
trusted.

Confirm the new binding and certificate before continuing:

```powershell
Select-String -LiteralPath .env.demo `
  -Pattern '^HTTPS_BIND_ADDRESS=192\.168\.50\.10$'

docker run --rm `
  --volume "${PWD}/deploy/runtime/tls:/tls:ro" `
  alpine:3.21 sh -euc `
  'apk add --no-cache openssl >/dev/null; openssl x509 -in /tls/fullchain.pem -noout -subject -dates -ext subjectAltName'
if ($LASTEXITCODE -ne 0) {
  throw 'The new demo certificate could not be inspected.'
}
```

The output must include `DNS:secure-transmission.local` and
`IP Address:192.168.50.10`. Continue with the trust distribution, application
bundle, and per-device release steps in this guide; do not reuse copies issued
by the old demo CA.

<a id="ref-demo-45-demo-setup-guide-62-run-first-setup-on-a-clean-repository"></a>
#### 6.2 Run first setup on a clean repository

```powershell
Set-ExecutionPolicy -Scope Process Bypass
npm.cmd --prefix server ci

.\scripts\demo-windows.ps1 setup `
  -LanAddress 192.168.50.10 `
  -LanCidr 192.168.50.0/24 `
  -ManagementDeviceIp 192.168.50.40
```

The host-side `npm ci` installs the locked acceptance-runner dependencies while
the preparation PC is connected. The Docker build installs the separate
container dependencies.

On a clean machine this command:

- creates fresh demo-only web and tunnel trust material;
- creates `.env.demo` bound to the reserved address, LAN CIDR, and one exact
  management-device address;
- creates/verifies the LAN access rules and the exact-source TCP `8446`
  management rule before starting Docker;
- validates the generated CA and portal certificate, then trusts only that
  exact CA thumbprint on the VPN PC;
- builds and starts PostgreSQL, migrations, two API containers, and NGINX;
- asks for a password of at least 15 characters for `demo.admin`;
- creates the administrator TOTP enrollment; and
- prints the local MFA QR SVG path.

If the UAC prompt was cancelled after the certificates were generated, open
**Windows PowerShell as Administrator** on the VPN PC and complete only the
machine-wide trust and exact firewall commissioning:

```powershell
# Run from the secureTransmission repository root.
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\scripts\demo\configure-local-demo-host.ps1 `
  -LanAddress 192.168.50.10 `
  -LanCidr 192.168.50.0/24 `
  -ManagementDeviceIp 192.168.50.40 `
  -DemoCaCertificatePath .\deploy\runtime\tls\demo-ca.pem
```

Use the real repository path and reserved addresses. The helper validates the
generated CA and leaf certificate before importing that exact root, replaces
the four managed Stage 1 rules, limits TCP `8446` to the selected management
device, and removes stale optional integrated-IKE rules. It never imports an
arbitrary certificate selected by the caller.

A repository under OneDrive is supported when `demo-ca.pem` and
`fullchain.pem` are fully available locally. The helper recognizes locally
available Windows Cloud Files without requiring internet synchronization, but
still rejects online-only or partial placeholders,
symlinks, junctions, unknown reparse tags, and paths resolving outside the exact
generated TLS location. Do not copy the CA elsewhere to bypass the fixed-path
check.

Open the QR SVG locally, enroll it in the authenticator, verify that current
codes are being generated, then remove the QR file after enrollment. Keep the
administrator password in controlled operator custody.

Check the control plane:

```powershell
.\scripts\demo-windows.ps1 status
.\scripts\demo-windows.ps1 logs
```

The script prints two deliberately different HTTPS URLs:

```text
Administrator (only 192.168.50.40): https://secure-transmission.local:8446/
Enrolled users:                         https://secure-transmission.local:8443/access/
```

On any other LAN device, opening the public root:

```text
https://secure-transmission.local:8443/
```

must redirect to:

```text
https://secure-transmission.local:8443/access/
```

It must never render the dashboard. TCP `8446` must fail from every address
except the selected management device. Credentials and MFA do not override
this host-edge rule.

For normal restarts, the saved management address is reused:

```powershell
.\scripts\demo-windows.ps1 start
```

To deliberately transfer dashboard reachability to a different reserved PC,
stop active administrator work and run:

```powershell
.\scripts\demo-windows.ps1 start `
  -ManagementDeviceIp 192.168.50.41
```

The launcher rewrites the exact host rule and restarts the web edge. Verify the
old device is denied before using the new one. This is an IP/source boundary for
the Windows LAN demo; production still requires the OIDC administrator-device
claim and commissioned device IDs described below.

The protected application gateway is commissioned later, after the external
application is running and the application policy exists.

<a id="ref-demo-45-demo-setup-guide-63-create-the-administrator-without-an-internet-dependency"></a>
#### 6.3 Create the administrator without an internet dependency

Finish the approved offline-bundle or internal-mirror import before the
administrator ceremony. Disconnect the demo LAN from any public uplink, keep
the control plane and authenticator physically present, and run the `setup`
command above **without** `-GenerateAdminPassword`. The script prompts through
`Read-Host -AsSecureString`, protects its temporary input, creates exactly one
named `demo.admin`, writes the MFA QR to the local path it prints, and removes
the password/TOTP temporary files. It intentionally fails if an administrator
already exists.

If the first setup already generated and validated the complete PKI and started
the services but stopped before administrator creation, a temporary Alpine
repository outage must not force certificate regeneration. Complete only that
interrupted administrator bootstrap with the same address and the guarded
reuse switch:

```powershell
.\scripts\demo-windows.ps1 setup `
  -LanAddress 192.168.0.9 `
  -LanCidr 192.168.0.0/24 `
  -ManagementDeviceIp 192.168.0.9 `
  -BootstrapAdmin `
  -ReuseValidatedCertificates
```

The switch is accepted only for `setup -BootstrapAdmin`. It verifies that the
complete existing demo PKI is present, that the web and gateway certificates
have at least 24 hours remaining, and that the gateway certificate common name
matches `-LanAddress`. It refuses missing, expired, or wrong-address material.
Do not use it for a fresh environment or routine certificate renewal.

Scan the locally written QR, verify one current TOTP while both operators are
present, and then remove that exact QR file:

```powershell
$adminQr = (Resolve-Path `
  .\deploy\runtime\secrets\demo-admin-mfa-qr.svg).Path
Remove-Item -LiteralPath $adminQr
Test-Path -LiteralPath $adminQr
```

Require the final result to be `False`. Do not use a public QR service, email,
chat, cloud password manager, screenshot, or `-GenerateAdminPassword` during
this ceremony.

For a commissioned Linux control plane rather than this Windows demo overlay,
the repository's non-demo, one-time bootstrap accepts secret files and writes
MFA enrollment only to a new protected file:

```bash
umask 077
sudo -u secure-transmission -- ./scripts/operations/bootstrap-admin.sh \
  --env-file /etc/secure-transmission/production.env \
  --username alice.admin \
  --display-name "Alice Admin" \
  --password-file /secure-input/alice.password \
  --mfa-enrollment-output-file /secure-output/alice-admin-mfa-enrollment.json
```

Both input and output directories must already be under the documented
restricted ownership/mode controls. The command is deliberately
non-idempotent; additional or recovered administrators require the audited
identity workflow, not another bootstrap.

<a id="ref-demo-45-demo-setup-guide-64-create-a-second-named-administrator-securely"></a>
#### 6.4 Create a second named administrator securely

Do not rerun either bootstrap to add another administrator. For this LAN demo,
use the shipped **Identities** workflow; in production, create the person in the
authoritative IdP first and require the commissioned administrator-device claim.
The local identity route is a replaceable demo fixture, not a replacement for
the organization's joiner/mover/leaver and approval process.

Before making the change, have a security owner approve a signed request that
names the person, dedicated administrator username, dedicated workstation, and
minimum roles. A second authorized person must witness the enrollment and
record approval. Commission that workstation on the management network. A
production OIDC deployment must set `OIDC_SESSION_REQUIRE_ADMIN_DEVICE=true`,
use the configured `OIDC_SESSION_ADMIN_DEVICE_CLAIM`, and allow-list its exact
device ID in `OIDC_SESSION_ADMIN_DEVICE_IDS`; a local-password demo login alone
is not evidence of administrator-device binding.

Use this portal procedure:

1. From an already commissioned administrator workstation, sign in as the
   existing named administrator and satisfy TOTP again immediately before the
   change. The API rejects a non-session, non-admin, non-MFA, or stale-MFA
   identity creation.
2. Open **Identities** and select **Add identity mapping**.
3. Enter a unique dedicated administrator username and display name, select
   kind `user`, and enter the approved department/group mapping.
4. Select only the approved least-privilege roles: `security_admin`,
   `network_admin`, `app_admin`, `operator`, or `auditor`. Assign `admin` only
   when the approved job really needs full control; never use a shared account.
5. Generate a random password of at least 16 characters in an approved offline
   password manager, transfer it to the new administrator under two-person
   custody, enter it once, and leave **Generate a one-time Google Authenticator
   QR code** selected. Do not put the password in a command, CSV, ticket, email,
   chat, screenshot, or this runbook.
6. Select **Add identity mapping**. In the **One-time MFA enrollment** dialog,
   have the new administrator scan the QR directly into the physically present,
   offline-capable authenticator. Do not save the QR or manual URI.
7. Close the one-time dialog, sign out, and have the new administrator sign in
   from the commissioned administrator workstation with the password and a
   current TOTP. A production acceptance must show the expected
   administrator-device claim and reject the same login from a non-allow-listed
   workstation.
8. Sign back in as the existing administrator or an auditor. In **Audit log**,
   verify the `identity.create` event, actor, roles, workstation/source, and
   request record, then select **Verify integrity** and require **Audit chain
   verified**.

The equivalent CLI contract is `POST /api/v1/identities` from a fresh-MFA
existing admin session with the exact `Origin`, `st_session` cookie, and
`X-CSRF-Token`. Keep the cookie and CSRF value in separate administrator-only
files, prompt for the password without echo, and send this strict JSON shape;
never print or persist the response because `mfa_enrollment` is returned once:

```json
{
  "username": "alice.security-admin",
  "display_name": "Alice Security Admin",
  "kind": "user",
  "status": "active",
  "groups": ["Secure-Transmission-Administrators"],
  "roles": ["security_admin", "auditor"],
  "attributes": {"department": "Security"},
  "password": "<read from a non-echoing local prompt; 16+ random characters>",
  "provision_totp": true
}
```

Use the returned QR data URI only in a protected local viewer, prove the first
login as described above, and destroy every temporary QR/URI and password
handoff artifact. Recovery or MFA reset must be approved by two named people,
must revoke existing sessions, and must use the audited
`POST /api/v1/identities/{id}/mfa/reset` workflow; never create a replacement
shared admin. The demo identity-create endpoint technically accepts one
fresh-MFA full administrator, so the signed request, witness, and audit check
are required procedural separation until an authoritative IdP enforces the
organization's two-person activation workflow.

<a id="ref-demo-45-demo-setup-guide-7-configure-the-vpn-pc-firewall"></a>
### 7. Configure the VPN PC firewall

From the repository root, run and approve the UAC prompt:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\scripts\demo\configure-demo-firewall.ps1 `
  -LanAddress 192.168.50.10 `
  -LanCidr 192.168.50.0/24 `
  -ManagementDeviceIp 192.168.50.40
```

The launcher already runs this helper during `setup`, `start`, and
`register-device`; the direct command is retained for inspection/recovery. It
must create and verify only these Private-profile rules:

- TCP `8443` from `192.168.50.0/24` — `/access/` and only its bounded API
  dependencies.
- TCP `8446` from exact source `192.168.50.40` — administrator dashboard and
  control-plane API.
- TCP `9443` — Stage 1 protected application gateway.
- TCP `9444` — enrolled-device mTLS broker.

Do not manually create Any-address or Any-profile rules. Do not open UDP `500`
or `4500`, or TCP `9445`, for the Stage 1 presentation.

Verify the effective management rule on the VPN PC:

```powershell
$adminRule = Get-NetFirewallRule `
  -PolicyStore ActiveStore `
  -Name 'SecureTransmission.Demo.Admin.8446'
$adminRule | Format-List Name,Enabled,Direction,Action,Profile
$adminRule | Get-NetFirewallPortFilter |
  Format-List Protocol,LocalPort
$adminRule | Get-NetFirewallAddressFilter |
  Format-List LocalAddress,RemoteAddress
```

Require `TCP`, local port `8446`, local address `192.168.50.10`, and remote
address `192.168.50.40` (or the exact equivalent representation reported by
Windows). A subnet, `Any`, or another PC is a failure.

<a id="ref-demo-45-demo-setup-guide-8-configure-controlled-name-and-ca-trust"></a>
### 8. Configure controlled name and CA trust

On every client PC, add this exact hosts entry from an administrator editor:

```text
192.168.50.10 secure-transmission.local
```

Then run:

```powershell
ipconfig /flushdns
Resolve-DnsName secure-transmission.local
```

The setup helper validates the generated CA, validates that the current portal
leaf is for `secure-transmission.local` and chains only to that CA, and installs
that exact thumbprint into `LocalMachine\Root` on the VPN PC. This fixes the
browser's **Not secure** warning on that host without disabling certificate
checks.

For a separate management device and every client PC, copy only the public demo
CA from the VPN PC:

```text
deploy\runtime\tls\demo-ca.pem
```

On every controlled PC, inspect and trust it from an administrator PowerShell:

```powershell
$ca = [Security.Cryptography.X509Certificates.X509Certificate2]::new(
  (Resolve-Path .\demo-ca.pem).Path)
$ca | Format-List Subject,Issuer,Thumbprint,NotAfter
if ($ca.Subject -cne 'CN=Secure Transmission Demo CA' -or
    $ca.Issuer -cne $ca.Subject -or
    $ca.NotAfter.ToUniversalTime() -le [DateTime]::UtcNow) {
  throw 'The transferred demo CA is not the expected current public root.'
}
Import-Certificate `
  -FilePath .\demo-ca.pem `
  -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
```

Do not copy `demo-ca-private.pem`, `tunnel-ca-key.pem`, signing private keys, or
database secrets. Do not use a browser's warning bypass, `curl -k`, or
`-SkipCertificateCheck`; those hide a trust failure instead of fixing HTTPS.

Connectivity from every client PC must now show:

```powershell
Test-NetConnection secure-transmission.local -Port 8443
Test-NetConnection secure-transmission.local -Port 9444
Test-NetConnection 192.168.50.10 -Port 9443
```

TCP `8443` and `9444` should be reachable after the control-plane setup. TCP
`9443` becomes reachable after Section 15 starts the protected gateway.

Then verify HTTPS with normal certificate validation:

```powershell
$access = Invoke-WebRequest `
  -Uri 'https://secure-transmission.local:8443/access/' `
  -UseBasicParsing
if ($access.StatusCode -ne 200) {
  throw 'The HTTPS access portal did not validate.'
}
```

Only on the selected management device, also require:

```powershell
$admin = Invoke-WebRequest `
  -Uri 'https://secure-transmission.local:8446/' `
  -UseBasicParsing
if ($admin.StatusCode -ne 200) {
  throw 'The management-only HTTPS dashboard did not validate.'
}
```

From every other client, `Test-NetConnection secure-transmission.local -Port
8446` must report `TcpTestSucceeded: False`, while port `8443` remains usable.

<a id="ref-demo-45-demo-setup-guide-9-prepare-the-separate-application-pc"></a>
### 9. Prepare the separate application PC

The first `demo-windows.ps1 setup` run created the fixed tunnel CA and current
application certificate. Do not run the protected-gateway setup yet: importing
the physical client first ensures its Stage 1 helper bundle is generated in the
same commissioning run.

Create a controlled folder on the application PC, for example:

```text
C:\SecureTransmissionDemoApp
```

Create and lock that folder from an administrator PowerShell under the same
operator account that will start the application:

```powershell
$applicationFolder = 'C:\SecureTransmissionDemoApp'
$operator = [Security.Principal.WindowsIdentity]::GetCurrent().Name
New-Item -ItemType Directory -Path $applicationFolder -Force | Out-Null

& icacls.exe $applicationFolder `
  '/inheritance:r' `
  '/grant:r' `
  'SYSTEM:(OI)(CI)F' `
  'BUILTIN\Administrators:(OI)(CI)F' `
  "${operator}:(OI)(CI)F"

if ($LASTEXITCODE -ne 0) {
  throw 'Application-folder ACL provisioning failed.'
}

Get-Acl -LiteralPath $applicationFolder |
  Select-Object Owner,AreAccessRulesProtected
& icacls.exe $applicationFolder
```

Require `AreAccessRulesProtected : True` and review that only SYSTEM, the local
Administrators group, and the selected operator have access.

Copy exactly these three files from the VPN PC into that folder:

| VPN PC source | Application PC destination |
| --- | --- |
| `demo/application/server.mjs` | `C:\SecureTransmissionDemoApp\server.mjs` |
| `deploy/runtime/tunnel/app.pem` | `C:\SecureTransmissionDemoApp\app.pem` |
| `deploy/runtime/tunnel/app-key.pem` | `C:\SecureTransmissionDemoApp\app-key.pem` |

On the VPN PC, record the SHA-256 of all three source files before transfer:

```powershell
Get-FileHash `
  -LiteralPath .\demo\application\server.mjs, `
               .\deploy\runtime\tunnel\app.pem, `
               .\deploy\runtime\tunnel\app-key.pem `
  -Algorithm SHA256
```

After transfer, recompute all three hashes on the Application PC and require an
exact filename/hash match before starting Node:

```powershell
Get-FileHash `
  -LiteralPath C:\SecureTransmissionDemoApp\server.mjs, `
               C:\SecureTransmissionDemoApp\app.pem, `
               C:\SecureTransmissionDemoApp\app-key.pem `
  -Algorithm SHA256
```

`app-key.pem` is application-server private material. Transfer it only through
the controlled demo channel and remove it after the demo.

From an administrator PowerShell on the application PC, create an exact
firewall allow rule before starting Node:

```powershell
$applicationIp = '192.168.50.20'
$vpnServerIp = '192.168.50.10'
$nodePath = (Get-Command node.exe -ErrorAction Stop).Source

Get-NetFirewallRule -Name 'SecureTransmission.Demo.ExternalApplication.8444' `
  -ErrorAction SilentlyContinue | Remove-NetFirewallRule

New-NetFirewallRule `
  -Name 'SecureTransmission.Demo.ExternalApplication.8444' `
  -DisplayName 'Secure Transmission external demo application' `
  -Group 'Secure Transmission Multi-PC Demo' `
  -Enabled True `
  -Direction Inbound `
  -Action Allow `
  -Profile Private `
  -Protocol TCP `
  -LocalAddress $applicationIp `
  -RemoteAddress $vpnServerIp `
  -LocalPort 8444 `
  -RemotePort Any `
  -Program $nodePath `
  -EdgeTraversalPolicy Block
```

If Windows shows a separate Node.js network-access prompt later, cancel it;
the exact rule already exists. A broad Node.js or Any-program inbound rule would
invalidate the direct-access denial test and must be reviewed by the operator.

Start the protected application in a PowerShell window and leave that window
open for the demo:

```powershell
Set-Location C:\SecureTransmissionDemoApp
$env:PORT = '8444'
$env:HEALTH_PORT = '8081'
$env:TLS_CERT_FILE = (Resolve-Path .\app.pem).Path
$env:TLS_KEY_FILE = (Resolve-Path .\app-key.pem).Path
node .\server.mjs
```

From the VPN PC this must succeed:

```powershell
Test-NetConnection 192.168.50.20 -Port 8444
```

From every client PC the same test must fail:

```powershell
Test-NetConnection 192.168.50.20 -Port 8444
```

Stop immediately and fix the application-PC firewall if the client reports
`TcpTestSucceeded : True`.

<a id="ref-demo-45-demo-setup-guide-10-prebuild-the-split-host-relay"></a>
### 10. Prebuild the split-host relay

On the VPN PC, prebuild the relay image. This does not start the gateway or
publish an application listener yet:

```powershell
$env:DEMO_EXTERNAL_APP_ADDRESS = '192.168.50.20'
$env:DEMO_EXTERNAL_APP_PORT = '8444'

docker compose --env-file .env.demo `
  -f compose.yaml `
  -f compose.build.yaml `
  -f compose.demo-access.yaml `
  -f compose.demo-split-app.yaml `
  --profile local-db `
  config --quiet

docker compose --env-file .env.demo `
  -f compose.yaml `
  -f compose.build.yaml `
  -f compose.demo-access.yaml `
  -f compose.demo-split-app.yaml `
  --profile local-db `
  build demo-app
```

Treat any `config --quiet` error as a hard stop. It verifies the installed
Compose implementation can apply the overlay's `!reset` removals before an
image is built or a listener is started.

Section 15 prepares the one-time gateway material after the physical client has
been imported, then the administrator creates the application and exact grant
through the atomic wizard before starting this overlay. The `demo-app` service
will be a raw TLS relay at Docker-only `10.81.0.10:8444`, forwarding to
`192.168.50.20:8444` without a host port or TLS private key.

<a id="ref-demo-45-demo-setup-guide-11-require-one-device-bound-release-per-client"></a>
### 11. Require one device-bound release per client

This demonstration does not use or register a shared MSI. A package is accepted
only when its commissioning record, device binding, archive registration, and
operational hostname/IP/MAC checks all name the same approved device. If a device
package is missing, expired, or damaged, generate and register a fresh release
for that device; never substitute another client's archive or a shared build.
The personalized MSI also uses that device UUID as its Windows Installer
upgrade family. A package for another device and the legacy shared pre-enrollment
package have different `UpgradeCode` values, so Windows Installer does not treat
either as a same-family major upgrade that removes this installation. For a
legitimate same-device upgrade, the new package's device-binding action succeeds
before Windows removes the prior version. This is installer-family isolation,
not hardware attestation; Section 12.2 defines that boundary precisely.

On the VPN/build PC, verify `.NET 10.0.302` and JDK 25 before Section 12. The
device release command performs .NET tests/publishing, JavaFX tests and
`jpackage`, WiX MSI construction, Authenticode signing, administrative
extraction, manifest/hash verification, and secret-shape checks.

The lab build uses a site-local Authenticode publisher whose public certificate
is carried in each integrity-verified device archive. The supplied installer
helper verifies the publisher and application-control state before it imports
that public certificate. Do not manually weaken Smart App Control, Windows
Defender, or signature enforcement. If the site-local publisher is rejected,
stop and use a dedicated compatible lab client or an organizationally trusted
Authenticode release. A customer-facing pilot must use the approved
organizational code-signing chain.

Before distributing the computer-details app outside an isolated development
lab, publish it with the organization's approved code-signing certificate and
internal RFC3161 timestamp service:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\scripts\windows\build-windows-computer-collector.ps1 `
  -SkipRestore `
  -AuthenticodeCertificateThumbprint '<APPROVED_CODE_SIGNING_THUMBPRINT>' `
  -SignToolPath '<PATH_TO_SIGNTOOL.EXE>' `
  -AuthenticodeTimestampUrl 'https://<INTERNAL_RFC3161_HOST>/<PATH>'
```

`-SkipRestore` is appropriate only after the pinned SDK and Windows runtime
packs have been staged and verified in the air-gapped build environment. The
builder refuses unsigned output unless an operator explicitly selects
`-AllowUnsignedDevelopment`. That exception is for an isolated lab only and
may still be blocked by SmartScreen, Smart App Control, or WDAC. If Windows
blocks the app, stop and publish it with the approved signer; do not weaken
Windows application-control settings.

<a id="ref-demo-45-demo-setup-guide-12-gather-approve-and-package-every-client-device"></a>
### 12. Gather, approve, and package every client device

Open **Computers** in the administrator portal. All computer setup happens on
this page. Select **Download computer details app** and copy
`SecureTransmissionComputerCollector.exe` to each Windows client. Double-click
the app; no PowerShell command or administrator access is required. It displays
the Windows computer name, active physical Ethernet/Wi-Fi IPv4 address, and MAC
address. Review those values, optionally add a label, and select **Save CSV**.
The app does not install a service, connect to the network, change firewall or
network settings, or collect credentials.

For a single computer, use **Add one computer manually** on **Computers** and
enter the same four reviewed values directly. The computer is subjected to the
same usable-LAN, duplicate inventory, hostname, and physical-MAC checks and is
created in quarantine. For multiple computers, bring all saved CSV files back
to the administrator PC and, on **Computers**,
select all of them in the same file picker. A single combined CSV is also
accepted. The page merges and previews up to 100 computers and reports the
source filename, row, and plain-language reason for every problem. The system
generates device UUIDs, certificate placeholders, setup state, activation
codes, release IDs, and uninstall verifiers; the administrator does not enter
those fields.

If a CSV-based manual batch is still useful, select **Download blank CSV
template**. Its exact headers are:

```csv
hostname,ipv4_address,mac_address,label
```

Then, on **Computers**:

1. Select one combined CSV or all per-computer files saved by the app.
2. Confirm there are no malformed, duplicate, conflicting, or out-of-subnet
   rows.
3. Select **Add computers**.
4. For each waiting computer, select **Approve and create setup code**. For an
   already approved client whose activation expired, select **Create new setup
   code** instead.
5. Record its display-once activation code and expiry without putting it in a
   screenshot, command line, file, chat, or log.
6. On first credential creation, separately record the display-once **six-digit
   uninstall key**, its device UUID, and key version in the administrator's
   protected offline vault. A later **Issue new activation** response does not
   re-display that existing key. Do not give it to the client user during
   installation.
7. Select **Download installer build file** and save each returned JSON in a
   restricted workspace folder such as
   `deploy/runtime/tunnel/commissioning/`. Do not mix records between devices.

The activation code expires after 24 hours. When the reverse proxy preserves
client addresses, redemption requires the exact imported client IPv4 address.
The checked-in Windows Docker Desktop profile is an explicit demo-only
shared-NAT exception: Docker presents host-published LAN connections as the
fixed edge gateway `10.83.0.1`, so the API records `shared-nat` and accepts only
that exact configured address. It does not pretend that the container can still
distinguish individual LAN source addresses. The Windows Firewall rule on the
VPN PC remains the authoritative boundary limiting TCP `8443` to the configured
LAN, while the display-once, single-use activation is still bound to the exact
device record. Never publish this demo listener outside that LAN.

The profile trusts forwarding metadata only from the statically addressed
NGINX container `10.83.0.10/32`; NGINX clears `Forwarded`, overwrites
`X-Forwarded-For` and `X-Real-IP` from the connection, and replaces all device
certificate headers. A browser-supplied header cannot select shared-NAT mode.
The personalized package carries a separate, device-ID-bound, short-lived
bootstrap authorization inside its integrity-verified archive; generate and
install it before that authorization expires.

Verify the rendered, bounded Docker values on the VPN PC:

```powershell
docker compose --env-file .env.demo `
  -f compose.yaml `
  -f compose.demo-access.yaml `
  config |
  Select-String -Pattern `
    'DEMO_SHARED_NAT_SOURCE_IP|TRUST_PROXY|10\.83\.0\.0/24|10\.83\.0\.10'
```

Require `DEMO_SHARED_NAT_SOURCE_IP: 10.83.0.1`,
`TRUST_PROXY: 10.83.0.10/32`, edge subnet `10.83.0.0/24`, gateway
`10.83.0.1`, and NGINX address `10.83.0.10`. Do not broaden any value to the
physical LAN or an arbitrary Docker range. In a topology that preserves real
client addresses, leave `DEMO_SHARED_NAT_SOURCE_IP` unset and retain exact-IP
matching.

The commissioning record kind is
`secure-transmission.local-windows-device-bootstrap.v2`. Before building, open
it only on the controlled build PC and verify that it contains:

- the exact current `release_id` UUID returned by the same issuance operation;
- the exact device UUID and lowercase hostname;
- `device_binding` with the registered IPv4 address, uppercase MAC, and
  canonical SHA-256 digest;
- an `uninstall_key_verifier` using `pbkdf2-sha256.v1`, exactly `310000`
  iterations, the same device UUID, and the displayed key version; and
- no plaintext `uninstall_key` member and no six-digit key value.

Only the salted verifier is stored and packaged. The six-digit key is returned
once with `Cache-Control: no-store`; it must remain in separate administrator
custody. **Download installer build file** never downloads a plaintext key file.
If the key was not captured, or if rotation is required, select **Generate
device release** for that active device. Record its new display-once key before
dismissing the dialog. Rotation invalidates the old key for future packages:
download the returned v2 commissioning JSON, rebuild, register, and install the
new device release before relying on the new key.

<a id="ref-demo-45-demo-setup-guide-121-build-one-verified-archive-for-each-approved-device"></a>
#### 12.1 Build one verified archive for each approved device

Choose one new three-part version for the batch. The builder accepts 1–100
commissioning records per invocation, compiles the common payload once, rejects
duplicate device IDs/DNS names, and produces a separate archive and checksum
for every device:

```powershell
$productVersion = Read-Host 'New three-part MSI version, for example 0.1.50'
if ($productVersion -notmatch '^\d+\.\d+\.\d+$') {
  throw 'A three-part numeric MSI version is required.'
}

$records = @(
  Get-ChildItem `
    .\deploy\runtime\tunnel\commissioning\*.json `
    -File |
    Sort-Object Name
)
if ($records.Count -lt 1 -or $records.Count -gt 100) {
  throw 'Build 1-100 device records per batch; use another batch for more.'
}

.\scripts\windows\build-windows-client-release-batch.ps1 `
  -CommissioningPath $records.FullName `
  -ProductVersion $productVersion `
  -LanAddress 192.168.50.10 `
  -PinnedServerName secure-transmission.local `
  -BrokerServerName secure-transmission.local `
  -BrokerPort 9444 `
  -ApplicationFqdn restricted-app.campus.internal `
  -ApplicationPort 9443 `
  -ProtectedNetwork 10.80.0.0/24 `
  -ProtectedDnsAddress 10.80.0.53 `
  -LocalDevTrustedSigning
```

Require the printed device count to equal `$records.Count`,
`payload_compile_count` in `package-registration-manifest.json` to equal `1`,
and every device entry to have its own `device_id`, `release_id`,
`relative_path`, archive SHA-256, `release_label`, and
`device_binding_digest_sha256`. Confirm that each
`uninstall_verifier_version` matches that device's current issuance; the same
numeric version may legitimately appear for several devices. Verify the manifest
checksum before registration:

```powershell
$batch = Get-ChildItem `
  .\client\windows\artifacts\release\batches\windows-client-batch-* `
  -Directory |
  Sort-Object LastWriteTimeUtc -Descending |
  Select-Object -First 1
$registrationManifest = Join-Path `
  $batch.FullName 'package-registration-manifest.json'
$declaredHash = ((Get-Content `
  -LiteralPath "$registrationManifest.sha256.txt" `
  -Raw) -split '\s+')[0]
$actualHash = (Get-FileHash `
  -LiteralPath $registrationManifest `
  -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualHash -cne $declaredHash) {
  throw 'Device package registration manifest hash mismatch.'
}
Get-Content -LiteralPath $registrationManifest -Raw |
  ConvertFrom-Json |
  Select-Object device_count,payload_compile_count,devices
```

For more than 100 clients, move the consumed commissioning JSON files out of
the input directory, download fresh records for the next group, and repeat with
a new output directory. The builder refuses to overwrite an existing batch.

<a id="ref-demo-45-demo-setup-guide-122-register-and-deliver-only-the-matching-device-archive"></a>
#### 12.2 Register and deliver only the matching device archive

Register each entry from the verified batch manifest using this exact mapping:

- URL `{device_id}` from `devices[].device_id`;
- request `relative_path` from `devices[].relative_path`;
- request `release_id` from `devices[].release_id`;
- request `binding_sha256` from
  `devices[].device_binding_digest_sha256`; and
- request `uninstall_key_version` from
  `devices[].uninstall_verifier_version`.

Registration opens the personalized ZIP and verifies its hash-bound release
manifest, binding JSON, uninstall verifier, and release-verification JSON
against the server's current unexpired issuance. It does not trust those request
fields by themselves. The access download resolver serves only that exact
personalized registration for the activated device. Confirm the download
response reports package scope exactly `device`; any other scope is a stop
condition for this workflow.

The registration API is
`PUT /api/v1/demo-onboarding/devices/{device_id}/package` with JSON
`{"relative_path":"<devices[].relative_path>","release_id":"<devices[].release_id>","binding_sha256":"<devices[].device_binding_digest_sha256>","uninstall_key_version":<devices[].uninstall_verifier_version>}`.
The checked-in batch builder can perform the authenticated registration when supplied protected
administrator session-cookie and CSRF-token files through
`-AdminApiBaseUri`, `-AdminSessionCookiePath`, and `-AdminCsrfTokenPath`.
Never put either administrator value directly on a command line or in the
registration manifest.

Generating or rotating a device release immediately makes an older linked
package stale; an expired bootstrap release is also rejected at registration
and download. Build and register the current release before asking the client
to download it. After registration, keep a non-secret handoff table:

| Physical PC | Device UUID | Release UUID | Key version | Package filename | SHA-256 | Size |
| --- | --- | --- | --- | --- | --- | --- |
| `demo-client-01` | `<uuid-01>` | `<release-uuid-01>` | `<version>` | `<device-01-package.zip>` | `<sha256>` | `<bytes>` |
| `demo-client-02` | `<uuid-02>` | `<release-uuid-02>` | `<version>` | `<device-02-package.zip>` | `<sha256>` | `<bytes>` |

On each access portal, download only the package whose filename, SHA-256, size,
and device UUID match that row. Copying Device A's archive to Device B is a
negative test, not an installation method: it must be rejected before the
client reaches ready state. Retain that result as evidence of the controlled-LAN
operational binding.

For a personalized MSI, the builder sets Windows Installer `UpgradeCode`
exactly to the uppercase canonical device UUID. During first install, a deferred
custom action invokes the signed service executable to require the packaged
binding manifest's device UUID to equal that `UpgradeCode`, then checks the
inventoried hostname and same-adapter IPv4/MAC tuple. The per-device
`UpgradeCode` separates Windows Installer major-upgrade/removal families; it is
not physical-hardware identity, TPM evidence, or an authorization boundary. A
fully privileged local administrator can spoof the network identifiers, and a
later successful TPM/CSR enrollment does not retroactively strengthen that
install-time check.

A production claim that no other physical device can install or enroll requires
the commissioning RA to verify a non-exportable TPM key and attestation identity
captured during inventory and pin it to the approved device record. Keep
unattested demo-local issuance disabled for that claim.

<a id="ref-demo-45-demo-setup-guide-13-signup-totp-and-exact-package-download-on-every-client-pc"></a>
### 13. Signup, TOTP, and exact-package download on every client PC

On each approved client PC, open:

```text
https://secure-transmission.local:8443/access/
```

Before installation, the same HTTPS listener must expose only the exact
non-administrative dependencies needed for commissioning. This command should
return `status = ready` without a certificate warning:

```powershell
Invoke-RestMethod `
  -Uri 'https://secure-transmission.local:8443/api/v1/health/ready' `
  -Method Get
```

Initial certificate enrollment is available at the exact
`/api/v1/device-certificates/enroll` route and still requires the package's
short-lived bootstrap bearer plus the approved source binding. The exact CRL
route is `/api/v1/device-certificates/crl`. Certificate renewal and revocation
are intentionally absent from public `8443`; the installed client performs
them through the commissioned mTLS broker on `9444`.

Then:

1. Enter the activation code.
2. If this is a new user, create a unique username and display name, use a
   password of at least 15 characters, enroll TOTP, and confirm its current
   six-digit code. If the administrator already created this identity, select
   **I already have an account** after activation and sign in with that exact
   username, password, and current TOTP code. Do not try to create the same
   username again.
3. Select **Download Windows client**.
4. Compare filename, SHA-256, byte size, and device UUID with the
   administrator's handoff row. The server response must identify the package
   scope as exactly `device`; stop for any other scope.

Destroy the activation code after browser signup and the exact download
complete; the package uses its separate short-lived bootstrap authorization.
Do not try to activate the browser a second time.

<a id="ref-demo-45-demo-setup-guide-14-install-and-commission-each-windows-client"></a>
### 14. Install and commission each Windows client

<a id="ref-demo-45-demo-setup-guide-141-normal-device-package-installation"></a>
#### 14.1 Normal device-package installation

On the matching client PC, verify the downloaded ZIP against the administrator
handoff, extract it into a new local folder, and run its supplied helper:

```powershell
$package = (Resolve-Path .\<matching-device-package.zip>).Path
$expectedPackageSha256 = '<sha256-from-administrator-handoff>'
$actualPackageSha256 = (Get-FileHash `
  -LiteralPath $package `
  -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualPackageSha256 -cne $expectedPackageSha256.ToLowerInvariant()) {
  throw 'This is not the package registered for this device.'
}

$extractRoot = Join-Path $env:LOCALAPPDATA `
  'Secure Transmission\DeviceInstall-<device-uuid>'
if (Test-Path -LiteralPath $extractRoot) {
  throw 'Use a new empty extraction folder for this device release.'
}
New-Item -ItemType Directory -Path $extractRoot | Out-Null
Expand-Archive -LiteralPath $package -DestinationPath $extractRoot
$extractedRelease = @(
  Get-ChildItem -LiteralPath $extractRoot -Directory
)
if ($extractedRelease.Count -ne 1) {
  throw 'The device archive did not contain exactly one release directory.'
}
Set-Location $extractedRelease[0].FullName
.\Install-LocalWindowsClient.cmd
```

Approve the UAC prompt. The helper verifies the release manifest and every
artifact digest, verifies the local publisher and application-control state,
installs the MSI, imports only the commissioned public trust, creates the
non-exportable machine key, enrolls the exact device, validates the signed
inventory/WFP state, starts the service, and removes
`metadata\local-bootstrap-authorization.txt` after success. Require its final
message:

```text
Secure Transmission is installed, commissioned, and running.
```

Then run the supplied `Diagnose-LocalWindowsClient.cmd` and retain its redacted
report with the device handoff. Confirm `release-manifest.json` contains this
client's exact `commissioned_device_id` and
`commissioned_device_dns_name`.

Repeat independently on every client. Never use `-SkipMsiInstall` or
`-SkipServiceStart` for a fresh device.

Client PCs do not need the source repository or build SDKs. If the exact device
archive cannot complete this procedure, return to the administrator, generate
and register a fresh package for that device, and retry with a new empty
extraction directory.

<a id="ref-demo-45-demo-setup-guide-15-create-the-exact-application-grant"></a>
### 15. Create the exact application grant

First create only the Stage 1 gateway token, certificates, and per-device
browser helper bundles. This action intentionally does not create or replace an
application or policy:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 -Action prepare-gateway `
  -LanAddress 192.168.50.10
```

After it succeeds, use the normal administrator pages. Open **Applications**
to create or select the protected application, then open **Access rules** to
create its exact allow policy:

1. Enter a display name such as `Finance Demo Application`.
2. Confirm tunnel-visible IP `10.80.0.10`.
3. Confirm TCP port `9443`.
4. Confirm isolated backend IP `10.81.0.10`.
5. Confirm backend port `8444`.
6. Select one or more approved users.
7. Select every approved client device that should receive this application.
8. Save the application and its access rule.

The application PC LAN address is intentionally not entered in the policy
wizard. `10.81.0.10:8444` is the isolated, non-published policy backend; the
split-host overlay connects that exact backend to the application origin.

To add or remove a client later without rebuilding the application, edit the
administrator's exact-device selector on **Access rules**. The
repository also exposes the same audited demo operation for rehearsal from the
VPN PC:

```powershell
# List exact device IDs, grant state, and the current gateway policy epoch.
.\scripts\demo\setup-secure-app-demo.ps1 -Action access-list `
  -LanAddress 192.168.50.10

# Add one more imported device by its external ID.
.\scripts\demo\setup-secure-app-demo.ps1 -Action grant-device `
  -LanAddress 192.168.50.10 `
  -DeviceExternalId lan-aabbccddee02

# Remove only that device again.
.\scripts\demo\setup-secure-app-demo.ps1 -Action revoke-device `
  -LanAddress 192.168.50.10 `
  -DeviceExternalId lan-aabbccddee02
```

Each successful mutation prints a positive `gateway_policy_epoch`. Require the
epoch to advance, wait for gateway materialization, and retest both the changed
device and an unchanged control device. These operations edit the signed
exact-device policy; do not create ad hoc Windows Firewall rules on clients.

<a id="ref-demo-45-demo-setup-guide-151-add-or-fully-edit-firewall-backed-access-policies"></a>
#### 15.1 Add or fully edit firewall-backed access policies

The **Firewall policies** page is the administrator-facing policy editor. A
policy can select exact users or groups, exact device UUIDs or device groups,
source zones, required posture, MFA, priority, session lifetime, allow/deny
effect, and enabled state. The control plane converts allowed live sessions
into exact signed gateway firewall tuples; administrators never type raw WFP or
`nft` commands for ordinary access changes.

For an application in draft, security review, network review, or approved
state:

1. Open **Firewall policies** and select **Create policy**, or open an existing
   policy and select **Edit firewall policy**.
2. Select at least one exact device/device group for an allow rule, an explicit
   source zone, and an explicit required posture. Select the principal mode
   that exactly matches the user selectors.
3. Review the normalized payload, save it, and record the returned policy ID,
   version, and audit event. Then require the gateway's signed policy epoch to
   advance before treating the rule as live.

For a published or suspended application, the same create/edit controls remain
available, but the server will execute the change only through a named,
fresh-MFA administrator session and an independently approved change request
whose implementation window is currently open:

- **New live policy:** create a change request with
  `resource_type=application`, the application UUID as `resource_id`, and
  `proposed_change` containing exactly two top-level members:
  `expected_version` set to the current application version and `create_policy`
  set to the complete normalized **Create policy** body without
  `change_request_id`. After independent approval, paste that UUID into the
  **Approved change request ID** field in **Create policy**. The server rechecks
  the application version after locking it, so a stale approval cannot be used.
- **Edit live policy:** create a change request with `resource_type=policy`,
  the policy UUID as `resource_id`, and `proposed_change` exactly equal to the
  intended PATCH payload, including current `expected_version` but excluding
  only `change_request_id`. After independent approval, paste its UUID into the
  **Approved change request ID** field in **Edit firewall policy**.

The server consumes the approval atomically with the policy write, so a stale,
expired, reused, differently scoped, or payload-mismatched approval is rejected.
After every add or edit, wait for the gateway to fetch the higher signed policy
epoch, apply it, and acknowledge that exact generation before treating the
gateway as ready. Demonstrate one intended allow, one neighboring deny, and the
result after disabling or removing the grant.

Start the gateway and split-host raw TLS relay:

```powershell
$env:DEMO_EXTERNAL_APP_ADDRESS = '192.168.50.20'
$env:DEMO_EXTERNAL_APP_PORT = '8444'

docker compose --env-file .env.demo `
  -f compose.yaml `
  -f compose.build.yaml `
  -f compose.demo-access.yaml `
  -f compose.demo-split-app.yaml `
  --profile local-db `
  up -d --build demo-app demo-gateway
```

The MSI's demo-only WFP policy admits the system browser only to the exact
`192.168.50.10:9443` Stage 1 gateway tuple. The gateway still requires the
matching device certificate, named-user credentials, TOTP, and the exact
administrator grant. No broad browser or LAN rule is added.

The relay has no published host port and no application TLS key. Check the
complete split-host composition:

```powershell
docker compose --env-file .env.demo `
  -f compose.yaml -f compose.build.yaml `
  -f compose.demo-access.yaml -f compose.demo-split-app.yaml `
  --profile local-db ps

docker compose --env-file .env.demo `
  -f compose.yaml -f compose.build.yaml `
  -f compose.demo-access.yaml -f compose.demo-split-app.yaml `
  --profile local-db logs --tail 100 demo-app demo-gateway
```

After a reboot, first start the control plane, ensure Node is running on the
application PC, and rerun the split-host `up` command. Do not run
`setup-secure-app-demo.ps1 -Action start` afterward without the overlay; that
command selects the embedded application definition.

<a id="ref-demo-45-demo-setup-guide-16-sign-in-demonstrate-access-and-sign-out"></a>
### 16. Sign in, demonstrate access, and sign out

<a id="ref-demo-45-demo-setup-guide-161-windows-client-signin-and-catalog"></a>
#### 16.1 Windows client signin and catalog

In the Windows client:

1. Select **Sign in**.
2. The client opens the shared `/access/` portal through a one-time portal
   launch.
3. Enter the user's own username, password, and current TOTP.
4. Open **Applications**.
5. Confirm only the assigned application card appears.
6. Refresh the tab and confirm the same result.

For Stage 1, use the browser procedure below to open the application. The
catalog card's **Open** action is exercised only in the integrated IKE profile
in Section 18 because that action invokes the Windows tunnel service.

<a id="ref-demo-45-demo-setup-guide-162-open-the-protected-application-from-the-physical-client"></a>
#### 16.2 Open the protected application from the physical client

The gateway setup in Section 15 created one integrity-manifested, disposable
browser bundle for each imported device under:

```text
deploy\runtime\tunnel\clients\<device-external-id>\
```

On the VPN PC, confirm you selected the exact client record, then transfer that
entire matching directory to the client PC through the controlled channel. Do
not transfer a PFX or password file by itself and do not mix files from
different setup runs.

Sign in to Windows on the client PC as the same account that will run the
browser. Open an elevated PowerShell under that same account, enter the copied
directory, and run the no-import diagnosis first:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\install-secure-app-client.ps1 `
  -ServerAddress 192.168.50.10 `
  -Port 9443 `
  -DiagnoseOnly `
  -RequirePromptFreeDemoRoot
```

Require `ready_for_browser_demo: true`, both TCP reachability checks `true`, a
verified integrity manifest, and prompt-free root readiness. Then install the
matching disposable browser certificate and open the gateway:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\install-secure-app-client.ps1 `
  -ServerAddress 192.168.50.10 `
  -Port 9443
```

Record the printed device-certificate and demo-root thumbprints for cleanup,
then delete the transferred bundle directory. In a new Edge or Chrome InPrivate
window, open this exact URL if it did not open automatically:

```text
https://192.168.50.10:9443/login
```

Use the VPN PC address for this Stage 1 URL. The certificate is commissioned
with that IP address; do not substitute the catalog DNS name. If the browser
asks for a certificate, select the single Secure Transmission device
certificate belonging to this exact imported device. Enter the assigned user's
own username, password, and current TOTP. The restricted page must show that
user and device and the assigned allow decision.

Select **Sign out from protected application** on the restricted page before
closing the InPrivate window. This invalidates the Stage 1 gateway cookie and
returns to the credential page.

<a id="ref-demo-45-demo-setup-guide-163-automated-allow-and-denial-proof"></a>
#### 16.3 Automated allow and denial proof

For the Stage 1 protected-path proof, use the assigned device/user verification
from the VPN PC after placing temporary credential inputs in an
access-controlled folder:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 -Action verify-direct-denied `
  -LanAddress 192.168.50.10

.\scripts\demo\setup-secure-app-demo.ps1 -Action verify-tunnel-login `
  -LanAddress 192.168.50.10 `
  -DeviceExternalId <device-external-id> `
  -IdentityId <assigned-user-uuid> `
  -LoginUsername <assigned-username> `
  -LoginPasswordFile .\secure-input\assigned-user-password.txt `
  -LoginTotpSecretFile .\secure-input\assigned-user-totp.txt `
  -ExpectedDecision allow
```

Repeat with another user or another device and require `-ExpectedDecision deny`.
Delete temporary credential inputs after rehearsal.

<a id="ref-demo-45-demo-setup-guide-164-windows-client-signout"></a>
#### 16.4 Windows client signout

Select **Sign out** in the Windows client. Verify:

- the application catalog clears;
- the client returns to disconnected protection;
- `/access/?prompt=login` opens;
- the next user must enter their own username, password, and TOTP; and
- the previous user's application assignment is not inherited by the device.

Stage 1 deliberately shows the protected browser-session signout and the
Windows-client signout as two visible controls. Section 18's integrated IKE
profile is the gate for one-action tunnel/session withdrawal and the catalog
card's **Open** action.

<a id="ref-demo-45-demo-setup-guide-165-prepare-user-b-and-another-physical-client-as-denial-subjects"></a>
#### 16.5 Prepare User B and another physical client as denial subjects

Do this during rehearsal, not on stage.

To create **User B on Device A**, create a fresh setup code for the same
approved client on **Computers**. In a new InPrivate access-portal window
on that approved PC, redeem the browser activation, create a different regular
username/password/TOTP, and finish signup. Do not reinstall or recommission the
device package. Leave User B out of the application grant and allow any
remaining activation capability to expire.

Record this non-secret rehearsal map:

| Subject | Record |
| --- | --- |
| User A | username and identity UUID |
| User B | username and identity UUID |
| Device A | hostname, external ID, device UUID, source IP |
| Device B | hostname, external ID, device UUID, source IP |

For a multi-PC setup, make another imported client **Device B** and deliberately
leave it out of this application's exact-device policy. `prepare-gateway`
produces its distinct helper bundle. Run `verify-tunnel-login` with that
different external ID and `-ExpectedDecision deny`; do not grant it. A minimal
three-machine layout contains only one physical client, so a live physical
Device B proof requires one additional Windows endpoint. Never relabel two
certificates from the same device as two physical devices.

For User B, open a fresh InPrivate window through Device A's Stage 1 helper,
sign in with User B's own credentials and TOTP, and require an access-denied
decision. Then sign out of the gateway session. Keep all passwords, TOTP seeds,
and activation codes out of the rehearsal map and retained logs.

<a id="ref-demo-45-demo-setup-guide-17-pqc-grade-presentation-preparation"></a>
### 17. PQC-grade presentation preparation

Every surface contains the **PQC-grade architecture** badge and the accessible
drawer **How PQC-grade protection is delivered**. Generate the packet-path
evidence and complete the independent review on the day of the presentation.

<a id="ref-demo-45-demo-setup-guide-171-run-the-source-verified-packet-path-harness"></a>
#### 17.1 Run the source-verified packet-path harness

Use the current strongSwan/IKEv2 target-host acceptance workflow in documents
39 through 41. Only results from that workflow are valid production or demo
acceptance evidence.

```powershell
$packetArtifact = (Resolve-Path (
  Read-Host 'Paste the current target-host packet-path artifact directory')).Path
$packetContract = (Resolve-Path `
  '.\deploy\kubernetes\commissioning\target-packet-path-acceptance.site.json').Path
$reviewOutputRoot = 'C:\SecureTransmissionEvidenceReview'
New-Item -ItemType Directory -Path $reviewOutputRoot -Force | Out-Null
$guardOutput = Join-Path $reviewOutputRoot `
  'target-packet-path-acceptance-guard.json'
$verificationOutput = Join-Path $reviewOutputRoot `
  'target-packet-path-evidence-bundle-verification.json'

node .\scripts\assurance\run-target-packet-path-acceptance-guard.mjs `
  --contract $packetContract `
  --require-no-sentinels `
  --output $guardOutput
if ($LASTEXITCODE -ne 0) { throw 'Packet-path acceptance guard failed.' }

node .\scripts\assurance\verify-target-packet-path-evidence-bundle.mjs `
  --contract $packetContract `
  --bundle-directory $packetArtifact `
  --output $verificationOutput
if ($LASTEXITCODE -ne 0) { throw 'Packet-path artifact verification failed.' }

Get-FileHash `
  -LiteralPath (Join-Path $packetArtifact 'result.json') `
  -Algorithm SHA256
```

Require the runner and the independent artifact verifier to print `PASS`.
Transfer the complete immutable artifact directory—not only `result.json`—to a
separate reviewer. The reviewer needs a clean repository copy, PowerShell, and
Node.js; Docker is not required to re-derive the retained evidence. If only the
three demo PCs are available, perform this review on the Application PC under
separate reviewer custody before starting its application process.

<a id="ref-demo-45-demo-setup-guide-172-independently-verify-and-sign-the-reviewed-result"></a>
#### 17.2 Independently verify and sign the reviewed result

On the reviewer PC, create the evidence-verifier key pair once. Keep the private
key on that reviewer PC and record the public-key SHA-256 printed by the helper:

```powershell
New-Item -ItemType Directory `
  -Path C:\SecureTransmissionEvidenceReview `
  -Force | Out-Null

node .\scripts\demo\create-demo-pqc-evidence-verifier-keypair.mjs `
  --private-key C:\SecureTransmissionEvidenceReview\verifier-private.pem `
  --public-key C:\SecureTransmissionEvidenceReview\verifier-public.pem
```

For the transferred artifact, rerun the independent verifier, compare the
`result.json` SHA-256 with the preparation record, and then create the 24-hour
hash-bound review envelope:

```powershell
$reviewArtifact = (Resolve-Path (
  Read-Host 'Paste the independently transferred artifact directory')).Path

Get-FileHash `
  -LiteralPath (Join-Path $reviewArtifact 'result.json') `
  -Algorithm SHA256

node .\scripts\assurance\sign-verified-pqc-capability-evidence.mjs `
  --artifact (Join-Path $reviewArtifact 'result.json') `
  --private-key C:\SecureTransmissionEvidenceReview\verifier-private.pem `
  --output C:\SecureTransmissionEvidenceReview\capability-verification.json `
  --verifier-name independent-demo-verifier `
  --verifier-key-id independent-demo-verifier-2026-08
```

Transfer only the reviewed `result.json`, `capability-verification.json`, and
`verifier-public.pem` to the VPN PC. Do not transfer the verifier private key.

<a id="ref-demo-45-demo-setup-guide-173-import-the-exact-reviewed-evidence"></a>
#### 17.3 Import the exact reviewed evidence

On the VPN PC, place the three transferred public/review files in a controlled
`evidence-input` directory. Compare the verifier public-key SHA-256 with the
reviewer's recorded value, then pretrust that exact public key:

```powershell
New-Item -ItemType Directory `
  -Path .\deploy\runtime\trust `
  -Force | Out-Null

Get-FileHash `
  -LiteralPath .\evidence-input\verifier-public.pem `
  -Algorithm SHA256

Copy-Item `
  -LiteralPath .\evidence-input\verifier-public.pem `
  -Destination .\deploy\runtime\trust\pqc-evidence-verifier-public.pem

$artifact = (Resolve-Path .\evidence-input\result.json).Path
$verification = (Resolve-Path `
  .\evidence-input\capability-verification.json).Path
$verifierKey = (Resolve-Path `
  .\deploy\runtime\trust\pqc-evidence-verifier-public.pem).Path

docker compose --env-file .env.demo `
  -f compose.yaml -f compose.build.yaml -f compose.demo-access.yaml `
  --profile local-db run --rm --no-deps `
  -v "${artifact}:/evidence/result.json:ro" `
  -v "${verification}:/evidence/verification.json:ro" `
  -v "${verifierKey}:/evidence/verifier-public.pem:ro" `
  api-a node dist/cli/import-pqc-evidence.js `
  --artifact /evidence/result.json `
  --verification /evidence/verification.json `
  --verifier-public-key /evidence/verifier-public.pem
```

Finally, verify that the imported capability record is fresh:

```powershell
curl.exe --cacert .\deploy\runtime\tls\demo-ca.pem `
  --resolve secure-transmission.local:8443:192.168.50.10 `
  https://secure-transmission.local:8443/api/v1/pqc-evidence/latest
```

The summary must report the complete verified X25519 + ML-KEM-768 negotiation,
AES-256-GCM traffic protection, rekey evidence, and downgrade rejection. The
capability envelope is valid for 24 hours. Treat a stale, forged, incomplete,
hash-mismatched, unknown-exchange, or downgrade-capable result as a hard stop.
The review-envelope key authenticates the independently reviewed artifact; the
UI drawer separately presents the production ML-DSA/HSM signing-provider
contract and offline trust-root lifecycle.

<a id="ref-demo-45-demo-setup-guide-18-optional-integrated-ike-profile"></a>
### 18. Optional integrated IKE profile

The Stage 1 procedure above is the demo-ready multi-PC path. Enable integrated
IKE only when the exact Docker engine hosting strongSwan passes:

```powershell
.\scripts\demo\test-integrated-ike-host.ps1
```

The result must explicitly say that the XFRM interface preflight passed. A
Docker engine that reports `Unknown device type` cannot run this profile. Use a
dedicated Linux host or bridged Linux VM whose kernel exposes XFRM interfaces.

Only after the preflight passes may the VPN server expose:

- UDP `500` for IKEv2;
- UDP `4500` for NAT-T; and
- TCP `9445` for device/session admission.

The live integrated statement additionally requires successful Windows IKE
establishment, device/user admission correlation, exact
`(tunnel IP, 10.80.0.10, TCP, 9443)` firewall materialization, live direct-deny
checks, and withdrawal within five seconds. Static Compose checks are not a
substitute for that rehearsal.

<a id="ref-demo-45-demo-setup-guide-19-full-rehearsal-checklist"></a>
### 19. Full rehearsal checklist

Run this at least once before demo day.

<a id="ref-demo-45-demo-setup-guide-service-health"></a>
#### Service health

```powershell
.\scripts\demo-windows.ps1 status

docker compose --env-file .env.demo `
  -f compose.yaml -f compose.build.yaml `
  -f compose.demo-access.yaml -f compose.demo-split-app.yaml `
  --profile local-db ps
```

Require healthy database, API A/B, web, `demo-app` relay, and `demo-gateway`.

<a id="ref-demo-45-demo-setup-guide-automated-contract"></a>
#### Automated contract

```powershell
Set-Location .\server
npm.cmd run acceptance:lan-mvp
Set-Location ..
```

Retain the JSON emitted beneath `deploy/runtime/tunnel/evidence`.

<a id="ref-demo-45-demo-setup-guide-required-checks-for-every-participating-pc"></a>
#### Required checks for every participating PC

| Test | Expected result |
| --- | --- |
| Selected management device -> VPN TCP 8446 | reachable; dashboard over trusted HTTPS |
| Every other LAN/client device -> VPN TCP 8446 | denied before NGINX |
| Every client -> VPN TCP 8443 | reachable; `/` redirects to `/access/` |
| Every client -> VPN TCP 8443 `/index.html`, `/js/app.js`, and `/api/v1/devices` | `404`; no dashboard/control-plane route |
| Every enrolled client -> VPN TCP 9444 | reachable with its device mTLS identity |
| Every client -> VPN TCP 9443 without device certificate | denied |
| VPN PC -> Application PC TCP 8444 | reachable |
| Every Client PC -> Application PC TCP 8444 | refused/timed out |
| User A + Device A catalog | assigned application only |
| User B on Device A | application absent/denied unless assigned |
| User A on Device B | absent/denied unless both are assigned |
| Device A package on Device B | rejected before ready state |
| Assignment removal | catalog and protected access withdrawn |
| Sign out | catalog cleared and forced credential portal opened |
| PQC evidence endpoint | fresh verified summary |

Do not start the presentation until every row matches.

<a id="ref-demo-45-demo-setup-guide-20-thirty-minute-demo-day-checklist"></a>
### 20. Thirty-minute demo-day checklist

1. Confirm every reserved IP address against the current inventory CSV.
2. Confirm the Windows network profiles are Private.
3. Start Docker Desktop and wait for `docker version` to succeed.
4. Start the VPN control plane and confirm the printed management-device IP is
   the reserved PC intended for this rehearsal. Pass `-ManagementDeviceIp` only
   when deliberately changing it.
5. Start Node on the application PC.
6. Apply the split-host Compose overlay.
7. Verify the application is reachable from the VPN PC and denied from every
   client PC.
8. Confirm all containers are healthy.
9. Confirm the administrator password and TOTP work on port `8446`, and that
   the same credentials cannot reach any administrator route through port
   `8443` from an enrolled client.
10. Confirm the demo user's TOTP works.
11. Confirm every personalized archive is registered only to its matching
    device and every download response reports scope exactly `device`.
12. Verify the PQC evidence freshness window.
13. Close unrelated applications and disable sleep for the presentation period.
14. Keep a second approved test user ready for the denial and logout sequence.

<a id="ref-demo-45-demo-setup-guide-21-suggested-ten-minute-presentation"></a>
### 21. Suggested ten-minute presentation

1. Show the physical roles, all client PCs, and the address/device/package map.
2. Show the application PC listener and its VPN-server-only firewall rule.
3. From two or more client PCs, show direct TCP `8444` denial.
4. Open the administrator portal and the PQC-grade architecture drawer.
5. Import the client CSV and show quarantine.
6. Approve the client and explain the display-once, source-bound activation.
7. On one selected client PC, activate `/access/`, create the user, and confirm
   TOTP.
8. Download, install, and commission that client's personalized archive.
9. In the administrator wizard, grant that user and device the exact
   application.
10. Sign in through the client and show only the assigned card.
11. Open the protected application through the Stage 1 browser certificate,
    enter User A's credentials/TOTP, and show the assigned allow result.
12. Sign out from the protected application and show User B or Device B denied.
13. Show the automated direct-denial and assigned-user/device allow proof.
14. Select **Sign out** in the Windows client, show the cleared catalog, and
    show fresh credentials being required.
15. Finish with the fresh verified PQC capability summary and exact algorithm
    telemetry boundary.

<a id="ref-demo-45-demo-setup-guide-22-shutdown-and-cleanup"></a>
### 22. Shutdown and cleanup

On the VPN PC, stop the split Stage 1 services without deleting PostgreSQL:

```powershell
$env:DEMO_EXTERNAL_APP_ADDRESS = '192.168.50.20'
$env:DEMO_EXTERNAL_APP_PORT = '8444'

docker compose --env-file .env.demo `
  -f compose.yaml -f compose.build.yaml `
  -f compose.demo-access.yaml -f compose.demo-split-app.yaml `
  --profile local-db stop demo-gateway demo-app

.\scripts\demo-windows.ps1 stop
```

On the application PC:

1. Press `Ctrl+C` in the Node window.
2. Remove the exact firewall rule from administrator PowerShell:

   ```powershell
   Remove-NetFirewallRule `
     -Name 'SecureTransmission.Demo.ExternalApplication.8444'
   ```

3. Remove the controlled application folder when its retained evidence is no
   longer needed.

On every client PC, after the demo:

1. If the machine is returning to normal use, complete **Authorized uninstall
   with the administrator's six-digit key** near the top of this guide. Use the
   Start-menu helper or its exact elevated PowerShell command; a direct Windows
   Installed Apps/MSI removal without the device key is intentionally denied.
2. Review and remove only the exact disposable Stage 1 browser leaf and tunnel
   root whose thumbprints were recorded in Section 16:

   ```powershell
   $browserLeaves = @(
     Get-ChildItem Cert:\CurrentUser\My |
       Where-Object {
         $_.Issuer -eq 'CN=Secure Transmission Demo Tunnel CA' -and
         $_.HasPrivateKey
       }
   )
   $tunnelRoots = @(
     Get-ChildItem Cert:\LocalMachine\Root |
       Where-Object {
         $_.Subject -eq 'CN=Secure Transmission Demo Tunnel CA' -and
         $_.Issuer -eq $_.Subject
       }
   )

   $browserLeaves + $tunnelRoots |
     Format-Table Subject,Issuer,Thumbprint,NotAfter -AutoSize

   # Continue only after every displayed thumbprint matches this demo.
   $browserLeaves + $tunnelRoots |
     ForEach-Object { Remove-Item -LiteralPath $_.PSPath }
   ```

3. Determine the exact lab publisher thumbprint from the retained public
   certificate, confirm the subject, then remove that exact certificate from
   both lab stores:

   ```powershell
   $publisher = Get-PfxCertificate `
     -FilePath .\local-dev-code-signing.cer
   $publisher | Select-Object Subject,Thumbprint

   $publisherStores = @(
     'Cert:\LocalMachine\Root',
     'Cert:\LocalMachine\TrustedPublisher'
   )
   foreach ($store in $publisherStores) {
     $certificate = Get-ChildItem -LiteralPath $store |
       Where-Object Thumbprint -eq $publisher.Thumbprint
     if ($certificate) {
       Remove-Item -LiteralPath $certificate.PSPath
     }
   }
   ```

4. Remove the demo web CA from Trusted Root Certification Authorities.
5. Remove the `secure-transmission.local` hosts entry.
6. Flush DNS.

Do not delete PostgreSQL volumes or retained audit/evidence records unless that
separate destructive cleanup is explicitly intended.

<a id="ref-demo-45-demo-setup-guide-23-troubleshooting"></a>
### 23. Troubleshooting

| Symptom | Check |
| --- | --- |
| Portal name does not resolve | Hosts/DNS entry and `ipconfig /flushdns` on the client |
| TCP 8443/9444/9443 fails | VPN server IP, Private profile, Docker health, exact firewall rules, AP isolation |
| Browser reports **Not secure** or a certificate warning | Run the guarded host preparation or import the current public `demo-ca.pem`, verify its thumbprint, then use the exact `https://secure-transmission.local:<port>/` URL; never bypass the warning |
| Enrolled client can still see the dashboard on 8443 | Old web image/container is running; rebuild/restart, then require `/` -> `/access/` and `404` for `/index.html`, `/js/app.js`, and `/api/v1/devices` |
| Administrator dashboard on 8446 is unreachable | Confirm the reserved source equals `MANAGEMENT_DEVICE_IP`, inspect `SecureTransmission.Demo.Admin.8446`, and rerun `demo-windows.ps1 start -ManagementDeviceIp <exact-IP>` from the VPN PC |
| Access sign-in says **A verified device certificate is required** | Creating a user identity does not commission a computer. On a separate approved client PC, install that PC's exact device-bound Windows package, require `Secure Transmission is installed, commissioned, and running.`, then start sign-in from the installed client. Do not install the WFP-enforcing client on the VPN/control-plane PC; its inventory row is deliberately ineligible. |
| Activation is rejected | Verify code expiry and quarantine/approval state. On a source-preserving proxy, the observed client IP must equal the imported IP. On the checked-in Docker Desktop profile, require only the pinned `10.83.0.1` shared-NAT source, exact `10.83.0.10/32` proxy trust, and the LAN-scoped Windows Firewall rule; never add caller headers or broaden either address. |
| Installer reports enrollment or readiness failure | Verify the current CA is trusted, `GET /api/v1/health/ready` succeeds on public `8443`, exact `/api/v1/device-certificates/enroll` and `/crl` locations are present, and renew/revoke remain broker-only on `9444`. Rebuild/restart the web and API containers after configuration changes. |
| Device package is unavailable | On **Computers**, select **Prepare replacement installer**, download its new installer build file, rebuild, register it to that exact device UUID, and retry before the bootstrap authorization expires |
| MSI build cannot find SDK | `.NET 10.0.302` and `JAVA_HOME` pointing to JDK 25 |
| Device installation is rejected | Exact hostname/IP/MAC binding, package UUID/hash, unexpired bootstrap authorization, TPM readiness, and a new empty extraction directory |
| Internet remains blocked after disconnect or service stop | Run the prominent audited break-glass recovery section; require task result `0`, managed filter count `0`, and absence of the exact provider and sublayer GUIDs |
| Uninstall is denied | Use the signed Start-menu helper, obtain the six-digit key for this exact device/key version, and allow the 15-minute lockout to expire after five failed attempts; never put the key on the command line |
| WFP cleanup reports residual objects | Leave Base Filtering Engine and unrelated firewall state intact; preserve the WFP capture, `uninstall-audit.jsonl`, and MSI log for administrator review |
| Relay is unhealthy | Node running on application PC, VPN-to-app TCP 8444 reachable, correct overlay environment variables |
| Gateway returns backend unavailable | App certificate/key pair, app Node window, application firewall source restriction, relay logs |
| Client can reach application PC directly | Stop the demo and remove/restrict broad Node or Any-program inbound allow rules |
| User sees no card | Refresh admin assignment, verify both user and certificate-derived device were selected, reopen Applications |
| Logout appears incomplete | Wait up to five seconds, verify catalog empty, disconnected client state, and forced `/access/?prompt=login` |
| Integrated preflight reports unknown XFRM type | Keep Stage 1 active and move the integrated profile to an XFRM-capable Linux engine |

For lower-level single-host operations and evidence commands, also read
`DEMO.md#ref-demo-44-lan-demo-mvp-operator-runbook` and `DEMO.md#ref-demo-windows-lan-demo`.


<!-- reference-chapter:ref-demo-46-current-demo-end-to-end-guide -->
<a id="ref-demo-46-current-demo-end-to-end-guide"></a>

## Current Demo End-to-End Guide

> Planning or earlier lab reference. Apply the current boundaries at the beginning of this guide.


This guide covers the currently implemented Secure Transmission demonstration
with the VPN/control plane and protected application on one Windows PC and one
or more separate Windows client PCs. It describes the executable demo, not the
production architecture or a production security claim.

<a id="ref-demo-46-current-demo-end-to-end-guide-1-current-topology"></a>
### 1. Current topology

| Role | Current value |
| --- | --- |
| VPN/control-plane and application host | `192.168.0.9/24` |
| Demo LAN | `192.168.0.0/24` |
| Administrator and access portal | `https://secure-transmission.local:8443/` |
| Device mTLS broker | `https://secure-transmission.local:9444/` |
| Stage 1 protected gateway | `https://secure-transmission.local:9443/` |
| Embedded protected application | Docker-only `10.81.0.10:8444` |
| Example client | Reserved address such as `192.168.0.12/24` |

The application is currently the embedded `demo-app` container. Do not use
`compose.demo-split-app.yaml` or set `DEMO_EXTERNAL_APP_ADDRESS` until the
application moves to a separate physical PC.

The end-to-end flow is:

```text
Administrator setup
  -> import physical client inventory
  -> approve client and issue one-use activation
  -> user password/TOTP signup
  -> install and activate Windows client on approved PC
  -> create non-exportable TPM/CNG key and enroll device certificate
  -> assign the user and certificate-derived device to the application
  -> user signs in through the Windows client
  -> broker returns the authorized catalog
  -> protected gateway admits the user/device pair
  -> embedded application responds
```

<a id="ref-demo-46-current-demo-end-to-end-guide-2-prerequisites"></a>
### 2. Prerequisites

On the server PC, require:

- the static or DHCP-reserved address `192.168.0.9`;
- Windows PowerShell, Docker Desktop using Linux containers, Git, and the
  repository;
- local name resolution for `secure-transmission.local`;
- administrator access for firewall and client-installation operations; and
- an authenticator capable of 6-digit, 30-second TOTP codes.

Each client PC requires Windows 11 x64, TPM 2.0 for the intended key path, an
administrator for installation, a unique hostname, and a DHCP reservation.

Confirm the server address:

```powershell
Get-NetIPAddress -AddressFamily IPv4 -IPAddress 192.168.0.9
```

<a id="ref-demo-46-current-demo-end-to-end-guide-3-server-configuration"></a>
### 3. Server configuration

The checked-in local `.env.demo` is ignored by Git and should contain the
current address contract:

```text
HTTPS_BIND_ADDRESS=192.168.0.9
DEMO_TUNNEL_BIND_ADDRESS=192.168.0.9
DEMO_LAN_CIDR=192.168.0.0/24
METRICS_ALLOW_CIDR=192.168.0.0/24
ADMIN_PORTAL_ALLOW_CIDRS=127.0.0.1/32,10.83.0.0/24,192.168.0.0/24
```

Never use `192.168.0.9/24` as `-LanCidr`; that is a host address. The network
CIDR is `192.168.0.0/24`.

For a first setup with Docker repository access:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
npm.cmd --prefix server ci

.\scripts\demo-windows.ps1 setup `
  -LanAddress 192.168.0.9 `
  -LanCidr 192.168.0.0/24
```

If that run already generated and validated the complete PKI and started the
services but stopped before administrator creation, finish the interrupted
bootstrap without regenerating certificates:

```powershell
.\scripts\demo-windows.ps1 setup `
  -LanAddress 192.168.0.9 `
  -LanCidr 192.168.0.0/24 `
  -BootstrapAdmin `
  -ReuseValidatedCertificates
```

The reuse switch is accepted only for this interrupted administrator-bootstrap
case. It verifies required PKI files, certificate lifetime, and the gateway
certificate address before continuing.

<a id="ref-demo-46-current-demo-end-to-end-guide-4-verify-server-health"></a>
### 4. Verify server health

```powershell
.\scripts\demo-windows.ps1 status
```

Require healthy `database`, `api-a`, `api-b`, and `web` services. Verify the
HTTPS readiness endpoint while using the local demo CA:

```powershell
curl.exe --fail --ssl-no-revoke `
  --cacert .\deploy\runtime\tls\demo-ca.pem `
  --resolve secure-transmission.local:8443:192.168.0.9 `
  https://secure-transmission.local:8443/recovery/ready
```

The expected response includes:

```json
{"status":"ready","checks":{"database":"ok","schema":"ok"}}
```

`--ssl-no-revoke` disables only Windows online revocation lookup for this
offline demo CA. It does not disable certificate-chain or hostname validation.

<a id="ref-demo-46-current-demo-end-to-end-guide-5-enroll-the-administrator-authenticator"></a>
### 5. Enroll the administrator authenticator

Every successful `setup` or `start` synchronizes a protected local enrollment
QR with the MFA seed currently stored for `demo.admin`:

```text
deploy/runtime/secrets/demo-admin-mfa-qr.svg
```

Open it locally:

```powershell
Start-Process .\deploy\runtime\secrets\demo-admin-mfa-qr.svg
```

Scan it with the authenticator and use the current 6-digit code with the
`demo.admin` password. The TOTP code is not the device activation code and is
not the 6-digit client uninstall key.

Normal restarts re-export the same active seed and do not invalidate an already
enrolled authenticator. If the launcher reports that the seed was rotated, the
database seed could not be decrypted with the active field-encryption key. In
that recovery case, remove the old authenticator entry and scan the newly
written QR. The recovery also revokes previous administrator sessions.

After a successful administrator login, delete the QR:

```powershell
Remove-Item -LiteralPath `
  .\deploy\runtime\secrets\demo-admin-mfa-qr.svg
Test-Path -LiteralPath `
  .\deploy\runtime\secrets\demo-admin-mfa-qr.svg
```

Require `False`.

The next `setup` or `start` recreates this protected demo-only QR. Production
deployments never use this automatic enrollment-export or recovery path.

<a id="ref-demo-46-current-demo-end-to-end-guide-6-configure-client-name-resolution-and-trust"></a>
### 6. Configure client name resolution and trust

On each controlled client, resolve `secure-transmission.local` to
`192.168.0.9` using the approved LAN DNS service. For a temporary isolated demo
only, an elevated hosts entry may be used:

```text
192.168.0.9 secure-transmission.local
```

Install only the public demo CA from the server:

```text
deploy/runtime/tls/demo-ca.pem
```

Never copy `demo-ca-private.pem`, `tunnel-ca-key.pem`, signing private keys,
database secrets, or `.env.demo` to a client.

Verify from the client:

```powershell
Test-NetConnection 192.168.0.9 -Port 8443
Test-NetConnection 192.168.0.9 -Port 9444
```

<a id="ref-demo-46-current-demo-end-to-end-guide-7-collect-the-physical-client-identity"></a>
### 7. Collect the physical client identity

On the client PC run:

```powershell
$env:COMPUTERNAME

Get-NetIPAddress -AddressFamily IPv4 |
  Where-Object {
    $_.IPAddress -notlike '127.*' -and
    $_.IPAddress -notlike '169.254.*'
  }

Get-NetAdapter |
  Where-Object Status -eq 'Up' |
  Select-Object Name,InterfaceDescription,MacAddress,Status

(Get-CimInstance Win32_BIOS).SerialNumber
```

Record the exact lowercase hostname, reserved IPv4 address, active physical
adapter MAC, and a friendly label. Do not inventory a temporary VPN, Hyper-V,
WSL, Docker, or randomized Wi-Fi adapter.

Example CSV:

```csv
hostname,ipv4_address,mac_address,label
anu-laptop,192.168.0.12,AA-BB-CC-DD-EE-12,Anu laptop
```

<a id="ref-demo-46-current-demo-end-to-end-guide-8-import-and-approve-the-client"></a>
### 8. Import and approve the client

Sign in to the administrator portal and open **Computers**. For one client,
use **Add one computer manually** and enter its Windows computer name, reserved
IPv4 address, active physical-adapter MAC address, and optional label. For many
clients, use **Download computer details app** on each client, review the
displayed details, select **Save CSV**, then select all saved CSV files at once.

1. Review the manual form or preview the selected CSV files.
2. Confirm the hostname, reserved address, and MAC identify one physical PC.
3. Select **Add computer** for manual entry or **Add computers** for import.
4. Confirm the imported record shows posture `unknown` and state
   `quarantined`.
5. Select **Approve and create setup code** for that physical client.
6. Record the display-once activation code and expiry in controlled operator
   custody.
7. Record the separately displayed 6-digit uninstall key, device UUID, and key
   version in the administrator's offline vault.
8. Download the installer build file if building a personalized package.

The activation is bound to the approved device and source IP and expires after
24 hours. Its browser-onboarding and client-commissioning uses are separately
tracked and one-use.

Do not enter certificate serials, validity dates, posture, or internal record
IDs manually. The Computers workflow creates those controlled values.

<a id="ref-demo-46-current-demo-end-to-end-guide-9-user-signup-and-totp-enrollment"></a>
### 9. User signup and TOTP enrollment

On the approved client, open:

```text
https://secure-transmission.local:8443/access/
```

1. Enter the device activation code.
2. Create the named user's username and password.
3. Scan the user's TOTP QR with an authenticator.
4. Enter a current 6-digit code to confirm enrollment.
5. Download only the package shown for this onboarding session.

Do not confuse these values:

| Value | Purpose |
| --- | --- |
| User TOTP | Changes every 30 seconds; used during login |
| Activation code | High-entropy, short-lived, one-use onboarding and commissioning token |
| Uninstall key | Six digits; retained only by the administrator for authorized client removal |

<a id="ref-demo-46-current-demo-end-to-end-guide-10-install-and-commission-the-windows-client"></a>
### 10. Install and commission the Windows client

Use the signed package and installation helper delivered for the workflow.
Approve UAC and enter the same activation code when the generic activation
launcher requests it. Never place the activation code in a command line, file,
screenshot, chat, or log.

The generic first-run process:

1. validates the signed generic package and pinned demo trust;
2. redeems the activation from the approved source IP;
3. obtains the approved device UUID;
4. creates a Local Machine, non-exportable key through Microsoft Platform
   Crypto Provider;
5. submits a public certificate signing request;
6. receives a device certificate bound to that public key and device UUID;
7. verifies the issued certificate chain and public-key match;
8. installs the certificate and writes commissioned configuration atomically;
9. starts the Windows service and fail-closed network controls.

The current demo permits unattested demo issuance. It demonstrates possession
of the local non-exportable TPM/CNG key but is not production remote TPM/AIK
attestation evidence.

<a id="ref-demo-46-current-demo-end-to-end-guide-11-correct-device-enforcement"></a>
### 11. Correct-device enforcement

For a personalized package, installation verifies the package device UUID and
compares the current PC against the manifest's exact hostname, IPv4 address,
and MAC address. Failure codes include:

```text
device_install_hostname_mismatch
device_install_network_identity_mismatch
device_install_package_identity_mismatch
```

For the generic package, correct-device assurance comes from the source-IP-
bound one-use activation, approved device UUID, and locally generated
non-exportable private key. The BIOS serial entered in a controlled record is
metadata; the installer does not use it as the hardware-binding decision.

<a id="ref-demo-46-current-demo-end-to-end-guide-12-register-and-assign-the-protected-application"></a>
### 12. Register and assign the protected application

The current embedded application uses:

```text
Application name:       restricted-app.campus.internal
Policy backend:         10.81.0.10:8444/TCP
Stage 1 gateway:        192.168.0.9:9443/TCP
Required device state:  active
Required posture:       compliant
```

In the administrator portal, create or select the application and create an
allow policy that names the intended user/user group and device/device group.
Require MFA and compliant posture. Avoid broad user or device groups when the
demo is intended to prove exact user-device assignment.

After the policy is saved, refresh **Access rules** and confirm that the
approved user and computer are assigned to the application.

<a id="ref-demo-46-current-demo-end-to-end-guide-13-sign-in-and-open-the-application"></a>
### 13. Sign in and open the application

On the client:

1. Open the installed Secure Transmission client.
2. Sign in with username, password, and the user's current TOTP.
3. Open **Applications**.
4. Confirm only assigned applications appear.
5. Launch `restricted-app.campus.internal` through the protected path.

The client obtains its catalog from the broker on TCP `9444`. The broker derives
the device from the presented machine certificate; it does not trust a device
UUID supplied by the user. The Stage 1 gateway then checks the named user,
certificate-derived device, assignment, posture, certificate state, and MFA-
backed session before forwarding to `10.81.0.10:8444`.

<a id="ref-demo-46-current-demo-end-to-end-guide-14-required-allow-and-deny-checks"></a>
### 14. Required allow and deny checks

Record all of these outcomes:

| Test | Required result |
| --- | --- |
| Approved user + approved device + TOTP | Application allowed |
| No device certificate on TCP `9443` | Denied |
| Approved user on an unassigned device | Denied |
| Unassigned user on approved device | Denied |
| Device changed to quarantined | Denied |
| Device certificate revoked | Denied |
| User signs out | Existing application session terminated or denied on reuse |
| Direct client access to Docker-only `10.81.0.10:8444` | Unreachable |

Do not claim the demo is complete if any denial unexpectedly succeeds.

<a id="ref-demo-46-current-demo-end-to-end-guide-15-revocation-and-signout"></a>
### 15. Revocation and signout

Use client **Sign out** to invalidate the named-user session and broker bridge.
For an administrative denial demonstration, quarantine or revoke the exact
device in the portal and verify that catalog and application requests fail.
Restore it only through an explicit administrator action and repeat the allow
check.

<a id="ref-demo-46-current-demo-end-to-end-guide-16-operations"></a>
### 16. Operations

Status and logs:

```powershell
.\scripts\demo-windows.ps1 status
.\scripts\demo-windows.ps1 logs
```

Stop while preserving the database volume:

```powershell
.\scripts\demo-windows.ps1 stop
```

Start an existing configuration:

```powershell
.\scripts\demo-windows.ps1 start `
  -LanAddress 192.168.0.9 `
  -LanCidr 192.168.0.0/24
```

<a id="ref-demo-46-current-demo-end-to-end-guide-17-troubleshooting"></a>
### 17. Troubleshooting

| Symptom | Check |
| --- | --- |
| Certificate configured for another IP | Preserve the old DHCP reservation or perform the fresh-configuration procedure in document 45 |
| `apk add openssl` reports no package after repository warnings | Restore Docker DNS/proxy access; for an already validated interrupted admin bootstrap use the guarded certificate-reuse command in Section 3 |
| API reports `EACCES` for `device_certificate_ca` | Regenerate/prepare with the current scripts; the demo CA source must be readable by UID `10001` |
| Browser certificate warning | Install only the current public demo CA and use `secure-transmission.local`, never bypass the warning |
| Activation rejected | Check expiry, approved source IP, device state, and whether that activation use was already consumed |
| Client installation binding fails | Compare the actual hostname, reserved IP, physical MAC, and device UUID with the issued record/package |
| TOTP rejected | Check which account QR was enrolled and synchronize server, client, and phone time |
| No application card | Verify user assignment, certificate-derived device assignment, posture, device state, and policy |
| Gateway denies access | Check named-user session, TOTP, device certificate, assignment, certificate state, and gateway logs |

<a id="ref-demo-46-current-demo-end-to-end-guide-18-demo-versus-production-boundary"></a>
### 18. Demo versus production boundary

This demonstration proves the local workflow, certificate-based device
identity, policy decisions, and fail-closed allow/deny behavior on the tested
machines. It does not replace production PKI/HSM custody, remote TPM/AIK
attestation, production identity-provider integration, HA gateways, independent
Windows bypass testing, signed production installers, target packet-path
evidence, or customer acceptance.

Use [DEMO.md#ref-demo-45-demo-setup-guide](#ref-demo-45-demo-setup-guide) for clean-room setup,
certificate replacement, multi-PC expansion, firewall preparation, package
building, and teardown. Use
[DEMO.md#ref-demo-44-lan-demo-mvp-operator-runbook](#ref-demo-44-lan-demo-mvp-operator-runbook) for
the formal presentation and acceptance sequence.


<!-- reference-chapter:ref-demo-47-hexdns-integrated-demo-runbook -->
<a id="ref-demo-47-hexdns-integrated-demo-runbook"></a>

## HexDNS Integrated Demo Runbook

> Detailed reference. Apply the topology, trust and acceptance preconditions stated in this guide.


This runbook joins the current Secure Transmission Windows demo with the
latest HexDNS deployment. It is for a lab demonstration where HexDNS runs on a
teammate laptop and Secure Transmission runs on this PC. It is not a production
Kubernetes/Proxmox commissioning record.

Use this guide together with the current multi-PC workflow in
[DEMO.md#ref-demo-45-demo-setup-guide](#ref-demo-45-demo-setup-guide).

<a id="ref-demo-47-hexdns-integrated-demo-runbook-1-goal"></a>
### 1. Goal

The successful demo proves three things:

1. Client machines use HexDNS as their DNS server.
2. HexDNS resolves Secure Transmission demo names to the Secure Transmission
   server PC.
3. Secure Transmission can optionally poll the HexDNS Manager snapshot endpoint
   and reconcile the HexDNS publication state.

The minimum user-facing demo needs only DNS resolution plus the Secure
Transmission LAN demo. The full integration proof also requires the HexDNS
Manager HTTPS API to be reachable from the Secure Transmission server PC.

<a id="ref-demo-47-hexdns-integrated-demo-runbook-2-topology"></a>
### 2. Topology

Use placeholders first, then replace them with actual addresses from your lab.

| Placeholder | Meaning | Example |
| --- | --- | --- |
| `<ST_PC_IP>` | Secure Transmission server PC address reachable by clients | `192.0.2.121` |
| `<MAIN_LAN_CIDR>` | Main router LAN CIDR containing the Secure Transmission PC | `192.168.1.0/24` |
| `<HEXDNS_IP>` | HexDNS laptop address on the network where it serves DNS | `192.168.50.20` |
| `<OTHER_ROUTER_WAN_IP>` | Other router address on the main router LAN | `192.168.1.50` |
| `<OTHER_LAN_CIDR>` | Other router client LAN, if it is routing/NATing | `192.168.50.0/24` |
| `<MANAGEMENT_DEVICE_IP>` | Exact main-LAN source address allowed to open the ST admin portal | `<ST_PC_IP>` when administering locally, or `<OTHER_ROUTER_WAN_IP>` for an admin behind that router's NAT |
| `<HEXDNS_MANAGER_NAME>` | HexDNS Manager DNS name that is present in its HTTPS certificate SAN | `hexdns-manager.lab.internal` |
| `<HEXDNS_MANAGER_ROUTE_IP>` | Address to which the Manager name routes from the ST PC | `<HEXDNS_IP>` in bridge mode, or `<OTHER_ROUTER_WAN_IP>` with a TCP forward |

Expected physical layout:

```text
Client laptop
  -> main router LAN or other router LAN
  -> HexDNS for DNS answers
  -> Secure Transmission PC on <ST_PC_IP>

HexDNS laptop
  -> connected to the other router
  -> serves DNS on UDP/TCP 53
  -> optionally exposes Manager HTTPS on TCP 8443

Secure Transmission PC
  -> connected to main router
  -> runs the demo portal, broker, protected gateway, and optional IKE gateway
```

Because the other router is connected through its WAN port, it probably creates
a NAT boundary. That matters:

- Clients behind the other router can usually reach `<ST_PC_IP>` on the main
  router LAN.
- Secure Transmission on the main router LAN usually cannot reach a laptop
  behind the other router unless the router is in AP/bridge mode, has a static
  route plus firewall allowance, or forwards the required ports.
- Clients on the main router LAN usually cannot use `<HEXDNS_IP>` behind the
  other router unless the router is bridged/routed or forwards UDP/TCP 53.

Recommended demo topology: put the second router in AP/bridge mode so the
client, HexDNS laptop, and Secure Transmission PC are on one IP subnet. If that
is not possible, connect the client laptop to the other router for DNS and port
forward only the HexDNS Manager port back to the HexDNS laptop if the
reconciliation proof is required.

<a id="ref-demo-47-hexdns-integrated-demo-runbook-3-dns-records-and-snapshot-projection-hexdns-must-serve"></a>
### 3. DNS records and snapshot projection HexDNS must serve

Create these records in HexDNS. Use the Secure Transmission server PC's
reachable LAN IP, not a Docker, WSL, VPN-pool, or private tunnel address.

| Name | Type | Value for Stage 1 demo | Notes |
| --- | --- | --- | --- |
| `secure-transmission.local.` | `A` | `<ST_PC_IP>` | Portal and broker certificate name. Required. |
| `restricted-app.campus.internal.` | `A` | `<ST_PC_IP>` | Stage 1 protected app gateway on TCP `9443`. Required for friendly-name app access. |

If you deliberately run the integrated-IKE path later, the protected DNS view
inside the tunnel may resolve `restricted-app.campus.internal.` to `10.80.0.10`.
Do not use that tunnel VIP for the pre-VPN LAN/browser demo.

Use a short TTL during rehearsals, for example `60` or `300` seconds.

Ordinary zone records are enough for the DNS-resolution part of the demo, but
they do **not** appear in the Secure Transmission reconciliation snapshot. The
snapshot contains retained integration application-record projections. To
prove polling, the HexDNS operator must create or update the application RRset
through:

```text
POST /api/v1/integrations/hexshield/application-records
```

Use the exact request schema from the deployed HexDNS OpenAPI, an idempotency
key, the `hexshield:application_records:write` permission, and the exact zone,
environment, site, application, FQDN, record-type, gateway-cluster,
gateway-value, and TTL scopes. Confirm the returned change exists and the
snapshot's `sourceGeneration` is greater than zero before running the ST poller.

A lab request body for the protected-app record is:

```json
{
  "serviceIdentity": "secure-transmission-demo",
  "applicationId": "secure-transmission-demo-app",
  "applicationGeneration": "1",
  "applicationOwner": "secure-transmission-team",
  "environment": "lab",
  "site": "home-lab",
  "zone": "campus.internal.",
  "fqdn": "restricted-app.campus.internal.",
  "recordType": "A",
  "values": ["<ST_PC_IP>"],
  "gatewayClusterId": "st-demo-gateway",
  "approvedGatewayVIPs": ["<ST_PC_IP>"],
  "ttl": 60,
  "correlationId": "st-hexdns-demo-0001",
  "requestExpiresAt": "<FUTURE_UTC_TIMESTAMP>",
  "approvalContext": {
    "approvalId": "st-hexdns-demo-approval-0001",
    "approvedBy": "demo-network-admin",
    "approvedAt": "<CURRENT_UTC_TIMESTAMP>",
    "reason": "Approved Stage 1 gateway publication"
  }
}
```

Replace every placeholder, use a fresh idempotency key, and keep the writer
credential separate from the snapshot-reader credential.

<a id="ref-demo-47-hexdns-integrated-demo-runbook-4-secure-transmission-server-setup"></a>
### 4. Secure Transmission server setup

On the Secure Transmission PC, open PowerShell in the repository root:

```powershell
cd C:\Users\labuser\OneDrive\Desktop\secureTransmission
```

Pick the real server address and LAN CIDR:

```powershell
$StIp = '<ST_PC_IP>'
$MainLanCidr = '<MAIN_LAN_CIDR>'
$ManagementDeviceIp = '<MANAGEMENT_DEVICE_IP>'
```

Start or set up the current demo:

```powershell
Set-ExecutionPolicy -Scope Process Bypass

.\scripts\demo-windows.ps1 setup `
  -LanAddress $StIp `
  -LanCidr $MainLanCidr `
  -ManagementDeviceIp $ManagementDeviceIp
```

For a retained setup after a restart:

```powershell
.\scripts\demo-windows.ps1 start `
  -LanAddress $StIp `
  -LanCidr $MainLanCidr `
  -ManagementDeviceIp $ManagementDeviceIp
```

The launcher applies the repository firewall policy on every setup/start.
Do not rerun the firewall helper without the same `ManagementDeviceIp`, because
that can replace the intended TCP `8446` administrator scope.

The Stage 1 demo uses:

- TCP `8443` for the user access portal;
- TCP `8446` for the administrator portal, restricted to the selected
  management device;
- TCP `9444` for the device mTLS broker;
- TCP `9443` for the protected application gateway.

Do not expose PostgreSQL `5432`, API `3000`, or broad wildcard firewall rules.

The base launcher starts the control plane and broker. It does not start the
Stage 1 application gateway. After client inventory/onboarding is complete,
prepare its per-device certificate bundles:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 -Action prepare-gateway `
  -LanAddress $StIp
```

Create the exact application and user/device grant through the administrator
portal at `https://secure-transmission.local:8446/`, then start Stage 1:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 -Action start `
  -LanAddress $StIp
```

Transfer and install only the exact per-device Stage 1 browser bundle as
described in
[DEMO.md#ref-demo-45-demo-setup-guide](#ref-demo-45-demo-setup-guide). TCP `9443` is expected to be
available only after this step.

<a id="ref-demo-47-hexdns-integrated-demo-runbook-5-optional-integrated-ikevpn-path"></a>
### 5. Optional integrated-IKE/VPN path

The default demo does not require UDP `500` or `4500`. If you want to show the
actual integrated IKE gateway path, let setup build the required image and run
the host capability gate:

```powershell
.\scripts\demo-windows.ps1 setup `
  -LanAddress $StIp `
  -LanCidr $MainLanCidr `
  -ManagementDeviceIp $ManagementDeviceIp `
  -IntegratedIke
```

If Windows owns UDP `500`/`4500`, use the documented helper only on a dedicated
demo host:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\scripts\demo\configure-local-demo-host.ps1 `
  -LanAddress $StIp `
  -LanCidr $MainLanCidr `
  -ConfigureIntegratedIke `
  -ReleaseWindowsIkePorts
```

If the XFRM preflight fails, keep the Stage 1 app-gateway demo. Do not claim
the integrated VPN path is wired on that host.

<a id="ref-demo-47-hexdns-integrated-demo-runbook-6-hexdns-laptop-checks"></a>
### 6. HexDNS laptop checks

On the HexDNS laptop:

1. Reserve or statically assign `<HEXDNS_IP>`.
2. Allow inbound UDP `53` and TCP `53` from the client subnet.
3. If Secure Transmission will poll snapshots, expose HexDNS Manager HTTPS to
   `<ST_PC_IP>` on the deployed Manager port, normally TCP `8443`.
4. If Manager requires mTLS, prepare a Secure Transmission client certificate,
   client key, CA certificate, and scoped snapshot-reader token.
5. Give the reader token `secure_transmission:snapshot:read` and the exact
   `hexshield:zone`, `hexshield:application`, `hexshield:fqdn`, and
   `hexshield:record-type` scopes. Include exact `hexshield:environment` and
   `hexshield:site` scopes when those values exist on the retained binding.

The HTTPS URL must use `<HEXDNS_MANAGER_NAME>`, and that name must be present in
the Manager certificate SAN. Route that name to `<HEXDNS_MANAGER_ROUTE_IP>`;
do not replace hostname validation with `--insecure`.

If HexDNS is running from its Kubernetes `secure-transmission-integration`
base, verify the teammate has added a reviewed LAN exposure and TLS overlay.
A `ClusterIP` Service alone is not reachable through the home router. Before
polling, require both of these from the ST PC:

```powershell
Resolve-DnsName <HEXDNS_MANAGER_NAME>
Test-NetConnection <HEXDNS_MANAGER_NAME> -Port 8443
```

If the other router stays in WAN/NAT mode and HexDNS is behind it, configure
port forwards on the other router:

| Forward | Required when | Destination |
| --- | --- | --- |
| UDP `53` and TCP `53` | Main-router clients must use HexDNS | `<HEXDNS_IP>:53` |
| TCP `8443` or deployed Manager port | Secure Transmission must poll HexDNS Manager from the main LAN | `<HEXDNS_IP>:8443` |

If only clients connected to the other router use HexDNS, DNS forwarding from
the main LAN is not required.

<a id="ref-demo-47-hexdns-integrated-demo-runbook-7-client-dns-setup"></a>
### 7. Client DNS setup

On the client laptop, set HexDNS as the sole resolver for the demo interface,
or ensure every configured resolver serves the same two records. A merely
"primary" resolver can fall back nondeterministically. Disable browser/system
secure-DNS or DoH for the rehearsal unless it is explicitly pointed at a
governed HexDNS endpoint.

Use the HexDNS address the client can actually reach:

- If the client is on the other router LAN, use `<HEXDNS_IP>`.
- If the client is on the main router LAN and the other router is still NATing,
  use `<OTHER_ROUTER_WAN_IP>` only if UDP/TCP 53 are forwarded to HexDNS.
- If the second router is AP/bridge mode, use `<HEXDNS_IP>`.

Then flush the client resolver cache:

```powershell
Clear-DnsClientCache
```

Verify exact DNS answers:

```powershell
Resolve-DnsName secure-transmission.local `
  -Server <HEXDNS_IP>

Resolve-DnsName restricted-app.campus.internal `
  -Server <HEXDNS_IP>
```

Both names should resolve to `<ST_PC_IP>` for the Stage 1 demo.

If the client is on the main router LAN and must query a forwarded DNS port,
replace `<HEXDNS_IP>` with `<OTHER_ROUTER_WAN_IP>` in the verification command.

<a id="ref-demo-47-hexdns-integrated-demo-runbook-8-client-connectivity-checks"></a>
### 8. Client connectivity checks

From the client laptop:

```powershell
Test-NetConnection secure-transmission.local -Port 8443
Test-NetConnection secure-transmission.local -Port 9444
Test-NetConnection restricted-app.campus.internal -Port 9443
```

Before Stage 1 is started, require `8443` and `9444`. After
`setup-secure-app-demo.ps1 -Action start`, require all three checks, including
`9443`.

If the client is behind the other router's NAT, Secure Transmission may see the
client source as `<OTHER_ROUTER_WAN_IP>` rather than the client's private
`<OTHER_LAN_CIDR>` address. For the cleanest device-bound onboarding demo,
prefer AP/bridge mode or connect the client to the main LAN with working HexDNS
resolution. A single-client NAT demo can work, but record the NAT-visible
address honestly during inventory and do not use it to claim multi-client
source-address isolation.

<a id="ref-demo-47-hexdns-integrated-demo-runbook-9-optional-hexdns-snapshot-polling-proof"></a>
### 9. Optional HexDNS snapshot polling proof

Use this only if the HexDNS Manager HTTPS endpoint is reachable from the Secure
Transmission PC.

First prove the snapshot endpoint manually from the Secure Transmission PC:

```powershell
$HexDnsManager = 'https://<HEXDNS_MANAGER_NAME>:8443'
$SnapshotUrl = "$HexDnsManager/api/v1/integrations/secure-transmission/snapshot?after_generation=0&schema_version=1"

curl.exe --fail --ssl-no-revoke `
  --cacert C:\path\to\hexdns-ca.pem `
  -H "Authorization: Bearer <HEXDNS_SNAPSHOT_READER_TOKEN>" `
  $SnapshotUrl
```

If HexDNS Manager requires mTLS, include the client certificate and key:

```powershell
curl.exe --fail --ssl-no-revoke `
  --cacert C:\path\to\hexdns-ca.pem `
  --cert C:\path\to\secure-transmission-hexdns-client.crt `
  --key C:\path\to\secure-transmission-hexdns-client.key `
  -H "Authorization: Bearer <HEXDNS_SNAPSHOT_READER_TOKEN>" `
  $SnapshotUrl
```

The response must be a raw Secure Transmission snapshot envelope with:

- `source: "hexdns"`;
- `schemaVersion: 1`;
- `payloadDigestSha256` matching the canonical `data` object;
- `signature.algorithm` set to either `Ed25519` or `external`;
- `signature.keyId` in the allow-list configured below.

Signed mode is the preferred proof. Secure Transmission accepts HexDNS's
current signed form where Ed25519 bytes are in `signature.signature` as padded
standard Base64. It also accepts Secure Transmission's original
`signature.value` base64url form. In both cases, verification uses the pinned
PEM public key mounted locally by key ID, not the embedded HexDNS `publicKey`
metadata. The consumer also matches HexDNS's current Go JSON escaping profile
for `<`, `>`, `&`, U+2028, and U+2029 values.

Prepare a local material folder on the Secure Transmission PC:

```powershell
New-Item -ItemType Directory -Force C:\st-hexdns-integration | Out-Null
New-Item -ItemType Directory -Force C:\st-hexdns-integration\signing-public | Out-Null
```

Place these files there:

```text
C:\st-hexdns-integration\token
C:\st-hexdns-integration\ca.pem
C:\st-hexdns-integration\client.crt
C:\st-hexdns-integration\client.key
C:\st-hexdns-integration\signing-public\<HEXDNS_SIGNING_KEY_ID>.pem
```

Read the active key ID from the snapshot response (current HexDNS IDs look like
`ed25519-<16-hex-characters>`) and copy the matching single public-key PEM from
the HexDNS operator. Do not copy the signing private key.

If HexDNS Manager does not require mTLS, omit `client.crt`, `client.key`, and
the two corresponding `INTEGRATION_HEXDNS_CLIENT_*` environment variables in
the commands below.

Before the first signed poll, use the offline ceremony in
[`server/contracts/integrations/README.md`](ARCHITECTURE.md#ref-server-contracts-integrations-readme)
to verify the saved first snapshot with the independently fingerprinted public
key. Copy its printed `bootstrapPayloadDigestSha256` into
`$HexDnsBootstrapDigest`; do not learn the production anchor from the live
endpoint.

For signed mode, run one polling cycle inside the existing API image:

```powershell
$HexDnsManager = 'https://<HEXDNS_MANAGER_NAME>:8443'
$HexDnsKeyId = '<HEXDNS_SIGNING_KEY_ID>'
$HexDnsBootstrapDigest = '<LOWERCASE_SHA256_FROM_OFFLINE_VERIFY_INTEGRATION_SNAPSHOT>'
$Material = 'C:\st-hexdns-integration'

docker compose --env-file .env.demo `
  -f compose.yaml `
  -f compose.demo-access.yaml `
  -f compose.build.yaml `
  --profile local-db `
  run --rm --no-deps `
  --volume "${Material}:/run/hexdns:ro" `
  -e NODE_ENV=development `
  -e INTEGRATION_WORKER_ID=st-hexdns-demo `
  -e INTEGRATION_WORKER_SOURCES=hexdns `
  -e INTEGRATION_HEXDNS_SNAPSHOT_URL="$HexDnsManager/api/v1/integrations/secure-transmission/snapshot" `
  -e INTEGRATION_HEXDNS_BOOTSTRAP_PAYLOAD_DIGEST_SHA256="$HexDnsBootstrapDigest" `
  -e INTEGRATION_HEXDNS_SIGNING_KEY_IDS="$HexDnsKeyId" `
  -e INTEGRATION_HEXDNS_ALGORITHMS=Ed25519 `
  -e INTEGRATION_HEXDNS_REQUIRE_CRYPTOGRAPHIC_SIGNATURE=true `
  -e INTEGRATION_HEXDNS_API_TOKEN_FILE=/run/hexdns/token `
  -e INTEGRATION_HEXDNS_CA_FILE=/run/hexdns/ca.pem `
  -e INTEGRATION_HEXDNS_CLIENT_CERT_FILE=/run/hexdns/client.crt `
  -e INTEGRATION_HEXDNS_CLIENT_KEY_FILE=/run/hexdns/client.key `
  -e INTEGRATION_HEXDNS_SIGNING_PUBLIC_KEY_DIR=/run/hexdns/signing-public `
  api-a node dist/integration-worker.js --once
```

For a non-production demo only, if HexDNS currently returns
`signature.algorithm: "external"` and has no signing key configured, use the
metadata-only fallback. Manually inspect and approve the exact first fixture
data digest; this is a demo anchor, not cryptographic source authentication:

```powershell
$HexDnsManager = 'https://<HEXDNS_MANAGER_NAME>:8443'
$HexDnsBootstrapDigest = '<LOWERCASE_SHA256_OF_MANUALLY_APPROVED_FIRST_DATA_PROJECTION>'
$Material = 'C:\st-hexdns-integration'

docker compose --env-file .env.demo `
  -f compose.yaml `
  -f compose.demo-access.yaml `
  -f compose.build.yaml `
  --profile local-db `
  run --rm --no-deps `
  --volume "${Material}:/run/hexdns:ro" `
  -e NODE_ENV=development `
  -e INTEGRATION_WORKER_ID=st-hexdns-demo `
  -e INTEGRATION_WORKER_SOURCES=hexdns `
  -e INTEGRATION_HEXDNS_SNAPSHOT_URL="$HexDnsManager/api/v1/integrations/secure-transmission/snapshot" `
  -e INTEGRATION_HEXDNS_BOOTSTRAP_PAYLOAD_DIGEST_SHA256="$HexDnsBootstrapDigest" `
  -e INTEGRATION_HEXDNS_SIGNING_KEY_IDS=hexdns-signing-v1 `
  -e INTEGRATION_HEXDNS_ALGORITHMS=external `
  -e INTEGRATION_HEXDNS_REQUIRE_CRYPTOGRAPHIC_SIGNATURE=false `
  -e INTEGRATION_HEXDNS_API_TOKEN_FILE=/run/hexdns/token `
  -e INTEGRATION_HEXDNS_CA_FILE=/run/hexdns/ca.pem `
  api-a node dist/integration-worker.js --once
```

Do not use the fallback in production. Production config requires
cryptographic signatures, pinned keys, HTTPS, scoped tokens, and mTLS/site CA
material.

The one-shot command prints its per-source result and exits nonzero if polling
failed. `outcome: "applied"` means a new generation was stored;
`outcome: "unchanged"` means the already stored generation and digest matched.

Verify source status with an authenticated principal that has
`integrations:read` through the administrator listener:

```text
GET https://secure-transmission.local:8446/api/v1/integrations/sources/hexdns/status
```

The access listener on `8443` intentionally does not expose this admin API.
The status advances only after HexDNS advances `sourceGeneration`; an exact
repeat is idempotent and creates no new outbox row. If HexDNS skipped
generations, Secure Transmission applies the complete snapshot but records the
source as degraded with an integration-generation-gap error for operator review.

<a id="ref-demo-47-hexdns-integrated-demo-runbook-10-demo-script"></a>
### 10. Demo script

Use this order during the live demo:

1. Show the client is using HexDNS as its sole demo-interface DNS resolver.
2. Resolve `secure-transmission.local` and `restricted-app.campus.internal`
   through HexDNS.
3. Open `https://secure-transmission.local:8443/access/`.
4. Complete the client onboarding flow from
   [DEMO.md#ref-demo-45-demo-setup-guide](#ref-demo-45-demo-setup-guide).
5. Prepare the Stage 1 gateway, assign the exact user and device, start it, and
   install that device's disposable browser bundle.
6. From that client, access the protected application on
   `https://restricted-app.campus.internal:9443/`.
7. If Manager polling is enabled, run the one-shot worker and show the HexDNS
   source status advancing.

Keep the claim precise: HexDNS is providing controlled DNS resolution and,
when Manager polling is enabled, signed or metadata-only reconciliation state.
Secure Transmission is enforcing device/user access and the protected app
gateway. Snapshot polling is reconciliation/audit input; the present demo still
creates DNS application-record intent through the HexDNS API/operator and does
not automate record retirement from Secure Transmission. The real production
deployment still needs Kubernetes/Proxmox HA, released signing keys, mTLS
identity, routed DNS VIPs, signed envelope control metadata,
tombstone/removal evidence, and load/failover acceptance.

<a id="ref-demo-47-hexdns-integrated-demo-runbook-11-troubleshooting"></a>
### 11. Troubleshooting

| Symptom | Most likely cause | Fix |
| --- | --- | --- |
| `Resolve-DnsName` times out | Client cannot reach HexDNS UDP/TCP 53 | Put client on the HexDNS router, bridge the router, or forward UDP/TCP 53. |
| DNS resolves to an old IP | Cached answer or wrong HexDNS record | Lower TTL, flush cache, and verify directly with `-Server <HEXDNS_IP>`. |
| `secure-transmission.local:8443` fails | ST firewall not scoped for the visible client source | Rerun `demo-windows.ps1 start` with the real ST address, LAN CIDR, and management address. |
| Admin portal `8446` is denied | Wrong management source was commissioned | Rerun `demo-windows.ps1 start` with the exact NAT-visible `<MANAGEMENT_DEVICE_IP>`. |
| TCP `9443` is closed | Stage 1 was not prepared/started | Run the `prepare-gateway`, grant, and `start` sequence in Section 4. |
| Onboarding fails behind the other router | ST sees the other router WAN IP, not the client IP | Use AP/bridge mode or put the client on the main LAN for device-bound onboarding. |
| ST cannot poll HexDNS Manager | HexDNS laptop is behind other-router NAT | Bridge the router, add a route/firewall allowance, or forward Manager TCP `8443`. |
| Manager name connects but TLS fails | URL name is absent from the Manager certificate SAN | Use the commissioned `<HEXDNS_MANAGER_NAME>` and route that name to the forwarded address. |
| Snapshot poll rejects HTTPS certificate | ST does not trust HexDNS Manager CA | Mount `hexdns-ca.pem` and set `INTEGRATION_HEXDNS_CA_FILE`. |
| Snapshot is empty/generation zero | Records were created only through ordinary zone CRUD or token scopes filtered them | Create the RRset through the integration application-record route and grant the exact reader scopes. |
| Snapshot poll says signature required | HexDNS returned `external` while strict mode is on | Configure HexDNS signing, or use the documented non-production fallback. |
| Snapshot poll says signature invalid | Wrong signing public key or tampered response | Mount `<HEXDNS_SIGNING_KEY_ID>.pem` matching `signature.keyId`; do not rely on embedded `publicKey`. |


<!-- reference-chapter:ref-demo-windows-lan-demo -->
<a id="ref-demo-windows-lan-demo"></a>

## Windows LAN Demo

> Planning or earlier lab reference. Apply the current boundaries at the beginning of this guide.


The current administrator-to-device MVP presentation is documented in
[DEMO.md#ref-demo-44-lan-demo-mvp-operator-runbook](#ref-demo-44-lan-demo-mvp-operator-runbook).
It covers CSV quarantine/approval, source-bound activation, self-signup with
TOTP, generic and personalized client delivery, mTLS catalog/signout, the
PQC-grade architecture evidence workflow, and the integrated-IKE readiness
gates. This document retains the lower-level Windows host and Stage 1 mTLS
operations detail.

For three separate physical PCs, including an application process on its own
host, use
[DEMO.md#ref-demo-45-demo-setup-guide](#ref-demo-45-demo-setup-guide).

This procedure runs the repository's lab topology on one Windows PC and makes
the HTTPS portal available to other PCs on the same trusted LAN. It is a demo
or pilot setup, not the production deployment described in the forward
deployment manual.

For the complete application, device-enrollment, policy, change-control, and
gateway/firewall workflow, use
[DEMO.md#ref-operations-26-end-to-end-windows-lan-access-guide](#ref-operations-26-end-to-end-windows-lan-access-guide).

<a id="ref-demo-windows-lan-demo-1-install-the-container-runtime"></a>
### 1. Install the container runtime

The host needs Docker Desktop using Linux containers and the WSL 2 backend.

1. Open PowerShell **as Administrator**, run `wsl --install`, and restart the
   PC when Windows requests it.
2. Install Docker Desktop for Windows and select the WSL 2 backend.
3. Start Docker Desktop, accept its terms if appropriate for your organization,
   and wait until the Linux container engine reports that it is running.
4. Open a new PowerShell window and verify `docker version` and
   `docker compose version`.

Official references:

- <https://learn.microsoft.com/windows/wsl/install>
- <https://docs.docker.com/desktop/setup/install/windows-install/>

<a id="ref-demo-windows-lan-demo-2-build-and-start-the-demo-host"></a>
### 2. Build and start the demo host

From the repository root in PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\demo-windows.ps1 setup `
  -LanAddress 192.168.0.8 `
  -ManagementDeviceIp 192.168.0.8
```

For an unattended setup, add `-GenerateAdminPassword`. The launcher prints the
generated password once after bootstrap and deletes its temporary password
file.

Use the host's current wired/Wi-Fi IPv4 address instead of `192.168.0.8`. Give
the host a DHCP reservation so that address does not change during the demo.
The launcher will:

- create ignored, demo-only secrets and a 30-day self-signed certificate;
- build the pinned API and NGINX images;
- start PostgreSQL, run migrations, and start two API processes;
- ask for the initial `demo.admin` password;
- save a protected MFA QR SVG for an authenticator app; and
- verify readiness at `https://<host-ip>:8443/`.

The first build downloads several container images and packages. Later starts
do not need to rebuild:

```powershell
.\scripts\demo-windows.ps1 start -LanAddress 192.168.0.8
```

Useful lifecycle commands:

```powershell
.\scripts\demo-windows.ps1 status
.\scripts\demo-windows.ps1 logs
.\scripts\demo-windows.ps1 stop
```

`stop` preserves the PostgreSQL volume. To bootstrap an administrator after a
database-only reset, add `-BootstrapAdmin` to `setup`.

<a id="ref-demo-windows-lan-demo-3-permit-only-the-trusted-lan"></a>
### 3. Permit only the trusted LAN

Make sure the Windows network is marked **Private**. Then run the repository
firewall helper from the demo host. It creates and verifies four stable,
narrowly scoped inbound rules:

- `SecureTransmission.Demo.Admin.8443` (stable legacy rule name) for the LAN
  `/access/` portal; the listener itself contains no administrator routes.
- `SecureTransmission.Demo.Admin.8446` for the administrator portal, restricted
  to the one selected management-device IP.
- `SecureTransmission.Demo.App.9443` for the protected application gateway.
- `SecureTransmission.Demo.Broker.9444` for enrolled-device mTLS control-plane calls.

For the current `192.168.0.0/24` LAN:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\scripts\demo\configure-demo-firewall.ps1 `
  -LanAddress 192.168.0.8 `
  -LanCidr 192.168.0.0/24
```

Do not create manual wildcard rules for this demo. The helper checks that the
effective Private firewall profile blocks inbound traffic by default, that the
selected LAN address is on an active Private-profile interface, that the three
managed rules bind only the commissioned local IP and remote LAN CIDR, and that
broader Docker-applicable rules are not silently exposing the demo.

Do not expose TCP 3000 or PostgreSQL 5432. The API and database remain private
container services. The mTLS broker uses dedicated TCP 9444 so IP-literal demo
clients receive certificate negotiation independently from the browser portal.

<a id="ref-demo-windows-lan-demo-local-windows-ikev2-gateway-ports"></a>
#### Local Windows IKEv2 gateway ports

Stage 1 does not require these ports and remains the default. Before releasing
them or starting any integrated profile, run
`scripts\demo\test-integrated-ike-host.ps1` against the exact Docker engine. Failure
to create its disposable XFRM interface—including `Error: Unknown device
type`—is the `CONFIG_XFRM_INTERFACE` hard gate: keep the integrated profile
off and follow the readiness boundary in the primary operator runbook. A
passing capability preflight alone is not physical Windows/Linux packet-path
acceptance.

The Windows-native `IKEEXT` service normally owns wildcard UDP 500 and 4500.
Docker strongSwan cannot publish an IKEv2 gateway on those ports while that
service is running. On a dedicated local-validation host only, use the combined
helper from a normal PowerShell window and approve its single UAC prompt:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\scripts\demo\configure-local-demo-host.ps1 `
  -LanAddress 192.168.0.8 `
  -LanCidr 192.168.0.0/24 `
  -ConfigureIntegratedIke `
  -ReleaseWindowsIkePorts
```

The explicit switch stops `IKEEXT` for the current boot without changing its
Automatic startup setting. With `-ConfigureIntegratedIke`, the helper creates
and verifies seven Private-profile rules: TCP 8443, TCP 9443, TCP 9444, TCP
8446, UDP 500, UDP 4500, and TCP 9445. TCP 8446 is limited to the selected
management-device IP; the other ports are limited to the LAN CIDR and exact
server address. Without `-ConfigureIntegratedIke`, normal Stage 1 preparation
creates only the first four rules and does not open the IKE/admission ports or
stop `IKEEXT`; it also removes those three managed rules if an earlier
integrated-IKE run left them behind. Windows-native IPsec/VPN on that server PC is unavailable until
`IKEEXT` is restarted or the PC reboots. Restore it manually with:

```powershell
Start-Service IKEEXT
```

Do not use this Windows-host workaround for production. A production strongSwan
gateway requires a dedicated Linux host or VM and a stable, reserved IP address.
Keep a DHCP reservation even for local validation; regenerate the gateway and
client package whenever the server address changes.

After the demo, remove the managed firewall rules from an elevated PowerShell
window. The last three exist only when the integrated-IKE helper was used:

```powershell
Remove-NetFirewallRule -Name "SecureTransmission.Demo.Admin.8443"
Remove-NetFirewallRule -Name "SecureTransmission.Demo.App.9443"
Remove-NetFirewallRule -Name "SecureTransmission.Demo.Broker.9444"
Remove-NetFirewallRule -Name "SecureTransmission.Demo.Admin.8446"
Remove-NetFirewallRule -Name "SecureTransmission.Local.IKE.500" `
  -ErrorAction SilentlyContinue
Remove-NetFirewallRule -Name "SecureTransmission.Local.NATT.4500" `
  -ErrorAction SilentlyContinue
Remove-NetFirewallRule -Name "SecureTransmission.Local.Admission.9445" `
  -ErrorAction SilentlyContinue
```

<a id="ref-demo-windows-lan-demo-4-connect-the-other-pcs"></a>
### 4. Connect the other PCs

Each client PC must be on the same LAN and should first verify connectivity:

```powershell
Test-NetConnection 192.168.0.8 -Port 8443
Test-NetConnection 192.168.0.8 -Port 9443
Test-NetConnection 192.168.0.8 -Port 9444
```

Approved devices begin at `https://192.168.0.8:8443/access/`; administrators
use `https://192.168.0.8:8443/`. TCP 9444 is an API-only mTLS boundary and is
not a browser landing page. Predeploy the demo CA through
GPO/MDM, or copy `deploy\runtime\tls\demo-ca.pem` to the client and, from an
elevated prompt, trust it for the duration of the demo:

```powershell
certutil -addstore -f Root .\demo-ca.pem
```

Do not bypass the browser warning or ask an ordinary user to approve an
unknown root. Only install that certificate on controlled demo PCs. Remove it
from the Trusted Root Certification Authorities store after the demo. A
production or customer-facing pilot should use an internal-CA certificate.

Sign in as `demo.admin` with the password chosen during setup and the current
six-digit code from the enrolled authenticator.

If the port test fails, check the host IP, Docker Desktop status, Windows
firewall profile, and whether the Wi-Fi access point has client/AP isolation
enabled.

Before installing a copied client bundle, run the no-import diagnosis. From the
administrator host you can check either the generated device bundle or a copied
folder:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 diagnose-client-bundle `
  -DeviceExternalId demo-client-01

.\scripts\demo\setup-secure-app-demo.ps1 diagnose-client-bundle `
  -ClientBundlePath C:\Temp\demo-client-01
```

The result must show `required_evidence_present: true`,
`required_demo_tcp_reachability_present: true`, and
`ready_for_browser_demo: true`. If the evidence field is false, copy the
complete per-device directory again; if the TCP reachability field is false,
rerun `configure-demo-firewall.ps1` on the administrator host and confirm the
demo gateway is running. Do not type a guessed PFX password.
The diagnosis also prints the correct HTTPS URLs to use if a browser shows
`400 Bad Request`.

<a id="ref-demo-windows-lan-demo-5-create-demo-users-with-mfa"></a>
### 5. Create demo users with MFA

From the administrator portal, open **Identities** and choose **Add identity
mapping**. For a local demo user, set **Kind** to `user`, enter a password of at
least 15 characters, and keep **Generate a one-time Google Authenticator QR
code** selected. After save, the portal shows the one-time QR code and a manual
`otpauth://` URI fallback. Scan it immediately with Google Authenticator or an
equivalent TOTP app; the enrollment material is returned once and should not be
stored in chat, tickets, or screenshots.

Use that username, password, and current six-digit MFA code when testing user
scope. Production deployments should delegate password changes, recovery, and
MFA lifecycle to the commissioned on-prem IdP.

To change a local demo user's password later, open **Identities**, view the
identity, and use **Local test password**. Enter and confirm a new password of
at least 15 characters. The reset is audited and revokes that user's active
sessions so the next sign-in must use the new password plus MFA.

<a id="ref-demo-windows-lan-demo-6-give-or-remove-access-for-a-device"></a>
### 6. Give or remove access for a device

After `scripts\demo\setup-secure-app-demo.ps1 setup` has created the restricted demo
application and per-device bundles, the administrator can prove exact device
access control without editing policy JSON manually.

List the registered demo devices and whether each one is currently allowed:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 access-list
```

The output also includes `user_scope`, so you can see whether the device is
usable by any active authenticated user on that PC or only by selected
identities.

Grant one device access to `restricted-app.campus.internal`:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 grant-device `
  -DeviceId 22222222-2222-4222-8222-222222222222
```

You may use `-DeviceExternalId <device-external-id>` instead of `-DeviceId`
for `grant-device`, `revoke-device`, `check-access`, `verify-tunnel`, and
`prove-access-toggle`; the helper resolves it through
`deploy\runtime\tunnel\devices.tsv`.

Check the current gateway-style policy decision for that device:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 check-access `
  -DeviceId 22222222-2222-4222-8222-222222222222
```

To prove a selected-user restriction, check the same device as a different demo
username:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 check-access `
  -DeviceExternalId demo-client-01 `
  -IdentityUsername finance.user
```

Allow any active authenticated demo user to use that allowed device:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 allow-any-user-on-device
```

Restrict the allowed device back to one exact identity:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 restrict-to-identity `
  -IdentityId 33333333-3333-4333-8333-333333333333
```

You can also show this from the administration portal: open **Policies** and
use **Application access check**. Click **List demo devices**, then click **Use
device** beside the target PC to populate the device UUID, registered
certificate serial, and posture automatically. Enter the identity UUID,
`restricted-app.campus.internal`, source zone `demo-tunnel`, and leave MFA
satisfied checked. The portal calls the same audited policy-decision endpoint
as the gateway and displays allow/deny, reason, policy id, the observed gateway
policy epoch, and any disclosed backend pool. In the same panel, use **Grant
this device**, **Revoke this device**, **Allow any user on device**, **Restrict
to identity**, and **List demo devices** to update the exact demo allowlist from
the administrator browser session. **Allow any user on device** changes the
policy to `ANY_AUTHENTICATED_ON_DEVICE`; **Restrict to identity** changes it to
`SELECTED_IDENTITIES` for the entered identity UUID. These buttons call the
demo-only `/api/v1/demo/device-access` route, which requires
`DEMO_BOOTSTRAP_ENABLED=true`, an administrator session, and MFA. After a grant,
revoke, or user-scope change, note the displayed **Gateway policy epoch**; it
is the control-plane freshness signal that makes gateways re-fetch instead of
using a stale allowlist.

The disposable demo application is still private to the isolated
`demo-tunnel` Docker network. The bootstrap registers protected VIP
`10.80.0.10` and backend `10.81.0.10:8444`; Compose pins the `demo-app`
container to `10.81.0.10` so the policy-decision path uses the same
literal-IP backend shape required for production publication instead of a
Docker service-name shortcut.

First prove a direct request without an enrolled device certificate fails
closed before application access:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 verify-direct-denied
```

Then prove the encrypted mTLS gateway path from the admin/demo host using that
device's client bundle:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 verify-tunnel `
  -DeviceId 22222222-2222-4222-8222-222222222222 `
  -ExpectedDecision allow `
  -ExpectedGatewayPolicyEpoch <gateway_policy_epoch-from-grant-or-check-output>
```

The command prints JSON evidence including `tls_protocol`, `cipher`,
`decision`, `policy_id`, `gateway_policy_epoch`, `backend_tls_protocol`, and
`backend_cipher`. For an allowed device, both TLS protocol fields must be
`TLSv1.3`, and `gateway_policy_epoch` must be present. When
`-ExpectedGatewayPolicyEpoch` is supplied, the verifier fails unless the tunnel
response reports that exact epoch.

Revoke that exact device from the application allowlist:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 revoke-device `
  -DeviceId 22222222-2222-4222-8222-222222222222
```

Each command runs through the audited demo-only policy updater inside the API
container. It is enabled only when `DEMO_BOOTSTRAP_ENABLED=true`, updates the
policy's exact `allowed_device_ids` list or the policy user scope, and refuses
ambiguous policies that also allow a device group or user group. The JSON output
includes `gateway_policy_epoch`; it should advance after a real grant, revoke,
or user-scope change. If a device is removed from this exact allowlist,
`check-access` should return a deny reason such as `no_matching_allow_policy`;
that device should no longer receive application access through the demo gateway
even if the user can still authenticate.

After revoke, the same transport proof should fail closed at HTTP policy level:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 verify-tunnel `
  -DeviceId 22222222-2222-4222-8222-222222222222 `
  -ExpectedDecision deny `
  -ExpectedGatewayPolicyEpoch <gateway_policy_epoch-from-revoke-or-check-output>
```

For a presentation, you can run the whole exact-device proof as one command.
It first proves direct no-certificate access fails closed, grants the device,
verifies the encrypted allow path at the grant epoch, revokes the same device,
verifies the encrypted deny path at the revoke epoch, and leaves the device
revoked:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 prove-access-toggle `
  -DeviceId 22222222-2222-4222-8222-222222222222
```

Or use the copied client bundle directory name:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 prove-access-toggle `
  -DeviceExternalId demo-client-01
```

To prove every generated client bundle matches the current policy, run:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 verify-all-bundles
```

The helper first proves no-certificate direct access fails closed, then checks
each `devices.tsv` record against the policy API and verifies the matching
client bundle over the encrypted tunnel with the expected allow or deny result.

To prove administrator user-scope control on the same approved PC, provide the
selected identity id plus two active usernames. The command grants the device,
allows any authenticated user on it, verifies the other user is allowed,
restricts the device back to the selected identity, verifies that selected user
is allowed, and verifies the other user is denied:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 prove-user-scope-toggle `
  -DeviceExternalId demo-client-01 `
  -IdentityId 33333333-3333-4333-8333-333333333333 `
  -IdentityUsername demo.admin `
  -OtherIdentityUsername finance.user
```

<a id="ref-demo-windows-lan-demo-7-automated-two-usertwo-device-mvp-acceptance"></a>
### 7. Automated two-user/two-device MVP acceptance

Run the deterministic acceptance contract from the repository root:

```powershell
node .\scripts\demo\run-lan-mvp-acceptance.mjs --mode contract
```

The equivalent package command is:

```powershell
Set-Location .\server
npm run acceptance:lan-mvp
Set-Location ..
```

This CI-safe command exercises the real application-catalog, policy, device
certificate, and signout routes with two named users and two distinct device
contexts. It verifies that User A on Device A sees exactly the assigned
application, User B on Device A cannot obtain its card or access binding, and
Device B remains denied before assignment, becomes allowed only after its
exact device id is assigned, and is denied again after removal. It also runs
the gateway-agent revocation, signed revoke-to-firewall handoff, and firewall
exact-tuple/conntrack removal component gates against the five-second threshold and checks that the local
Compose topology keeps the backend internal, blocks the client catalog on the
public listener, and leaves strongSwan forwarding default-deny.

Evidence is written to
`deploy\runtime\tunnel\evidence\lan-mvp-contract-<UTC timestamp>.json`. The
result labels itself `mode=contract`, sets every live packet-path claim to
`false`, and records the current IKE integration boundary. It is deterministic
offline evidence, not a substitute for two physical-device packet evidence.

The live-capable mode uses an explicit input document. Copy
[`scripts/demo/lan-mvp-live-input.example.json`](../scripts/demo/lan-mvp-live-input.example.json)
to a protected workspace path and replace every `.invalid` fixture URL, device
bundle path, session file, action request, and exact tuple with the dedicated
acceptance fixtures for that run. Relative paths are resolved from the copied
input file's directory and must stay inside the repository workspace. Store bearer tokens, cookies, CSRF values,
and PFX passwords in one-line files; the runner rejects those secrets when
placed in inline headers and does not include them in evidence.

The live input must provide:

- two different enrolled device certificates;
- separate device-bound sessions for User A/Device A, User B/Device A, and
  User A/Device B;
- catalog and protected-application probes for the initial access matrix;
- a complete Device B grant/remove cycle;
- isolated, initially allowed fixtures for user disablement, device
  quarantine, certificate revocation, and signout;
- a read-only observer that reports the exact active firewall tuples as a
  `tuples` array;
- direct LAN and isolated-backend probes that accept only explicit HTTP denial
  or allowlisted connection rejection.

Each state-change scenario first proves application access and the exact tuple
are present, performs its mutation, and then polls for both access denial and
tuple absence. A scenario fails if either condition is not observed within
5,000 milliseconds. Signout additionally requires
`signed_out=true`, the forced `/access/?prompt=login` portal URI, denial of the
old session, and removal of its tuple.

The checked-in example deliberately declares
`ike_exact_tuple_enforcement=unwired`. Live mode rejects that state before any
mutation. Only after the gateway agent, firewall reconciler, VICI admission
path, and tuple observer are connected should the commissioned test input set
that field to `wired` and run:

```powershell
node .\scripts\demo\run-lan-mvp-acceptance.mjs `
  --mode live `
  --config .\deploy\runtime\tunnel\acceptance\lan-mvp-live.json `
  --confirm-state-changes
```

The current local overlay therefore uses the contract command plus the Stage
1 mTLS browser proof. Its fail-closed IKE application forwarding must not be
reported as an integrated live tuple-enforcement pass.

<a id="ref-demo-windows-lan-demo-8-suggested-demonstration-flow"></a>
### 8. Suggested demonstration flow

1. Show readiness and the two healthy API replicas with the `status` action.
2. Sign in from a second PC to prove LAN-only HTTPS access and MFA.
3. Register a sample application, create or select demo identities with MFA,
   and register a device.
4. Run `access-list`, grant one device, run `check-access`, optionally show the
   same result in the portal's **Policies → Application access check**, run
   `verify-direct-denied`, then run `verify-tunnel -ExpectedDecision allow`,
   and show the application opens only from that device.
5. Run `prove-user-scope-toggle` if you want to show that the administrator can
   allow any active user on the approved PC, then restrict the same PC back to
   one selected identity.
6. Run `verify-all-bundles` if you want to prove every generated client bundle
   is allowed or denied exactly as the current policy says.
   For a single non-access-mutating evidence collection, run:

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass `
     -File .\scripts\demo\run-secure-app-demo-acceptance.ps1 `
     -LanAddress 192.168.0.8
   ```

   The command refreshes demo images, applies pending demo migrations, waits
   for healthy demo containers, captures status/access-list, proves
   no-certificate direct denial, and verifies every generated client bundle
   against current policy. Evidence is retained under
   `deploy\runtime\tunnel\evidence\demo-acceptance-<UTC timestamp>\`.
   Then generate and verify the local proof pack:

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass `
     -File .\scripts\assurance\run-local-proof-pack.ps1 `
     -UseDockerHelm
   ```

   The proof pack runs the route-level server gateway-policy materialization
   gate, 300-session gateway revocation-latency gate, 300-session firewall
   tuple-removal and conntrack-cleanup gate, 300-session signed
   revoke-to-firewall policy handoff gate, firewall production-config guard,
   gateway production-config guard, writes the handoff manifest, verifies all
   referenced hashes and machine-readable claims, and writes
   `summary.json` under
   `deploy\runtime\tunnel\evidence\local-proof-pack-<UTC timestamp>\`. The
   manifest itself is retained under
   `deploy\runtime\tunnel\evidence\demo-evidence-manifest-<UTC timestamp>\`.
7. Run `revoke-device`, run `check-access` again for the same device, optionally
   repeat the portal check, and show `verify-tunnel -ExpectedDecision deny`
   while authentication still works.
   For a shorter exact-device presentation path, replace steps 4 and 7 with
   `prove-access-toggle -DeviceId <device-id>`.
   You can perform the same exact-device grant/revoke from the portal with
   **Policies → Application access check → Grant this device** and **Revoke this
   device**.
8. Quarantine/reactivate a device if you want to show security-state denial
   separately from app-specific policy access.
9. Show the append-only audit trail and export a deterministic artifact.
10. Stop the stack and explain that the demo volume persists across restarts.


<!-- reference-chapter:ref-operations-26-end-to-end-windows-lan-access-guide -->
<a id="ref-operations-26-end-to-end-windows-lan-access-guide"></a>

## End-to-End Windows LAN Access Guide

> Planning or earlier lab reference. Apply the current boundaries at the beginning of this guide.


<a id="ref-operations-26-end-to-end-windows-lan-access-guide-1-purpose-and-scope"></a>
### 1. Purpose And Scope

This guide builds a Secure Transmission lab on one Windows PC, exposes the
management portal to trusted PCs on the same LAN, inventories devices, onboards
an application, creates default-deny access policy, and explains how to connect
the policy to a real gateway or firewall.

There are three distinct completion levels:

1. **Control-plane demo:** the portal, registry, policy decisions, audit trail,
   and signed artifacts work end to end.
2. **Disposable application demo:** the included mTLS application gateway
   enforces the current device policy for its isolated backend.
3. **Enforced pilot:** the included gateway/firewall/client components are
   integrated with commissioned VPN/XFRM, DNS, CA, IdP, routing, and physical
   no-bypass controls and pass the target-host acceptance suite.

This repository contains the component foundations and isolated packet-path
evidence, but it does not yet ship a commissioned, integrated production data
plane. Do not claim device-wide traffic enforcement until the gateway,
firewall, Windows-client, and no-bypass tests in section 14 pass.

<a id="ref-operations-26-end-to-end-windows-lan-access-guide-2-target-flow"></a>
### 2. Target Flow

```text
Approved user + enrolled device
  -> VPN/ZTNA or authenticated access gateway
  -> POST /api/v1/policy/decide
  -> allow only when every user, device, certificate, posture, zone, MFA,
     application, and policy condition matches
  -> application reverse proxy/VIP
  -> backend application

Unregistered, quarantined, revoked, mismatched, or direct-IP client
  -> deny
```

The management portal is separate from the application data path:

```text
Administrator browser -> HTTPS 8443 -> NGINX -> two API replicas -> PostgreSQL
```

Only NGINX HTTPS is published on the Windows host. API port 3000 and PostgreSQL
port 5432 remain private container ports.

<a id="ref-operations-26-end-to-end-windows-lan-access-guide-3-information-to-collect-first"></a>
### 3. Information To Collect First

Record these values before onboarding a real application:

| Input | Example |
| --- | --- |
| Demo host IPv4 | `192.168.0.8` |
| Trusted LAN CIDR | `192.168.0.0/24` |
| Application name | `Finance ERP` |
| Application FQDN | `finance-erp.campus.internal` |
| Gateway/proxy VIP | `192.168.0.20` |
| Backend host and port | `192.168.10.25:443` |
| Backend protocol | `https` |
| Business and technical owners | Named people or teams |
| Allowed user groups | `Finance-Users` |
| Allowed device groups | `Finance-Managed-Laptops` |
| Source zone | `CORPORATE-LAN` |
| Required posture | `compliant` |
| MFA requirement | `true` |
| Internal CA/profile | `Campus-Device-2026` |
| External change ID | Approved ticket/change number |

Give the demo host a DHCP reservation. A changed host IP invalidates its demo
certificate and client URL.

<a id="ref-operations-26-end-to-end-windows-lan-access-guide-4-prepare-the-windows-host"></a>
### 4. Prepare The Windows Host

<a id="ref-operations-26-end-to-end-windows-lan-access-guide-41-install-wsl-2"></a>
#### 4.1 Install WSL 2

Open PowerShell as Administrator:

```powershell
wsl --install
```

Restart Windows and verify:

```powershell
wsl --status
wsl --version
```

The default version must be 2. Microsoft installation reference:
<https://learn.microsoft.com/windows/wsl/install>.

<a id="ref-operations-26-end-to-end-windows-lan-access-guide-42-install-docker-desktop"></a>
#### 4.2 Install Docker Desktop

Install Docker Desktop for Windows with the WSL 2 Linux-container backend:
<https://docs.docker.com/desktop/setup/install/windows-install/>.

Start Docker Desktop, review its license for the intended use, and verify:

```powershell
docker version
docker compose version
docker info --format "Server={{.ServerVersion}} OS={{.OSType}}"
```

The reported server OS must be `linux`.

<a id="ref-operations-26-end-to-end-windows-lan-access-guide-43-verify-the-source"></a>
#### 4.3 Verify The Source

From the repository root:

```powershell
npm.cmd --prefix server ci --no-audit --no-fund
npm.cmd --prefix server run typecheck
npm.cmd --prefix server test
npm.cmd --prefix server run build
npm.cmd --prefix web test
```

Do not replace `npm ci` with an unreviewed dependency update.

<a id="ref-operations-26-end-to-end-windows-lan-access-guide-5-start-the-demo-control-plane"></a>
### 5. Start The Demo Control Plane

Open PowerShell in the repository root:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\demo-windows.ps1 setup -LanAddress 192.168.0.8
```

Use the host's actual IPv4 address. Choose an administrator password of at
least 15 characters, open the generated
`deploy/runtime/secrets/demo-admin-mfa-qr.svg` file locally, and immediately
scan it into an authenticator. Delete the QR file after enrollment. For an
unattended disposable demo only:

```powershell
.\scripts\demo-windows.ps1 setup `
  -LanAddress 192.168.0.8 `
  -GenerateAdminPassword
```

The launcher creates ignored demo secrets, a 30-day demo CA/server
certificate, PostgreSQL, two API replicas, and NGINX. It then runs migrations,
bootstraps `demo.admin`, registers the commissioned host as a quarantined
inventory record, and checks readiness. A later `start` reuses that
certificate and does not renew it. If the pinned-CA readiness check fails
because the certificate is expired or no longer matches the commissioned
address, retire its client trust and perform a reviewed clean
recommissioning; never add `-k` as a workaround.

Never commit `.env.demo`, `deploy/runtime/*`, an administrator password, a
TOTP QR/URI/secret, service tokens, or private keys.

Verify the stack:

```powershell
.\scripts\demo-windows.ps1 status
curl.exe --cacert .\deploy\runtime\tls\demo-ca.pem --ssl-no-revoke `
  https://192.168.0.8:8443/api/v1/health/ready
```

Expected readiness:

```json
{"status":"ready","checks":{"database":"ok","schema":"ok"}}
```

<a id="ref-operations-26-end-to-end-windows-lan-access-guide-6-permit-trusted-lan-management-access"></a>
### 6. Permit Trusted LAN Management Access

Only do this on a trusted LAN. In an elevated PowerShell, inspect the actual
interface alias or index and set that interface to Private:

```powershell
Get-NetConnectionProfile
Set-NetConnectionProfile `
  -InterfaceIndex <actual-interface-index> `
  -NetworkCategory Private
```

From the repository root, run the idempotent helper. It requests UAC elevation
and replaces both demo rules so only the local subnet can reach the exact
commissioned HTTPS listeners:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\scripts\demo\configure-demo-firewall.ps1 `
  -LanAddress 192.168.0.8 `
  -LanCidr 192.168.0.0/24
```

Do not add inbound rules for 3000 or 5432.

From each client PC:

```powershell
Test-NetConnection 192.168.0.8 -Port 8443
Test-NetConnection 192.168.0.8 -Port 9443
```

The copied-bundle diagnosis should later report
`ready_for_browser_demo: true`; that means the bundle is complete and both LAN
demo listeners are reachable from the client PC.

Open `https://192.168.0.8:8443/`. For a controlled demo client, predeploy
`deploy\runtime\tls\demo-ca.pem` through GPO/MDM, or copy it to that PC and
trust it from an elevated PowerShell:

```powershell
certutil -addstore -f Root .\demo-ca.pem
```

Do not ask an ordinary user to approve an unknown root. Remove the demo CA
after the demonstration. Production clients must trust the commissioned
internal CA, not this generated CA.

<a id="ref-operations-26-end-to-end-windows-lan-access-guide-7-establish-administrative-separation-of-duties"></a>
### 7. Establish Administrative Separation Of Duties

The bootstrap account is sufficient for initial setup, but publication and
live changes require an independent approver. Use at least two named people:

- **Requester/operator:** prepares records and submits changes.
- **Approver:** has `changes:approve` and is not the requester.

In the portal, open **Identities** and create named identity mappings. Assign
only the roles required by the person:

- `app_admin`: draft application ownership and review submission.
- `security_admin`: security review, policies, and suspension.
- `network_admin`: network review, approval, and artifacts.
- `auditor`: registry and audit read access.
- `admin`: full authority; reserve for break-glass or small demos.

New privileged accounts require a strong password and TOTP enrollment. The
administrator MFA reset/enrollment endpoint is
`POST /api/v1/identities/{id}/mfa/reset`; it requires the current administrator
password and a fresh current TOTP code, revokes target sessions, and returns
the target's one-time QR enrollment payload. Do not email, screenshot, or store
the enrollment QR/URI outside the audited reset workflow.

The requester cannot approve their own change request. This is enforced by the
API even if both accounts have the `admin` role.

<a id="ref-operations-26-end-to-end-windows-lan-access-guide-8-discover-and-inventory-devices"></a>
### 8. Discover And Inventory Devices

<a id="ref-operations-26-end-to-end-windows-lan-access-guide-81-discovery-is-not-enrollment"></a>
#### 8.1 Discovery Is Not Enrollment

ARP/ICMP discovery identifies currently reachable addresses and MACs. It does
not prove device ownership, health, or certificate identity. Sleeping devices,
wireless clients behind isolation, and devices that block discovery may be
missing. For authoritative inventory, reconcile all of:

- DHCP leases and reservations;
- switch MAC-address tables and wireless-controller clients;
- MDM/NAC/802.1X inventory;
- directory device objects;
- asset/serial-number inventory; and
- the internal CA's issued and revoked device certificates.

<a id="ref-operations-26-end-to-end-windows-lan-access-guide-82-read-the-current-lab-inventory"></a>
#### 8.2 Read The Current Lab Inventory

Do not use a host-specific static table. On a fresh setup,
`demo-windows.ps1` derives the commissioned address, MAC, and hostname from the
single active local interface that owns the configured address and registers
that host idempotently as quarantined. It does not sweep or trust other LAN
devices.

Use the **Devices** page as the authoritative inventory. After running the
secure-application setup, its device-to-bundle mapping is also available
without private-key content:

```powershell
Get-Content .\deploy\runtime\tunnel\devices.tsv
```

The helper [register-lan-inventory.mjs](../scripts/demo/register-lan-inventory.mjs)
imports an explicitly supplied non-empty JSON inventory idempotently. Every
new record is quarantined with a revoked placeholder certificate; discovery
must never silently make a device trusted.

For the disposable Windows demo, register additional physical client PCs from
the administrator host before running `setup-secure-app-demo.ps1 -Action
setup`. On the client PC, read its hostname and active adapter MAC:

```powershell
hostname
Get-NetAdapter |
  Where-Object Status -eq Up |
  Format-Table Name, MacAddress -AutoSize
```

Then run this on the administrator host:

```powershell
.\scripts\demo-windows.ps1 register-device `
  -LanAddress 192.168.0.8 `
  -DeviceIp 192.168.0.21 `
  -DeviceMac "AA-BB-CC-DD-EE-FF" `
  -DeviceHostname CLIENT-PC-1
```

The command prompts for the `demo.admin` password and a fresh six-digit MFA
code. It keeps those values out of command-line arguments and environment
variables by using protected temporary files that are zeroed and deleted after
registration. The newly registered record remains quarantined until an
administrator explicitly activates it.

<a id="ref-operations-26-end-to-end-windows-lan-access-guide-83-enroll-each-device-properly"></a>
#### 8.3 Enroll Each Device Properly

For every endpoint that may receive access:

1. Match the IP/MAC to a physical asset, owner, hostname, and serial number.
2. Enroll it through the approved CA/MDM/NAC process.
3. Store the private key as non-exportable where the platform supports it.
4. Configure the gateway to require the device certificate.
5. Verify revocation checking and renewal behavior.
6. In **Devices**, replace the placeholder certificate data with the real
   certificate serial and validity window.
7. Set `certificate_status=valid`, `certificate_revoked_at=null`, and
   `posture_state=compliant` only after evidence exists.
8. Set `status=active` only after admission tests pass.

Use a shared device group for a managed cohort, or retain the generated unique
group when one specific device must be selected. Policies select exact device
IDs and/or device groups, never arbitrary IP addresses. IP and MAC values are
inventory evidence, not authentication factors.

If a device is lost, compromised, retired, or fails posture:

1. Revoke its certificate at the CA.
2. Change the registry certificate state/status immediately.
3. Remove it from NAC/gateway admission.
4. Generate and apply updated signed artifacts where applicable.
5. Verify the negative access case and review the audit event.

<a id="ref-operations-26-end-to-end-windows-lan-access-guide-9-register-the-application"></a>
### 9. Register The Application

Open **Applications** and select **Register application**. Complete:

- name and approved `.internal` FQDN;
- business and technical owners;
- criticality;
- VIP address, if allocated;
- backend name, host, port, protocol, and health path;
- TLS mode: `edge_tls`, `reencrypt`, or `mtls`;
- certificate and logging profiles.

Application registration does not grant access. Open **Firewall Policies**
from the application detail and create the separate policy that selects users,
devices, source zones, posture, and MFA. Do not put access selectors into
application metadata; the policy evaluator does not consume them there.

Every new application starts in `draft`. Base inventory registration may
create this placeholder if it is absent:

```text
Name: Restricted LAN Application
FQDN: restricted-app.campus.internal
State: draft
Backend: not configured
```

Replace the placeholder with the real backend before review. The disposable
secure-application setup completes and publishes its isolated demo backend;
that state is not a production application template. Never publish an
incomplete placeholder or route a production FQDN to the control-plane
management portal.

Configure internal DNS so the application FQDN resolves to the authenticated
gateway/reverse-proxy VIP—not directly to the backend and not necessarily to
the control-plane host.

The application lifecycle is strictly ordered:

```text
draft -> security_review -> network_review -> approved -> published
```

Do not publish yet. Create and test the policy while the application is not
live; new policies cannot be added directly to a published or suspended app.

<a id="ref-operations-26-end-to-end-windows-lan-access-guide-10-create-the-allow-policy"></a>
### 10. Create The Allow Policy

Open **Policies** and create one allow policy per clear access cohort. Example:

```text
Application: Restricted LAN Application
Name: Allow selected managed LAN devices
Effect: allow
Priority: 100
Enabled: true
User access mode: SELECTED_GROUPS
Allowed user groups: Platform-Admins
Allowed device groups: lan-e61060ce732c, lan-d8c0a6ee4711
Allowed source zones: CORPORATE-LAN
Required posture: compliant
Require MFA: true
Session TTL: 3600
```

An allow policy is rejected unless it contains:

- principal selectors that exactly match its user access mode:
  `ANY_AUTHENTICATED_ON_DEVICE` has no identity/group selectors,
  `SELECTED_IDENTITIES` has identity IDs only, `SELECTED_GROUPS` has user
  groups only, and `SELECTED_IDENTITIES_OR_GROUPS` has both;
- at least one exact device ID or device group;
- at least one source zone; and
- an explicit required posture.

`ANY_AUTHENTICATED_ON_DEVICE` means any authenticated user with a valid
MFA-backed session can match on the selected devices. The other three modes
limit matching to named identities, groups, or either, respectively.

Policy evaluation also requires:

- the application is `published`;
- the identity and device are `active`;
- the presented certificate serial exactly matches the device record;
- certificate validity and revocation checks pass;
- observed and registered posture match; and
- every selected policy condition matches.

Any matching explicit deny policy wins over every allow policy. With no
matching allow policy, the result is always deny.

<a id="ref-operations-26-end-to-end-windows-lan-access-guide-11-review-approve-and-publish"></a>
### 11. Review, Approve, And Publish

Move the application through `security_review`, `network_review`, and
`approved`, retaining review evidence at each stage.

Publication is a protected change:

1. Read the application's current ID and `version`.
2. Create a **Change request** bound to that application ID.
3. Set `proposed_change` to the exact patch that will be applied. Example:

   ```json
   {"expected_version":4,"status":"published"}
   ```

4. Supply an authoritative external change ID.
5. Hash the approval evidence file:

   ```powershell
   (Get-FileHash .\approved-change.pdf -Algorithm SHA256).Hash.ToLower()
   ```

6. Set a current implementation window no longer than 24 hours.
7. Record a concrete rollback plan.
8. The requester submits the change.
9. A different named approver approves it.
10. During the approved window, apply the exact application patch and include
    the approved `change_request_id`.

The application update and transition of the change request to `applied` occur
atomically. If any version, field, approver, evidence, resource binding, or time
window differs, publication fails closed.

Create policies before publication. Any later live-policy change needs a
separate independently approved change request bound to the policy ID; its
`proposed_change` must exactly match the submitted policy patch, including
`expected_version` and excluding only `change_request_id`.

<a id="ref-operations-26-end-to-end-windows-lan-access-guide-12-generate-and-apply-signed-artifacts"></a>
### 12. Generate And Apply Signed Artifacts

After approval, generate an artifact for the application from **Generated
artifacts** or `POST /api/v1/applications/{id}/artifacts`.

The artifact includes deterministic DNS, virtual-service/backend, firewall,
and policy intent plus an Ed25519 signature, key ID, global generation number,
and finite apply window.

On every consumer:

1. Pin the commissioned policy-signing public key and expected key ID.
2. Verify the artifact signature, digest, application identity, generation,
   and apply window.
3. Reject replayed or lower generations.
4. Stage and validate the vendor-native configuration.
5. Apply atomically and persist the generation high-water mark.
6. Fail closed if verification or application fails.

Follow [OPERATIONS.md#ref-operations-25-signed-artifact-consumer-runbook](OPERATIONS.md#ref-operations-25-signed-artifact-consumer-runbook)
for the required verifier and replay protection.

<a id="ref-operations-26-end-to-end-windows-lan-access-guide-13-connect-real-enforcement"></a>
### 13. Connect Real Enforcement

<a id="ref-operations-26-end-to-end-windows-lan-access-guide-131-gateway-decision-call"></a>
#### 13.1 Gateway Decision Call

Create a short-lived, least-privilege service token with only
`policy:decide`. Store its clear value once in the gateway secret store; the
control plane cannot display it again.

For each new application session, the gateway must send:

```json
{
  "identity_id": "<registered-identity-uuid>",
  "device_id": "<registered-device-uuid>",
  "application_fqdn": "finance-erp.campus.internal",
  "source_zone": "CORPORATE-LAN",
  "posture_state": "compliant",
  "certificate_serial": "<presented-device-certificate-serial>",
  "mfa": true,
  "tunnel_id": "<gateway-session-id>"
}
```

Call:

```text
POST https://<control-plane>/api/v1/policy/decide
Authorization: Bearer <least-privilege-service-token>
Content-Type: application/json
```

The gateway may forward traffic only when `decision` is `allow`. It must deny
on timeout, TLS failure, authentication failure, malformed response, or any
explicit deny result. Never trust a client-supplied device ID, posture, zone,
certificate serial, identity ID, or MFA claim; derive them from authenticated
gateway/NAC/IdP state.

<a id="ref-operations-26-end-to-end-windows-lan-access-guide-132-firewall-and-routing"></a>
#### 13.2 Firewall And Routing

Implement at minimum:

| Source | Destination | Rule |
| --- | --- | --- |
| Approved client zones | Gateway/VIP TCP 443 | Allow |
| Client zones | Application backend IP/port | Deny and log |
| Gateway/proxy | Application backend IP/port | Allow narrowly |
| Gateway management | Policy API HTTPS | Allow narrowly |
| General clients | API 3000 / PostgreSQL 5432 | Deny |

Remove any routing or DNS path that bypasses the gateway. A successful policy
decision does not compensate for a reachable direct backend IP.

<a id="ref-operations-26-end-to-end-windows-lan-access-guide-133-application-proxy"></a>
#### 13.3 Application Proxy

The reverse proxy must:

- accept only the commissioned application FQDN/certificate;
- receive traffic only from the authenticated gateway path;
- re-encrypt or use mTLS to the backend according to the application record;
- preserve approved identity/session context safely;
- reject arbitrary Host headers and direct-IP requests; and
- emit access logs correlated with the gateway and control-plane request ID.

<a id="ref-operations-26-end-to-end-windows-lan-access-guide-14-acceptance-tests"></a>
### 14. Acceptance Tests

Run all tests from an allowed device and at least one denied device.

| Test | Expected result |
| --- | --- |
| Correct user, group, device certificate, posture, zone, and MFA | Allow |
| Registered but non-selected device group | Deny |
| Unknown device ID | Deny |
| Quarantined, lost, revoked, or retired device | Deny |
| Wrong or expired certificate serial | Deny |
| Posture mismatch | Deny |
| User outside the allowed group | Deny |
| Missing MFA when required | Deny |
| Wrong source zone | Deny |
| Draft, suspended, or retired application | Deny |
| No matching allow policy | Deny |
| Matching explicit deny policy | Deny |
| Control plane unavailable | Gateway fails closed |
| Direct client connection to backend IP | Firewall denies and logs |
| DNS application name | Resolves only to gateway/proxy VIP |

Also verify:

```powershell
curl.exe --cacert .\deploy\runtime\tls\demo-ca.pem --ssl-no-revoke `
  https://192.168.0.8:8443/api/v1/health/ready
.\scripts\demo-windows.ps1 status
```

In the portal, verify the audit chain and confirm that application, device,
policy, change, artifact, and decision events contain the expected actor and
result.

<a id="ref-operations-26-end-to-end-windows-lan-access-guide-15-routine-operation"></a>
### 15. Routine Operation

Start after a reboot:

```powershell
.\scripts\demo-windows.ps1 start
```

Inspect status and recent logs:

```powershell
.\scripts\demo-windows.ps1 status
.\scripts\demo-windows.ps1 logs
```

Stop while preserving the database volume:

```powershell
.\scripts\demo-windows.ps1 stop
```

The Windows helper is for a lab. Production backup, restore, upgrade,
rollback, secret rotation, and support-bundle procedures are in
[OPERATIONS.md#ref-operations-24-forward-deployment-engineer-manual](OPERATIONS.md#ref-operations-24-forward-deployment-engineer-manual).
Do not use `docker compose down --volumes` unless intentionally destroying the
entire demo database.

Remove the lab firewall rules when the demo is over:

```powershell
Remove-NetFirewallRule -Name "SecureTransmission.Demo.Admin.8443"
Remove-NetFirewallRule -Name "SecureTransmission.Demo.App.9443"
```

On every client, use the exact subject/issuer and thumbprint-reviewed cleanup
in [DEMO.md#ref-demo-27-secure-application-tunnel-demo](#ref-demo-27-secure-application-tunnel-demo)
to remove both demo roots and the invoking user's demo client certificate.
Revoke and retire the corresponding server-side demo credentials as well.

<a id="ref-operations-26-end-to-end-windows-lan-access-guide-16-read-current-state-and-choose-next-actions"></a>
### 16. Read Current State And Choose Next Actions

Do not rely on a captured lab-state list. A base-only fresh checkout, a fully
commissioned secure-application demo, and a demo after an administrator
allow/revoke action intentionally have different container, application,
policy, and device states. Read the live state from:

```powershell
.\scripts\demo-windows.ps1 status
.\scripts\demo\setup-secure-app-demo.ps1 -Action status
Get-Content .\deploy\runtime\tunnel\devices.tsv
```

Then inspect **Applications**, **Policies**, **Devices**, and **Audit** in the
portal. The portal/database state is authoritative; `devices.tsv` only maps
registered device IDs to disposable client bundles.

To finish a real application path:

1. Provide the actual application FQDN and backend host/port/protocol.
2. Identify which discovered IP/MAC records correspond to approved assets.
3. Enroll real device certificates and activate only those records.
4. Choose the explicit principal mode and its matching identity/group
   selectors, then provide the source zone.
5. Create the allow policy before publication.
6. Complete independent review and publication change control.
7. Connect the gateway/firewall/proxy and apply signed artifacts.
8. Pass every positive and negative test in section 14.

Only after step 8 is access genuinely restricted to the selected devices.


<!-- reference-chapter:ref-demo-runbook -->
<a id="ref-demo-runbook"></a>

## Secure Transmission Demo Runbook

> Detailed reference. Apply the topology, trust and acceptance preconditions stated in this guide.


For the current bulk-onboarding, signup/TOTP, Windows-client catalog, and
PQC-grade architecture presentation, use
[Docs/DEMO.md#ref-demo-44-lan-demo-mvp-operator-runbook](#ref-demo-44-lan-demo-mvp-operator-runbook).

For the live per-device encrypted application demonstration, see [Docs/DEMO.md#ref-demo-27-secure-application-tunnel-demo](#ref-demo-27-secure-application-tunnel-demo).

This is the short end-to-end procedure for running and presenting the current
Windows LAN demo. For production design and full enforcement details, use
[Docs/DEMO.md#ref-operations-26-end-to-end-windows-lan-access-guide](#ref-operations-26-end-to-end-windows-lan-access-guide).

<a id="ref-demo-runbook-1-what-the-demo-shows"></a>
### 1. What The Demo Shows

The demo includes:

- an HTTPS management portal;
- PostgreSQL and two API replicas;
- application, identity, and device registries;
- default-deny device/user policy decisions;
- MFA-protected administration;
- change control, audit records, and signed artifacts; and
- access from other PCs on the trusted LAN.

The repository now includes control-plane, gateway-agent, firewall-reconciler,
and Windows-client foundations plus isolated packet-path tests. This short
runbook exercises the disposable Windows Compose application-mTLS path, not
the integrated production VPN. Do not claim general device traffic
enforcement until the production stop conditions in
[`Docs/STATUS.md#ref-demo-29-vpn-firewall-implementation-status`](STATUS.md#ref-demo-29-vpn-firewall-implementation-status)
have passed.

<a id="ref-demo-runbook-2-one-time-host-setup"></a>
### 2. One-Time Host Setup

Skip this section if WSL 2 and Docker Desktop are already working.

Open PowerShell as Administrator:

```powershell
wsl --install
```

Restart Windows. Install Docker Desktop with the WSL 2 Linux-container backend,
then verify:

```powershell
wsl --status
docker version
docker compose version
docker info --format "Server={{.ServerVersion}} OS={{.OSType}}"
```

The Docker server OS must be `linux`.

<a id="ref-demo-runbook-3-first-demo-setup"></a>
### 3. First Demo Setup

Start Docker Desktop and wait until its engine is running. Open PowerShell in
the repository:

```powershell
cd C:\Users\labuser\Desktop\secureTransmission
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\demo-windows.ps1 setup `
  -LanAddress 192.168.0.8 `
  -ManagementDeviceIp 192.168.0.8
```

If you will demonstrate access from another PC, register each physical client
before generating bundles. On that client, read its hostname and MAC:

```powershell
hostname
Get-NetAdapter |
  Where-Object Status -eq Up |
  Format-Table Name, MacAddress -AutoSize
```

Then run this on the administrator host:

```powershell
.\scripts\demo-windows.ps1 register-device `
  -LanAddress 192.168.0.8 `
  -DeviceIp 192.168.0.21 `
  -DeviceMac "AA-BB-CC-DD-EE-FF" `
  -DeviceHostname CLIENT-PC-1
```

It prompts for the `demo.admin` password and the current six-digit MFA code.
Repeat once per client PC. Then generate the protected app and one matching
bundle per registered device:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 `
  -Action setup -LanAddress 192.168.0.8
```

Use the host's current IPv4 address if it is not `192.168.0.8`. Give the host a
DHCP reservation so its address remains stable.

Choose a password of at least 15 characters for `demo.admin`. Open the generated
`deploy/runtime/secrets/demo-admin-mfa-qr.svg` file locally and scan it in
Microsoft Authenticator, Google Authenticator, 1Password, or another compatible
authenticator. Delete the QR file after enrollment. Do not save the password,
QR, TOTP URI, or TOTP secret in this repository.

The first command downloads images, builds the API/web images, creates demo TLS
and signing keys, migrates PostgreSQL, creates the administrator, and
registers the commissioned host as a quarantined inventory record. Each
`register-device` command adds one more quarantined client record. The final
secure-app setup commissions the exact host firewall rules, protected
application, policy, gateway token, and one client bundle per registered
device.

<a id="ref-demo-runbook-4-routine-start"></a>
### 4. Routine Start

After Windows restarts:

1. Start Docker Desktop.
2. Wait until the Linux engine is ready.
3. Run:

```powershell
cd C:\Users\labuser\Desktop\secureTransmission
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\demo-windows.ps1 start
.\scripts\demo\setup-secure-app-demo.ps1 -Action start
```

`start` reuses the existing portal CA and server certificate; it does not renew
their 30-day validity. The pinned-CA readiness check below fails if the
certificate is expired or no longer matches the commissioned address. In that
case, stop the demo, remove the retired demo CA from client trust stores, and
perform a reviewed clean recommissioning instead of bypassing TLS validation.

<a id="ref-demo-runbook-deploy-source-changes-without-changing-host-networking"></a>
#### Deploy source changes without changing host networking

`start` intentionally reuses existing images. After changing or pulling source,
use the dedicated freshness action instead:

```powershell
.\scripts\demo-windows.ps1 refresh
```

This action does not invoke `configure-local-demo-host.ps1`,
`prepare-local-strongswan-demo.ps1`, or any Windows firewall/adapter/route/DNS
helper. It also refuses `-ReleaseWindowsIkePorts`, refuses to rotate or replace
missing runtime trust/secret material, and preserves the PostgreSQL volume. It:

1. validates the existing Compose configuration;
2. rebuilds every active Compose source image from the current checkout,
   including API, migration, web, and demo application/gateway targets;
3. starts only the retained database and synchronizes its file-sourced role
   password;
4. runs every ordered migration in `server/migrations` (including 028-030 and
   any later checked-in migration);
5. force-recreates the application containers on the newly built image IDs;
6. checks API/database/schema readiness and both portal endpoints; and
7. compares the complete database migration/checksum set and every UI file in
   the running containers with the current source tree.

With `-IntegratedIke`, the image-ID proof also covers `demo-app`,
`demo-tunnel-proxy`, `strongswan-gateway`, `firewall-reconciler`, and
`gateway-agent`. Stage 1 is commissioned separately; if `demo-app` or
`demo-gateway` is already running, refresh preserves, force-recreates, and
verifies the running service against its newly built tag. It does not start a
stopped Stage 1 service and never leaves a running old source image unreported.

Treat any failed check as a stale or incomplete deployment. Read the logs and
correct the underlying build/migration problem; do not fall back to disabling
TLS validation or rerunning a network commissioning helper.

<a id="ref-demo-runbook-prove-the-canonical-hexdns-path-without-changing-windows-dns"></a>
#### Prove the canonical HexDNS path without changing Windows DNS

The two-node deployment uses canonical `securetransmission.local` (no hyphen).
After the operator has published its VIP in HexDNS and configured the normal
site resolver path through the approved infrastructure workflow, run this
read-only preflight on the administration workstation:

```powershell
.\scripts\demo-windows.ps1 verify-hexdns `
  -PublicFqdn securetransmission.local `
  -LanAddress 10.60.60.20 `
  -HexDnsResolver 10.60.60.63
```

Replace both addresses with the commissioned portal VIP and HexDNS resolver.
The command:

- fails if the old `# Secure Transmission local validation` hosts-file pin is
  present or if any hosts entry supplies `securetransmission.local`;
- queries the operator-provided HexDNS resolver over both UDP and TCP with
  hosts-file lookup disabled;
- queries the current Windows system DNS path with hosts-file lookup disabled;
  and
- requires every path to return exactly the commissioned VIP.

It does not edit the hosts file, change adapter DNS, flush DNS, add firewall
rules, or add routes. If the direct resolver checks pass but the system-path
check fails, have the network/HexDNS operator correct the approved conditional
forwarding or adapter policy separately; do not make an ad hoc adapter or
hosts-file change from this demo script.

After that read-only proof, select HexDNS mode explicitly on the deployment
action. A first setup uses the complete commissioned values:

```powershell
.\scripts\demo-windows.ps1 setup `
  -NameResolutionMode hexdns `
  -PublicFqdn securetransmission.local `
  -LanAddress 10.60.60.20 `
  -LanCidr 10.60.60.0/24 `
  -ManagementDeviceIp 10.60.60.30 `
  -HexDnsResolver 10.60.60.63
```

Every later start reasserts that mode and the operator-provided resolver (the
other values are read from the commissioned `.env.demo`):

```powershell
.\scripts\demo-windows.ps1 start `
  -NameResolutionMode hexdns `
  -HexDnsResolver 10.60.60.63
```

The setup/start path repeats the exact UDP, TCP, system-path, and hosts-override
checks before it repairs or generates demo material and before requesting UAC.
Only after they pass does elevated host preparation continue: the existing
firewall and exact portal-CA trust controls remain active, while the hosts-file
pin is explicitly skipped through the elevated child process. Immediately
before its first firewall write, that child repeats the exact read-only tagged
and active-hosts assertions and returns `hosts_override_check` evidence to the
launcher. Neither process removes an old pin. If it reports the tagged
standalone entry, have the workstation owner review and remove only that exact
line through the separately approved host-management workflow, then rerun the
preflight. It never changes adapter DNS or flushes DNS. Use the same explicit
HexDNS switches with `register-device`, which also repeats host preparation.

The default `local-hosts` compatibility mode continues to require and pin the
hyphenated `secure-transmission.local` name for a standalone Windows Compose
demo. Conversely, canonical `securetransmission.local` fails closed unless
HexDNS mode and its resolver are supplied, so a later start cannot silently
convert a commissioned HexDNS deployment into a hosts-file override. A
successful standalone-hosts run is not HexDNS acceptance evidence.

<a id="ref-demo-runbook-build-or-build-and-register-the-current-windows-client"></a>
#### Build or build-and-register the current Windows client

The updated .NET service, Java desktop UI, and WiX MSI are not part of the
Docker image build. Build the manifest-bound generic demo installer explicitly:

```powershell
.\scripts\demo-windows.ps1 build-client `
  -ClientProductVersion 0.1.14
```

The command prints the release directory and the MSI path relative to
`client/windows/artifacts/release`. To build and register a fresh MSI in one
operation while the refreshed API is running:

```powershell
.\scripts\demo-windows.ps1 build-client `
  -ClientProductVersion 0.1.14 `
  -RegisterBuiltClient
```

The registration form prompts for `demo.admin` credentials and a current MFA
code. For an unattended controlled rehearsal, pass ACL-protected regular files
through `-AdminPasswordFile` and `-MfaCodeFile`; never place either value on the
command line. Registration logs in over the fixed internal Compose API,
registers only the verified relative MSI path, revokes the temporary session,
and wipes the temporary mounted input files.

The client build explicitly creates or reuses the acceptance-only **Secure
Transmission Local Development Code Signing** certificate under the current
user and trusts that publisher locally so Authenticode/WiX validation can run.
That certificate is not a production publisher. Neither client action changes
Windows Firewall, adapters, routes, the hosts file, or DNS.

Check status:

```powershell
.\scripts\demo-windows.ps1 status
.\scripts\demo\setup-secure-app-demo.ps1 -Action status
curl.exe --cacert .\deploy\runtime\tls\demo-ca.pem --ssl-no-revoke `
  https://192.168.0.8:8443/api/v1/health/ready
```

The combined status should show six healthy services. Expected API readiness:

```json
{"status":"ready","checks":{"database":"ok","schema":"ok"}}
```

If startup fails:

```powershell
.\scripts\demo-windows.ps1 logs
.\scripts\demo\setup-secure-app-demo.ps1 -Action logs
```

<a id="ref-demo-runbook-5-open-the-portal"></a>
### 5. Open The Portal

On the commissioned management PC, open the administrator portal:

```text
https://secure-transmission.local:8446/
```

Port `8443` is the enrolled-device access portal, not the administrator UI.

Sign in with:

```text
Username: demo.admin
Password: password selected/generated during setup
MFA code: current six-digit authenticator code
```

Never reuse an old MFA code. If login fails, wait for the next 30-second code
and verify that the Windows clock is correct.

<a id="ref-demo-runbook-6-connect-another-pc"></a>
### 6. Connect Another PC

The host Ethernet/Wi-Fi connection must be a trusted **Private** Windows
network. From the repository root, run the idempotent helper. It requests UAC
elevation and replaces both demo rules with exact local-address, port, profile,
and remote-subnet restrictions:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\scripts\demo\configure-demo-firewall.ps1 `
  -LanAddress 192.168.0.8 `
  -LanCidr 192.168.0.0/24
```

Do not expose ports 3000 or 5432.

On the client PC:

```powershell
Test-NetConnection 192.168.0.8 -Port 8443
Test-NetConnection 192.168.0.8 -Port 9443
```

After copying the matching `deploy\runtime\tunnel\clients\<device-external-id>\`
directory to the client PC, run the installer diagnosis before importing
anything:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\install-secure-app-client.ps1 `
  -ServerAddress 192.168.0.8 `
  -DiagnoseOnly
```

The diagnosis must report `required_files_present: true`,
`integrity_manifest_verified: true`, `bundled_password_shape_valid: true`,
`pfx_password_matches_any_bundle: true`, and both demo TCP ports reachable. It
also prints `prompt_free_demo_root_ready`; when that field is `true`, the demo
CA is already trusted through GPO/MDM or this installer is running elevated as
the same Windows user who will browse the protected app. It also prints the two
correct HTTPS URLs: admin portal on
`8443`, protected application on `9443`. It does not import the client certificate.

You can run the same no-import check from the administrator host before copying
or while troubleshooting a copied folder:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 diagnose-client-bundle `
  -DeviceExternalId demo-client-01

.\scripts\demo\setup-secure-app-demo.ps1 diagnose-client-bundle `
  -ClientBundlePath C:\Temp\demo-client-01
```

For the final “nothing asked on the client PC” rehearsal, add the strict gate:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 diagnose-client-bundle `
  -ClientBundlePath C:\Temp\demo-client-01 `
  -RequirePromptFreeDemoRoot
```

That command intentionally fails until `prompt_free_demo_root_ready` is true,
which means the demo CA is already trusted through GPO/MDM or the installer is
running elevated as the same Windows user who will browse the protected app.

The helper returns the installer diagnosis JSON plus `required_evidence_present`.
For a live browser demo, it must also report
`required_demo_tcp_reachability_present: true`, making
`ready_for_browser_demo: true`. This proves both TCP 8443 and TCP 9443 are
reachable. If the evidence field is false, copy the whole matching per-device
directory again; if the TCP reachability field is false, rerun
`configure-demo-firewall.ps1` on the administrator host and confirm the demo
gateway is running; if `prompt_free_demo_root_ready` is false, predeploy the
demo CA through GPO/MDM or rerun the installer from an elevated PowerShell as
the same Windows user who will browse the protected app before doing the
certificate install. Do not enter a guessed PFX password.

For a clean browser certificate result, predeploy
`deploy\runtime\tls\demo-ca.pem` to the controlled client through the demo
lab's GPO/MDM. For a one-time lab fallback, open **PowerShell as
Administrator** and run:

```powershell
certutil -addstore -f Root .\demo-ca.pem
```

Do not ask an ordinary user to approve an unknown root-certificate dialog.
Remove this demo CA after the demonstration.

<a id="ref-demo-runbook-7-read-the-dynamic-demo-inventory"></a>
### 7. Read The Dynamic Demo Inventory

The secure-application setup intentionally changes application, policy, and
device state, and the administrator changes those states again during the
allow/revoke demonstration. The portal and database are authoritative; do not
use a static state table.

The generated device-to-certificate inventory can be read on the administrator
host without exposing private keys:

```powershell
Get-Content .\deploy\runtime\tunnel\devices.tsv
```

Use each row's device ID, external ID, hostname, and certificate serial to
match the portal record to exactly one physical client bundle. Use
[`Docs/DEMO.md#ref-demo-27-secure-application-tunnel-demo`](#ref-demo-27-secure-application-tunnel-demo)
for the current per-device allow/deny sequence. A quarantined, lost, revoked,
retired, or otherwise inactive device cannot receive an allow decision.

<a id="ref-demo-runbook-8-admin-quick-path-give-or-remove-demo-access"></a>
### 8. Admin Quick Path: Give Or Remove Demo Access

Use this path during the live demonstration when you are sitting at the
administrator PC and want to give one client PC access, prove it, remove it,
and prove the removal.

First list the registered demo devices:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 access-list
```

Pick either the `device_id` or the friendlier copied-bundle directory name
shown as the device external ID, for example `demo-client-01`. Grant that exact
device access:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 grant-device `
  -DeviceExternalId demo-client-01
```

Copy the returned `gateway_policy_epoch`. Check the policy decision:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 check-access `
  -DeviceExternalId demo-client-01
```

Prove direct no-certificate access is still denied, then prove the encrypted
client-bundle path is allowed at the exact grant epoch:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 verify-direct-denied

.\scripts\demo\setup-secure-app-demo.ps1 verify-tunnel `
  -DeviceExternalId demo-client-01 `
  -ExpectedDecision allow `
  -ExpectedGatewayPolicyEpoch <gateway_policy_epoch-from-grant>
```

Remove access from the same device:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 revoke-device `
  -DeviceExternalId demo-client-01
```

Copy the new `gateway_policy_epoch` and prove the same certificate path is now
denied:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 verify-tunnel `
  -DeviceExternalId demo-client-01 `
  -ExpectedDecision deny `
  -ExpectedGatewayPolicyEpoch <gateway_policy_epoch-from-revoke>
```

For a presentation, the one-command version is:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 prove-access-toggle `
  -DeviceExternalId demo-client-01
```

To prove administrator user control on an already approved PC, run:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 prove-user-scope-toggle `
  -DeviceExternalId demo-client-01 `
  -IdentityId 33333333-3333-4333-8333-333333333333 `
  -IdentityUsername demo.admin `
  -OtherIdentityUsername finance.user
```

The portal can perform the same changes from **Policies -> Application access
check** with **List demo devices**, **Grant this device**, **Revoke this
device**, **Allow any user on device**, and **Restrict to identity**. The
portal route is demo-only, requires an administrator session plus MFA, and is
disabled unless `DEMO_BOOTSTRAP_ENABLED=true`.

For the browser version of selected-user proof, open this from the enrolled
client PC after the device certificate is installed:

```text
https://192.168.0.8:9443/login
```

Sign in with the local demo username, password, and current Google
Authenticator code. The gateway keeps only a short-lived secure demo cookie and
uses that logged-in identity for the policy decision. The protected page then
shows the authenticated username, identity ID, and whether the identity came
from `/login` or from the fallback configured demo identity.

For retained command-line proof of that same browser behavior:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 verify-tunnel-login `
  -DeviceExternalId demo-client-01 `
  -IdentityId 33333333-3333-4333-8333-333333333333 `
  -LoginUsername demo.admin `
  -LoginPasswordFile .\secure-input\demo-admin-password.txt `
  -LoginTotpSecretFile .\secure-input\demo-admin-totp.txt `
  -ExpectedDecision allow
```

Use `-LoginMfaCode <current-6-digit-code>` only for a one-off manual check.
For retained evidence, prefer `-LoginTotpSecretFile`; the helper reads the
regular non-symlink file and derives the current six-digit code immediately
before posting to `/login`, so the code is not exposed on the command line and
does not expire while the proof pack is still running.

To include that same MFA login proof in a refreshed local proof pack, pass the
login inputs through the proof-pack runner:

```powershell
.\scripts\assurance\run-local-proof-pack.ps1 `
  -UseDockerHelm `
  -RefreshDemoAcceptance `
  -IncludeTunnelLoginProof `
  -DeviceExternalId demo-client-01 `
  -IdentityId 33333333-3333-4333-8333-333333333333 `
  -LoginUsername demo.admin `
  -LoginPasswordFile .\secure-input\demo-admin-password.txt `
  -LoginTotpSecretFile .\secure-input\demo-admin-totp.txt
```

For the final prompt-free client rehearsal across all generated demo bundles,
run the acceptance sweep with the strict root-trust gate:

```powershell
.\scripts\demo\run-secure-app-demo-acceptance.ps1 `
  -LanAddress 192.168.0.8 `
  -RequirePromptFreeDemoRoot
```

If this fails, keep the evidence and predeploy the demo CA before the live
walkthrough; do not click through a root-certificate prompt on the client.

<a id="ref-demo-runbook-9-fast-fixes-for-common-demo-errors"></a>
### 9. Fast Fixes For Common Demo Errors

If another PC gets `400 Bad Request`, first confirm it is opening the HTTPS
portal URL exactly:

```text
https://192.168.0.8:8443/
```

Do not use `http://`, do not use port `3000`, and do not open the protected
application port `9443` as the admin portal. From the client PC, confirm:

```powershell
Test-NetConnection 192.168.0.8 -Port 8443
Test-NetConnection 192.168.0.8 -Port 9443
```

If TCP fails, rerun `configure-demo-firewall.ps1` from section 6 on the
administrator host and verify the Windows network profile is **Private**. If
TCP works but the browser shows a certificate warning, install only the demo
CA from the current setup; do not bypass TLS validation for the demo.

If the client installer asks for "client bundle password supplied by the
administrator," stop and run `diagnose-client-bundle` or the installer
`-DiagnoseOnly` command from section 6. Current bundles include
`demo-bundle-password.txt`, `device-client.pfx`,
`device-client-compatible.pfx`, `client-bundle-manifest.sha256`, and
`install-secure-app-client.ps1`; the installer hash-verifies the copied
directory and reads the password file automatically. If PowerShell reports that
the PFX requires a password or Active Directory Principal membership, or if
`integrity_manifest_verified` is not true, copy the complete per-device
directory again from
`deploy\runtime\tunnel\clients\<device-external-id>\`. Do not type a random
password and do not mix a PFX from one generated run with a password file from
another.

<a id="ref-demo-runbook-10-prepare-a-device-for-access"></a>
### 10. Prepare A Device For Access

Do not grant access by IP or MAC alone. For each selected device:

1. Match it to a known physical asset and owner.
2. Issue/install a real device certificate using the approved CA/MDM/NAC.
3. Configure the gateway to authenticate that certificate.
4. In **Devices**, update the record:

   ```text
   Certificate serial: exact issued certificate serial
   Certificate status: valid
   Revoked at: empty
   Certificate not-before/not-after: actual validity dates
   Posture: compliant
   Status: active
   Device group: selected unique or cohort group
   ```

5. Confirm certificate revocation and posture failures deny access.

The generated LAN device groups allow one specific device to be selected in a
policy. Shared managed-device groups may be used for approved cohorts.

<a id="ref-demo-runbook-11-configure-the-application"></a>
### 11. Configure The Application

In **Applications**, edit `Restricted LAN Application` with the real values:

```text
Name: desired application name
FQDN: approved internal application name
VIP: gateway/reverse-proxy address
Backend name: descriptive backend name
Backend host: actual server IP/FQDN
Backend port: actual service port
Protocol: HTTP or HTTPS
TLS mode: edge_tls, reencrypt, or mtls
Certificate profile: approved internal profile
Logging profile: full for the demo
```

Internal DNS must resolve the application FQDN to the authenticated
gateway/reverse-proxy VIP, not directly to the backend.

Keep the application out of `published` state until the policy and enforcement
path are ready.

<a id="ref-demo-runbook-12-create-device-specific-access"></a>
### 12. Create Device-Specific Access

Every allow binds an authenticated principal mode to at least one exact device
ID or device group. Choose exactly one principal mode:

- `ANY_AUTHENTICATED_ON_DEVICE`: leave identity IDs and user groups empty; any
  authenticated user with a valid MFA-backed session on a selected device can
  match.
- `SELECTED_IDENTITIES`: provide identity IDs and leave user groups empty.
- `SELECTED_GROUPS`: provide user groups and leave identity IDs empty.
- `SELECTED_IDENTITIES_OR_GROUPS`: provide both; either selector may match.

In **Policies**, create an allow policy. This example allows the selected user
group from devices `.3` and `.6`:

```text
Application: Restricted LAN Application
Name: Allow selected managed devices
Effect: allow
Priority: 100
Enabled: yes
User access mode: SELECTED_GROUPS
Allowed user groups: Platform-Admins
Allowed device groups: lan-e61060ce732c, lan-d8c0a6ee4711
Allowed source zones: CORPORATE-LAN
Required posture: compliant
Require MFA: yes
Session TTL: 3600
```

For a different device, use its group from section 7. With no matching allow
policy, the result is deny. Any matching explicit deny policy overrides allow.

Create the policy before publishing the application. Adding a policy to a live
application requires a controlled change request.

<a id="ref-demo-runbook-13-review-and-publish"></a>
### 13. Review And Publish

Progress the application in order:

```text
draft -> security_review -> network_review -> approved -> published
```

Publishing requires:

1. A change request bound to the application ID.
2. An exact proposed patch, including the current `expected_version`.
3. An external approval/change ID and SHA-256 evidence hash.
4. A current implementation window no longer than 24 hours.
5. Submission by the requester.
6. Approval by a different named account.
7. Application of the exact patch with the approved change-request ID.

Example proposed change - replace the version with the displayed value:

```json
{"expected_version":4,"status":"published"}
```

One account cannot request and approve the same publication.

<a id="ref-demo-runbook-14-connect-the-gateway-and-firewall"></a>
### 14. Connect The Gateway And Firewall

The gateway needs a least-privilege service token containing only
`policy:decide`. For every session it must send trusted identity, device,
certificate, posture, zone, and MFA facts to:

```text
POST /api/v1/policy/decide
```

Forward application traffic only when the response is `allow`. Deny on errors,
timeouts, or unavailable control-plane service.

Required firewall behavior:

| Source | Destination | Action |
| --- | --- | --- |
| Approved client zones | Gateway/VIP 443 | Allow |
| Client zones | Backend application | Deny and log |
| Gateway/proxy | Backend application | Allow narrowly |
| General clients | API 3000 / database 5432 | Deny |

Without this gateway/firewall integration, the portal demonstrates policy
decisions but does not physically block direct network traffic.

<a id="ref-demo-runbook-15-demo-test-sequence"></a>
### 15. Demo Test Sequence

1. Show all four containers as healthy.
2. Log in from another PC using HTTPS and MFA.
3. Open **Applications** and show the governed application.
4. Open **Devices** and show registered/quarantined devices.
5. Show that the selected device is active, compliant, and certificate-bound.
6. Open **Policies** and show the exact allowed device groups.
7. Test an allowed user on an allowed device: expect allow.
8. Test the same user from a non-selected device: expect deny.
9. Test a wrong/revoked certificate: expect deny.
10. Test missing MFA, wrong posture, or wrong source zone: expect deny.
11. Attempt direct access to the backend: expect firewall deny.
12. Open **Audit** and show the recorded decisions and administrative changes.

Do not describe the demo as enforced unless tests 8 through 11 pass through the
real gateway/firewall path.

<a id="ref-demo-runbook-16-stop-and-restart"></a>
### 16. Stop And Restart

Stop while preserving PostgreSQL data:

```powershell
.\scripts\demo\setup-secure-app-demo.ps1 -Action stop
.\scripts\demo-windows.ps1 stop
```

Restart later:

```powershell
.\scripts\demo-windows.ps1 start
.\scripts\demo\setup-secure-app-demo.ps1 -Action start
```

Do not run `docker compose down --volumes` unless intentionally deleting all
demo database data.

After the final demonstration, remove both firewall rules from the host:

```powershell
Remove-NetFirewallRule -Name "SecureTransmission.Demo.Admin.8443"
Remove-NetFirewallRule -Name "SecureTransmission.Demo.App.9443"
```

On every client PC, remove the two demo trust anchors and that user's demo
client certificate with the thumbprint-reviewed procedure in
[`Docs/DEMO.md#ref-demo-27-secure-application-tunnel-demo`](#ref-demo-27-secure-application-tunnel-demo).
Do not remove certificates by a broad partial-name match.

<a id="ref-demo-runbook-17-information-needed-to-finish-access"></a>
### 17. Information Needed To Finish Access

Before granting access, record:

```text
Application FQDN:
Backend IP/FQDN:
Backend port:
Backend protocol:
Allowed device IPs/MACs:
Allowed user or group:
Source zone:
Device certificate issuer/profile:
Gateway/firewall platform:
```

Only activate and allow devices after their real certificate, owner, posture,
and gateway enforcement have been verified.


<!-- reference-chapter:ref-deploy-local-strongswan-integrated-demo -->
<a id="ref-deploy-local-strongswan-integrated-demo"></a>

## Integrated IKEv2 demo data path

> Detailed reference. Apply the topology, trust and acceptance preconditions stated in this guide.


The integrated profile keeps the protected application off the LAN and does
not publish either application network to the host.

```text
Windows IKEv2 client (10.82.0.0/24)
  -> stxfrm0 / exact nft tuple
  -> 10.80.0.10:9443 raw TCP VIP proxy
  -> 10.81.0.10:8444 isolated TLS application
```

The strongSwan namespace owns deterministic `stedge0`, `stapp0`, and
`stxfrm0` interfaces. The gateway agent and firewall reconciler join that same
namespace. Startup forwarding is deny-all. The reconciler atomically replaces
that bootstrap table and permits only `(tunnel IP, VIP, TCP, 9443)` tuples from
fresh signed broker policy. A narrow source NAT rule exists only to preserve
the proxy return path; it does not create an allow rule.

<a id="ref-deploy-local-strongswan-integrated-demo-commission-and-start"></a>
### Commission and start

From an elevated PowerShell prompt at the repository root:

```powershell
.\scripts\demo\prepare-local-strongswan-demo.ps1 -LanAddress 192.168.0.9
docker compose --env-file .env.demo -f compose.yaml -f compose.demo-access.yaml -f compose.build.yaml --profile integrated-ike build strongswan-gateway gateway-agent firewall-reconciler demo-tunnel-proxy
.\scripts\demo\test-integrated-ike-host.ps1
.\scripts\demo\configure-local-strongswan-firewall.ps1 -LanAddress 192.168.0.9 -LanCidr 192.168.0.0/24
docker compose --env-file .env.demo -f compose.yaml -f compose.demo-access.yaml -f compose.build.yaml --profile local-db up -d database
docker compose --env-file .env.demo -f compose.yaml -f compose.demo-access.yaml -f compose.build.yaml --profile local-db run --rm migrate
.\scripts\demo\bootstrap-demo-integrated-gateway.ps1 -EnvFile .env.demo
docker compose --env-file .env.demo -f compose.yaml -f compose.demo-access.yaml -f compose.build.yaml --profile local-db --profile integrated-ike up -d database api-a api-b web demo-app demo-gateway demo-tunnel-proxy strongswan-gateway firewall-reconciler gateway-agent
```

Use the actual commissioned LAN address in the first command. The stored token
file contains the raw token expected by the agent, never a JSON wrapper. It is
copied into a mode `0600` in-memory credential directory before use. The
bootstrap refuses to overwrite a commissioned token; revoke the prior token
through the audited administrator API before issuing a replacement.

The XFRM preflight is a hard gate. Some Docker Desktop kernels do not expose
`CONFIG_XFRM_INTERFACE` and return `Error: Unknown device type` even with
`NET_ADMIN`. On such a host, run the integrated profile in a Linux VM/host with
XFRM-interface support. The Stage-1 browser/mTLS demo remains independent.

<a id="ref-deploy-local-strongswan-integrated-demo-readiness-and-failure-checks"></a>
### Readiness and failure checks

```powershell
docker compose --env-file .env.demo -f compose.yaml -f compose.demo-access.yaml -f compose.build.yaml --profile integrated-ike ps
docker compose --env-file .env.demo -f compose.yaml -f compose.demo-access.yaml -f compose.build.yaml --profile integrated-ike exec strongswan-gateway nft list table inet st_demo_gateway
docker compose --env-file .env.demo -f compose.yaml -f compose.demo-access.yaml -f compose.build.yaml --profile integrated-ike exec strongswan-gateway ip -d link show stxfrm0
```

Do not publish `10.80.0.10:9443` or `10.81.0.10:8444` on the host. A direct
LAN connection to either address must fail. Stopping the gateway agent,
removing its broker credential, removing the firewall acknowledgement key, or
letting policy expire leaves the reconciler-owned forward chain at deny-all.

TCP `9445` is the device-certificate-authenticated admission endpoint used by
the Windows client. UDP `500` and `4500` remain the only IKE transport ports.


<!-- reference-chapter:ref-scripts-demo-readme -->
<a id="ref-scripts-demo-readme"></a>

## Demo scripts

> Detailed reference. Apply the topology, trust and acceptance preconditions stated in this guide.


The latest Windows demo entry point remains:

```powershell
.\scripts\demo-windows.ps1 setup -LanAddress <VPN_PC_IP> -LanCidr <LAN_CIDR> -ManagementDeviceIp <ADMIN_PC_IP>
```

After source changes, deploy the current UI/API and every current database
migration without touching Windows Firewall, adapters, routes, the hosts file,
or DNS settings:

```powershell
.\scripts\demo-windows.ps1 refresh
```

`refresh` is deliberately an existing-environment action. It refuses to
generate missing runtime secrets or signing/TLS material, rebuilds the Compose
images from the current checkout, applies the complete ordered migration set,
force-recreates application containers while preserving PostgreSQL, and then
verifies API/schema readiness, running image IDs, and all copied UI hashes. In
integrated-IKE mode, image-ID evidence includes every gateway sidecar. If the
separately commissioned Stage 1 `demo-app` or `demo-gateway` is already running,
refresh preserves, recreates, and verifies it too; it does not start a stopped
Stage 1 service.
Host-network commissioning remains confined to the explicit `setup`/`start`
workflow and its named helpers.

For the two-node/HexDNS topology, verify the canonical non-hyphenated name
without changing the workstation resolver configuration:

```powershell
.\scripts\demo-windows.ps1 verify-hexdns `
  -PublicFqdn securetransmission.local `
  -LanAddress <SECURE_TRANSMISSION_VIP> `
  -HexDnsResolver <HEXDNS_RESOLVER_IP>
```

The preflight rejects the tagged standalone-demo hosts-file pin and any active
hosts entry for `securetransmission.local`, then requires the exact VIP over
direct HexDNS UDP, direct HexDNS TCP, and the current Windows system DNS path.
It uses `Resolve-DnsName -NoHostsFile` and performs no hosts-file, adapter DNS,
firewall, or route write.

Use the same checks as a fail-closed gate on the actual two-node setup or start:

```powershell
.\scripts\demo-windows.ps1 setup `
  -NameResolutionMode hexdns `
  -PublicFqdn securetransmission.local `
  -LanAddress <SECURE_TRANSMISSION_VIP> `
  -LanCidr <LAN_CIDR> `
  -ManagementDeviceIp <ADMIN_PC_IP> `
  -HexDnsResolver <HEXDNS_RESOLVER_IP>

.\scripts\demo-windows.ps1 start `
  -NameResolutionMode hexdns `
  -HexDnsResolver <HEXDNS_RESOLVER_IP>
```

HexDNS mode completes the read-only UDP, TCP, and system-path preflight before
runtime material or elevated host preparation, then preserves the firewall and
TLS-trust preparation while explicitly skipping the hosts-file pin. The
elevated child repeats the exact read-only hosts-override assertion immediately
before its first firewall write and returns that evidence to the launcher. It
never removes an existing entry. If the old tagged entry is present, review and
remove that exact line through the separately approved workstation workflow
before retrying. Supply HexDNS mode and the resolver again for `register-device`.

The default `local-hosts` compatibility mode continues to require and pin the
hyphenated `secure-transmission.local` name for a standalone demo. A configured
canonical HexDNS environment therefore fails closed if a later start omits
`-NameResolutionMode hexdns`; it is never silently converted to a hosts pin.

Build the current .NET/Java/WiX generic Windows demo client with a deliberate,
non-network-mutating action:

```powershell
.\scripts\demo-windows.ps1 build-client -ClientProductVersion 0.1.14
```

To build and register that new manifest-bound MSI in one operation, add
`-RegisterBuiltClient`. The launcher prompts for the administrator password and
current MFA code (or reads the existing protected `-AdminPasswordFile` and
`-MfaCodeFile` inputs), uses a short-lived internal API session, registers the
package, signs out, and securely removes its temporary inputs. The local client
builder installs or reuses its clearly labeled development code-signing
certificate in the current user's certificate stores; it does not alter
firewall, adapter, route, hosts-file, or DNS state.

`demo-windows.ps1` in this directory is the maintained implementation. The
other files are focused demo setup, protected-application, strongSwan,
inventory, and acceptance helpers used by that launcher and the demo runbooks.

On `setup` and `start`, the launcher refreshes the protected
`deploy/runtime/secrets/demo-admin-mfa-qr.svg` from the active database
enrollment. Healthy restarts preserve the MFA seed. The dedicated demo recovery
path rotates it only when it is missing or unreadable with the current
field-encryption key, and production environments reject that recovery command.

Do not invoke a helper merely because its filename looks newer. Start with the
root compatibility entry point unless a runbook explicitly names a helper.


