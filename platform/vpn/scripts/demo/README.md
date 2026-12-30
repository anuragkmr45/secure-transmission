# Demo scripts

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
