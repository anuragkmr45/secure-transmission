# Endpoint operating system coverage plan

**Planning snapshot: 24 October 2026. All native combinations below await target
execution.** This is the requested broad test scope, not a list of certified
platforms. The [implementation handoff](IMPLEMENTATION-HANDOFF.md) identifies
the remaining engineering and production acceptance work. A working Linux
installation does not approve a different distribution, kernel or architecture.

Freeze exact OS build, image SHA-256, architecture, kernel, firmware, runtime,
native dependency versions, desktop/network stack and artifact hashes before
each run. Recheck vendor releases and security maintenance at that point. The
names below select release families; they do not pin a stale patch level or
authorize a beta image. No market-share percentage is claimed for this scope.

## macOS

Test every applicable architecture separately, using Apple-supported hardware
for that release. Native Apple Silicon execution and native Intel execution are
distinct rows; a translated process does not validate the other architecture.

| Release family | Architectures to commission | Scope |
| --- | --- | --- |
| macOS 27 Golden Gate | Apple Silicon arm64 | Current-family candidate. Apple lists Apple Silicon models for this release; no Intel row. |
| macOS Tahoe 26 | Apple Silicon arm64; Intel x64 only on Apple's compatible models | Current installed-base candidate; exercise both physical hardware classes. |
| macOS Sequoia 15 | Apple Silicon arm64; compatible Intel x64 | Earlier installed-base candidate; independently verify current security maintenance. |
| macOS Sonoma 14 | Apple Silicon arm64; compatible Intel x64 | Extended compatibility lane and present source deployment minimum. Security approval is required if vendor security coverage is inadequate. |

Apple's [version list](https://support.apple.com/en-us/109033) identifies these
families and links their hardware lists. Its
[Golden Gate hardware list](https://support.apple.com/en-us/127255) contains
Apple Silicon models. Freeze the exact model against the individual release's
list. Appearance in Apple's historical version list alone does not establish
ongoing security support.

Build the universal helper with a pinned, compatible Xcode/SDK on the approved
Mac build runner. Test package publisher and entitlement validation, installation
consent/management, System keychain and trust, IKEv2, dynamically assigned utun,
PF baseline/watchdog, sleep/wake, reboot, Wi-Fi/Ethernet changes and upgrades
between commissioned OS families. The source's macOS 14 deployment target is an
API/build floor, not a security-support promise. See the
[Mac build and compatibility instructions](../../client/macos/README.md).

The supplied PF adapter is an isolated acceptance mechanism. Apple explicitly
advises against distributing products that depend on PF's private behavior and
directs developers to supported Network Extension APIs. A supported native
containment provider remains production engineering work; passing a PF lab
matrix does not remove this requirement. See
[Apple TN3165](https://developer.apple.com/documentation/technotes/tn3165-packet-filter-is-not-api).

## Linux

The implemented adapter requires a commissioned **systemd + systemd-resolved +
nftables + strongSwan/VICI + XFRM, IPv4** profile. A stock image using a different
resolver is a prerequisite failure until its administrator has provisioned and
validated that profile. It is not automatically supported by being Debian- or
RHEL-derived. The installer consumes approved, preinstalled packages and never
downloads dependencies. See the [Linux prerequisites](../../client/linux/README.md).
The [distribution commissioning guide](../../client/linux/DISTRIBUTION-SUPPORT.md)
specifies packages, prepared resolver/network ownership and read-only preflight.

The current OIDC flow requires an ordinary user's browser on the same endpoint
as its loopback callback. Server/minimal images need a commissioned local
desktop/browser profile for this client flow. A headless installation remains
blocked; a browser on another machine cannot reach that callback, and no
device-code or remote callback flow is implemented.

The broad plan should include the following independently installed targets.
Within each row, test every listed release separately, and both architectures
where the vendor supplies that edition and the customer's hardware can run it.
Record unavailable images/hardware explicitly in the approved coverage plan.

| Family | Release families | Architectures | Required variation |
| --- | --- | --- | --- |
| Ubuntu | 26.04 LTS, 24.04 LTS, 22.04 LTS | x64, arm64 | Desktop and Server profiles; NetworkManager and netplan/networkd where used. |
| Debian | 13, 12 | x64, arm64 | Desktop and minimal/server; record LTS security scope for older release. |
| Linux Mint | 22.x, 21.3 | x64 | Cinnamon first; exercise MATE/Xfce if deployed. Treat LMDE as a separate image. |
| Fedora | 44, 43 while maintained | x64, arm64 | Workstation and Server; GNOME/KDE where deployed, SELinux enforcing. |
| Red Hat Enterprise Linux | 10, 9 | x64, arm64 | Subscription-approved current minor; NetworkManager, SELinux enforcing, approved firewall ownership. |
| Rocky Linux | 10, 9 | x64, arm64 | Current maintained minor; commission separately from RHEL. |
| AlmaLinux | 10, 9 | x64, arm64 | Current maintained minor; commission separately from RHEL/Rocky. |
| openSUSE | Leap 16.0; dated Tumbleweed snapshot | x64, arm64 where an appropriate image exists | Explicit NetworkManager/wicked/resolver ownership; pinned rolling repository snapshot. |
| Arch Linux | Dated, fully updated rolling snapshot | x64 | Extended lane; fixed package/kernel snapshot and explicit resolver setup. |

The release choices are grounded in the vendors' maintained release information:
[Ubuntu releases](https://ubuntu.com/project/docs/release-team/list-of-releases/),
[Debian stable](https://www.debian.org/releases/stable/),
[Mint supported versions](https://www.linuxmint.com/download_all.php),
[Fedora release information](https://fedoraproject.org/wiki/Design_Suite),
[RHEL lifecycle](https://access.redhat.com/support/policy/updates/errata),
[Rocky release policy](https://docs.rockylinux.org/releases/), and
[AlmaLinux releases](https://almalinux.org/). openSUSE's
[September 2026 announcement](https://news.opensuse.org/2026/09/24/leap-rc/)
identifies Leap 16.1 as a release candidate, so it is not selected as stable in
this snapshot. [Arch documents x86_64 support](https://wiki.archlinux.org/title/Frequently_asked_questions)
and its [rolling model](https://archlinux.org/about/); Arch Linux ARM is a
separate project and is not covered by the Arch x64 row.

Ubuntu interim releases, new Fedora stable releases and later Leap releases can
be added after general availability and prerequisite review. Replacements are
new rows with fresh results, not edits that reinterpret an older pass.

RHEL 9's [9.8 release notes](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/9.8_release_notes/technology-previews)
labels systemd-resolved Technology Preview. This adapter's required resolver
profile therefore cannot establish a normal vendor-supported production
configuration for that family. Record the corresponding RHEL/derivative row as
blocked for that claim until the selected vendor approves the profile or a
supported resolver adapter is implemented and tested. Check each derivative's
actual packages and policy independently.

For each distribution capture package names, versions, signatures, repository
snapshot and complete dependency closure on an approved connected preparation
station; import them through the controlled airgap process. Verify actual
binary paths and strongSwan plugins, real resolver UID, stub configuration,
XFRM/timeout capabilities, certificate-revocation reachability and boot ordering.
Use the customer kernel and mandatory-access-control policy. Do not disable
SELinux/AppArmor globally or replace an existing firewall merely to make a
test pass. An ownership/policy conflict is a blocked prerequisite or defect
until an approved integration resolves it.

## Coverage variations and acceptance

Run the [full customer simulation](CUSTOMER-SIMULATION-RUNBOOK.md) and all
applicable endpoint cases for every claimed OS/build/architecture/profile row.
The first small functional lab establishes the baseline flow. The broad plan
must retain every requested combination, including rows awaiting machines or
dependencies. A missing target remains `NOT_RUN` or `BLOCKED` and cannot vanish
from the coverage report because only available machines were inventoried.

For every major native stack, include real hardware as well as any VM used for
repeatable fault injection. VM passes cannot establish physical TPM, Secure
Enclave, firmware, Wi-Fi or pre-OS containment. Include:

- Fresh install, interrupted install, invalid publisher, altered artifact,
  denied consent, upgrade, failed upgrade/rollback and governed uninstall.
- Enrollment/renewal/revocation, consumed/expired bootstrap, wrong identity,
  malformed input, expired/untrusted certificates, unavailable CRL/OCSP and MFA.
- Standard/admin users, concurrent users, browser session changes, competing
  VPNs/security agents, firewall/resolver drift and restricted management access.
- IPv4-only and dual-stack underlay; prove non-loopback IPv6 is denied by this
  release. IPv6 application tunnels are not implemented and must be rejected.
- Ethernet/Wi-Fi switches, NAT/MTU limits, captive/offline networks, suspend,
  clock drift, process death/stall, filter loss, reboot and recovery.
- Admission pending/denied, native SA without matching gateway evidence,
  assertion tampering/replay, route/DNS leakage and packet capture throughout
  failover. A successful ping or CLI status alone is insufficient evidence.

Alpine/OpenRC, non-systemd systems, WSL/containers, immutable/atomic Linux
images, 32-bit/other architectures, macOS before 14 and unsupported patched Mac
hardware are outside the current adapter/install profile. Any requested use of
these requires a separate implementation and test plan. Desktop variants and
Linux derivatives do not inherit acceptance automatically.

Publish a support list only from reviewed passing rows, naming the exact
tested profile and known limitations. Functional compatibility never closes
hardware attestation, per-process isolation, boot containment or production
HA/recovery gates by itself.
