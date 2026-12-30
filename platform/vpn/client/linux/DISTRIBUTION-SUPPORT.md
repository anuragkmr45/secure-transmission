# Linux distribution commissioning and test matrix

Evidence reviewed: 24 October 2026. These are **prepared acceptance profiles**,
not a claim that these operating-system images passed native acceptance. The
same IPv4 strongSwan/XFRM/nftables/systemd-resolved adapter serves these families.
Each selected image must pass target preflight and the complete tester guide.
Production mode remains blocked by the absent Linux hardware-key attestation
and the other release gates in the readiness review.

| Family | Prepared image candidates | Resolver/network preparation | Qualification status |
| --- | --- | --- | --- |
| Ubuntu | 22.04, 24.04, 26.04 LTS; 26.10 interim | Explicit resolved stub profile; one NetworkManager or networkd owner | Source/fixture checked; native image tests outstanding |
| Debian | 12, 13 | Provision `systemd-resolved`; select modern charon-systemd/swanctl backend | Source/fixture checked; native image tests outstanding |
| Linux Mint | Ubuntu-based 21.x, 22.x | Do not infer DNS behavior from Ubuntu base; commission resolved explicitly | Source/fixture checked; native image tests outstanding |
| Fedora | 43, 44 | Resolved is normally available; explicit NetworkManager and retained-firewalld profile still required | Source/fixture checked; native image tests outstanding |
| RHEL | 9.x, 10.x, exact minor approved | Resolved exception requires explicit vendor/customer review | Production/vendor-SLA profile blocked pending approval; isolated acceptance candidate only |
| Rocky Linux, AlmaLinux | 9.x, 10.x, current supported minor | Independently review packages, resolver support, SELinux and vendor commitments | Same explicit approval gate; no inherited RHEL acceptance claim |
| openSUSE Leap | 16.0 | Provision resolved and exactly one reviewed network owner; reconcile netconfig/wicked before installation | Source/fixture checked; native image tests outstanding |
| Arch Linux; openSUSE Tumbleweed | Pinned rolling snapshot | Provision/enable resolved and its stub; freeze exact package/kernel manifest | Source/fixture checked; requalify every updated snapshot |

Unknown derivatives and future releases fail preflight instead of inheriting
support from `ID_LIKE`. LMDE is not silently treated as Ubuntu Mint. Add an
explicitly reviewed profile and repeat qualification before using these images.
Fedora 45 and Leap 16.1 are not included in the candidate allowlist at this review.

Ubuntu's [release table](https://wiki.ubuntu.com/Releases), Debian's
[release index](https://www.debian.org/releases/), Mint's
[release table](https://www.linuxmint.com/download_all.php), Fedora's
[44 release announcement](https://fedoramagazine.org/announcing-fedora-linux-44/),
openSUSE's [Leap 16.0 page](https://get.opensuse.org/leap/16.0), Rocky's
[release notes](https://docs.rockylinux.org/latest/releases/) and AlmaLinux's
[release notes](https://wiki.almalinux.org/release-notes/) identify the respective
release families. Recheck vendor lifecycle status when building the offline image.

RHEL 9.8 explicitly lists resolved as an unsupported Technology Preview in its
[technology previews](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/9.8_release_notes/technology-previews).
The [RHEL 10.0 release notes](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/10.0_release_notes/new-features-and-enhancements)
also describe it as a Technology Preview. Verify the exact later minor and each
clone's vendor policy separately. Passing this client's acceptance preflight
does not establish a vendor-supported production DNS stack.

## Offline package and executable inventory

Use the approved offline package repository/media, its signatures and dependency
closure. The client installer never runs apt, dnf, zypper or pacman and never
changes the distribution's resolver/firewall owner automatically.

| Distribution family | Package inventory to resolve on the exact image |
| --- | --- |
| Debian/Ubuntu/Mint | `charon-systemd`, `strongswan-swanctl`, required strongSwan plugins, `nftables`, `iproute2`, `systemd-resolved`, `openssl`, `nodejs`, GNU coreutils/bash |
| Fedora | `strongswan` and its chosen systemd/VICI components, `nftables`, `iproute`, `systemd-resolved`, `openssl`, Node.js, GNU coreutils/bash; keep reviewed SELinux/firewalld policies |
| RHEL/Rocky/Alma | Customer-approved signed source for strongSwan/VICI and resolved, `nftables`, `iproute`, OpenSSL and Node.js; record repository/vendor support and SELinux policy decisions |
| openSUSE | `strongswan` with swanctl/VICI components, `nftables`, `iproute2`, resolved/resolvectl component, OpenSSL and Node.js; confirm exact split-package names from the chosen repository |
| Arch | `strongswan`, `nftables`, `iproute2`, `systemd`, `openssl`, `nodejs`, coreutils/bash; enable/configure the included resolved component |

The names are inventory inputs, not an automatic package installation script.
Pin the actual package versions and architectures after dependency resolution.
Debian documents [charon-systemd](https://packages.debian.org/stable/net/charon-systemd);
upstream describes the distinct
[swanctl and legacy starter packages](https://docs.strongswan.org/docs/latest/install/install.html).
Fedora publishes its [strongSwan package files](https://packages.fedoraproject.org/pkgs/strongswan/strongswan/fedora-44.html),
and Arch publishes its [package inventory](https://archlinux.org/packages/extra/x86_64/strongswan/files/).

The privileged adapter intentionally uses these absolute executable paths:

```text
/usr/bin/node                  Node.js 22+ (test the exact crypto/runtime build)
/usr/sbin/nft                  nftables
/usr/sbin/ip                   iproute2
/usr/sbin/swanctl              strongSwan
/usr/bin/resolvectl            systemd-resolved client
/usr/bin/openssl               OpenSSL 3
/usr/bin/systemctl             systemd
/usr/sbin/NetworkManager       only for the NetworkManager profile
```

Standard trusted merged-usr symlinks are allowed for executable layout. The
installer fails on a missing required path; it does not run a different program
from an inherited PATH or create aliases. Where the distribution package uses
another path, commission a reviewed release adjustment and repeat tests. Use
`command -v`, `readlink -f` and the package manager's file-ownership query on the
target to explain layout differences. Do not copy an unrelated binary into place.

## Prepared resolver and network ownership profile

Configure this through the customer image process before client installation.
Keep a console available. Changes to the resolver or network owner are separate
administrative actions requiring the image owner's review.

1. Run a full systemd Linux host on x64 or arm64. Containers, WSL, non-systemd
   systems, immutable images requiring an unreviewed overlay and other CPU
   architectures are outside this package's target acceptance.
2. Start `systemd-resolved.service` with a commissioned non-root service UID.
   `/etc/resolv.conf` must expose only `nameserver 127.0.0.53`; the standard
   `/run/systemd/resolve/stub-resolv.conf` symlink is appropriate. Disable public
   fallback DNS in the image's reviewed resolver policy and provision exact
   bootstrap resolver IPv4 addresses if name resolution is needed before IKE.
   Record `systemctl show systemd-resolved --property=MainPID` and inspect the
   process's actual numeric UID, then set `native.resolverUid` to that value.
   Configure `native.userUid` to a real local desktop account. This package
   intentionally does not guess either UID or provision a user.
3. Select exactly one active owner: NetworkManager or systemd-networkd.
   For NetworkManager, its effective `NetworkManager --print-config` must include:

   ```ini
   [main]
   dns=systemd-resolved
   [keyfile]
   unmanaged-devices=interface-name:stxfrm0
   ```

   Merge with existing reviewed configuration; do not discard other required
   entries. Strict unmanaged configuration must name the commissioned interface
   and must have no overriding `except:` selector. Upstream documents these
   settings in [NetworkManager.conf](https://networkmanager.dev/docs/api/latest/NetworkManager.conf.html).
   Fedora's [resolved change](https://fedoraproject.org/wiki/Changes/systemd-resolved)
   explains its default integration; Arch describes its
   [explicit stub setup](https://wiki.archlinux.org/title/Systemd-resolved).
4. For networkd instead, commission this exact-interface exclusion in
   `/etc/systemd/network/00-secure-transmission-unmanaged.network`:

   ```ini
   [Match]
   Name=stxfrm0
   [Link]
   Unmanaged=yes
   ```

   Check networkd's first-match precedence against all existing network files.
   The installer checks the designated file, but cannot prove arbitrary
   competing image policies. See upstream
   [systemd.network](https://freedesktop.org/software/systemd/man/latest/systemd.network.html).
   Active or enabled wicked, connman and dhcpcd are rejected by preflight until
   the image owner reconciles them. Ifupdown-only images need a reviewed owner
   profile before using this installer.
5. Preload and persist the `xfrm_interface` kernel component through the image's
   module policy. The preflight requires `/sys/module/xfrm_interface` and runs a
   check-only validation of the complete nft policy. It does not load a kernel
   module, create an interface or commit firewall rules.

## Dedicated IKE daemon and retained firewalls

Use exactly one active reviewed `strongswan.service`,
`strongswan-swanctl.service` or `charon-systemd.service`, with a root-owned VICI
socket that is not group/world writable. Set the exact socket in
`native.viciSocketPath`; do not assume the example's `/run/charon/charon.vici`
matches an RPM package's default `/run/strongswan` layout. Disable unreviewed
automatic route installation in the commissioned strongSwan configuration.

The daemon must be dedicated to this client. Native loading checks reject
foreign connections or SAs before running swanctl's reconciliations. These
commands can remove other loaded connections/keys, so a shared corporate VPN
daemon is outside this profile. The client stages its local key, leaf and each
validated intermediate/root certificate in protected `private`, `x509` and
`x509ca` subdirectories relative to its generated configuration. This matches
the [swanctl directory contract](https://docs.strongswan.org/docs/latest/swanctl/swanctlDir.html)
and makes issuer certificates available for sending the IKE certificate chain.

Keep mandatory access controls enabled. SELinux/AppArmor policy must permit the
reviewed service to use its protected state/key paths, VICI, XFRM, nftables and
resolved. Reconcile a denied operation with the image owner; acceptance must
not be passed by turning off the mandatory access control policy.

Preflight rejects active/enabled UFW, a generic `nftables.service` that may flush
the complete ruleset, and the legacy strongSwan starter service. It does not
disable them. Customer image policy must resolve ownership before proceeding.
Retained firewalld requires `FirewallBackend=nftables` explicitly in its config,
an observed dedicated `firewalld` nft table and `NftablesFlowtable=off` or absent.
All observed nft flowtables are rejected pending a separate offload design.
The [firewalld configuration reference](https://firewalld.org/documentation/man-pages/firewalld.conf.html)
defines backend and fast-path behavior, and its
[nftables backend design](https://firewalld.org/2018/07/nftables-backend) explains
table isolation and interaction with other filtering chains. Firewalld can still
deny traffic permitted by the client; commission exact IKE/control/XFRM permits
and test reload/stop/reboot. No firewall is automatically disabled.

## Preflight, installation and image acceptance

Before installation, from the authenticated source root and target root console:

```sh
/usr/bin/node client/linux/bin/preflight.mjs \
  /secure/client.json /secure/linux-bootstrap.json
```

The JSON report lists each blocking requirement and profile warnings. It reads
target files, service metadata, VICI inventories and the nft ruleset, and runs
`nft --check`; it commits no network/service changes. The installer repeats it
and validates protected destination ancestors before its first mutation. It
refuses existing controlled package/config/unit/drop-in files or nonempty state,
untrusted-writable parents and symlink aliases under its installation paths.

Install using the command in [README.md](README.md). Along with the two client
units, the installer adds `90-secure-transmission-baseline.conf` under the
selected network and IKE units' `/etc/systemd/system/UNIT.service.d/` directories.
The `Requires` plus `After` dependencies make failure of the deny baseline block
ordinary service startup. Existing services are not disabled or restarted by
adding these dependencies. Early initramfs networking, other boot paths and
runtime privileged tampering still require target packet-level evidence.

Run the complete [customer acceptance guide](../../deploy/testing/README.md),
then add an image-specific record containing OS release/snapshot, architecture,
kernel, package signatures/versions, Node/OpenSSL algorithms, module/crypto
plugins, actual service names/UIDs, VICI path, effective DNS/manager/firewall/MAC
policy, reboot captures and acceptance results. Include cold boot and deliberate
baseline failure, resolved restart, NetworkManager/networkd restart, firewalld
reload, DHCP address change, Wi-Fi/Ethernet change, suspend/resume, intermediate
CA chains, session expiry during existing TCP/UDP transfers, process kill and
kernel/interface/route tampering. A profile becomes an accepted image only after
the responsible testers sign its evidence; source fixtures alone do not do so.
