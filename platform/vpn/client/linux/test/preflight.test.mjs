import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { assessLinuxPreflight, collectLinuxPreflight, distributionProfile, parseOsRelease, validateInstallDestinations } from '../src/preflight.mjs';

const plan = JSON.parse(await readFile(new URL('../linux-bootstrap.example.json', import.meta.url), 'utf8'));
function observed(overrides = {}) {
  return { os: { id: 'ubuntu', version: '24.04' }, host: 'linux', root: true, architecture: 'x64', nodeMajor: 22,
    systemd: true, container: false, resolvedActive: true, resolverUid: plan.resolverUid,
    stubNameservers: ['127.0.0.53'], desktopUidPresent: true, xfrmAvailable: true, nftCheck: true, nftReadable: true,
    viciProtected: true, viciResponsive: true, dedicatedVici: true, swanUnits: ['strongswan.service'], networkUnits: ['NetworkManager.service'],
    conflictingUnits: [], networkManagerConfig: `[main]\ndns=systemd-resolved\n[keyfile]\nunmanaged-devices=interface-name:${plan.tunnelInterface}\n`,
    firewalldActive: false, flowtablePresent: false, ...overrides };
}

test('prepared common distro profiles never imply target or production acceptance', () => {
  for (const [id, version] of [['ubuntu', '26.04'], ['ubuntu', '26.10'], ['debian', '13'], ['linuxmint', '22.3'],
    ['fedora', '44'], ['rhel', '9.8'], ['rocky', '10.2'], ['almalinux', '9.8'], ['opensuse-leap', '16.0'], ['arch', ''], ['opensuse-tumbleweed', '20261020']]) {
    const result = assessLinuxPreflight(plan, observed({ os: { id, version } }));
    assert.equal(result.ready, true, `${id} ${version}`);
    assert.equal(result.distribution.targetAccepted, false);
    assert.equal(result.distribution.productionReady, false);
    if (['rhel', 'rocky', 'almalinux'].includes(id)) assert.match(result.warnings.join(' '), /vendor\/customer approval/u);
  }
  assert.equal(distributionProfile({ id: 'fedora', version: '45' }).recognized, false);
  assert.equal(distributionProfile({ id: 'unknown-ubuntu-clone', version: '24.04' }).recognized, false);
});

test('os-release parser treats data as data without shell expansion or inherited ID claims', () => {
  assert.deepEqual(parseOsRelease('ID=debian\nVERSION_ID="13"\nPRETTY_NAME="Debian GNU/Linux 13 (trixie)"\n'),
    { id: 'debian', version: '13', name: 'Debian GNU/Linux 13 (trixie)' });
  assert.equal(parseOsRelease('ID_LIKE=ubuntu\nVERSION_ID="$(danger)"\n').id, 'unknown');
});

test('preflight accepts explicit networkd ownership without changing resolver choices', () => {
  const result = assessLinuxPreflight(plan, observed({ networkUnits: ['systemd-networkd.service'],
    networkdConfig: `[Match]\nName=${plan.tunnelInterface}\n[Link]\nUnmanaged=yes\n` }));
  assert.equal(result.ready, true);
  assert.deepEqual(result.requiredOrderingUnits, ['systemd-networkd.service', 'strongswan.service']);
});

for (const [name, overrides, code] of [
  ['wrong resolved service UID', { resolverUid: plan.resolverUid + 1 }, 'LINUX_RESOLVER_IDENTITY'],
  ['extra direct DNS fallback', { stubNameservers: ['127.0.0.53', '1.1.1.1'] }, 'LINUX_RESOLVER_STUB_REQUIRED'],
  ['missing local user', { desktopUidPresent: false }, 'LINUX_DESKTOP_UID_MISSING'],
  ['container', { container: true }, 'LINUX_SYSTEMD_HOST_REQUIRED'],
  ['unknown CPU', { architecture: 'ppc64' }, 'LINUX_HOST_UNSUPPORTED'],
  ['missing XFRM kernel component', { xfrmAvailable: false }, 'LINUX_XFRM_UNAVAILABLE'],
  ['unreadable nft ruleset', { nftReadable: false }, 'LINUX_NFT_INSPECTION_FAILED'],
  ['existing deny table', { existingClientTable: true }, 'LINUX_EXISTING_CLIENT_RULESET'],
  ['old nft kernel', { nftCheck: false }, 'LINUX_NFT_CAPABILITY_MISSING'],
  ['inactive VICI', { viciResponsive: false }, 'LINUX_VICI_UNAVAILABLE'],
  ['foreign VICI connection', { dedicatedVici: false }, 'LINUX_VICI_NOT_DEDICATED'],
  ['multiple IKE owners', { swanUnits: ['strongswan.service', 'charon-systemd.service'] }, 'LINUX_SWAN_UNIT_AMBIGUOUS'],
  ['no reviewed manager', { networkUnits: [] }, 'LINUX_NETWORK_OWNER_AMBIGUOUS'],
  ['ruleset-flushing service', { conflictingUnits: ['nftables.service'] }, 'LINUX_SERVICE_CONFLICT'],
  ['NetworkManager auto DNS', { networkManagerConfig: `[keyfile]\nunmanaged-devices=interface-name:${plan.tunnelInterface}\n` }, 'LINUX_NETWORKMANAGER_PROFILE'],
  ['NetworkManager except override', { networkManagerConfig: `[main]\ndns=systemd-resolved\n[keyfile]\nunmanaged-devices=interface-name:${plan.tunnelInterface};except:interface-name:st*\n` }, 'LINUX_NETWORKMANAGER_PROFILE'],
  ['flow offload', { flowtablePresent: true }, 'LINUX_FIREWALL_FASTPATH_UNREVIEWED'],
  ['firewalld iptables backend', { firewalldActive: true, firewalldConfig: 'FirewallBackend=iptables\n', firewalldNftTable: true }, 'LINUX_FIREWALLD_PROFILE'],
]) {
  test(`preflight blocks ${name} before mutation`, () => {
    const result = assessLinuxPreflight(plan, observed(overrides));
    assert.equal(result.ready, false);
    assert.ok(result.errors.some((entry) => entry.code === code));
  });
}

test('firewalld coexistence requires explicit nft profile and warns about independent denies', () => {
  const result = assessLinuxPreflight(plan, observed({ firewalldActive: true,
    firewalldConfig: 'FirewallBackend=nftables\nNftablesFlowtable=off\n', firewalldNftTable: true }));
  assert.equal(result.ready, true);
  assert.match(result.warnings.join(' '), /reload\/stop\/reboot/u);
});

test('target collector executes only inspected commands and nft check, using actual resolved PID UID', async () => {
  const calls = [];
  const files = new Map([
    ['/etc/os-release', 'ID=debian\nVERSION_ID="13"\n'], ['/proc/42/status', `Name:\tsystemd-resolve\nUid:\t${plan.resolverUid}\t${plan.resolverUid}\t${plan.resolverUid}\t${plan.resolverUid}\n`],
    ['/etc/passwd', `tester:x:${plan.userUid}:${plan.userUid}:Tester:/home/tester:/bin/bash\n`],
    ['/etc/resolv.conf', 'nameserver 127.0.0.53\n'], ['/proc/sys/kernel/osrelease', '6.12.0-amd64\n'],
  ]);
  const filesystem = {
    async readFile(path) { if (files.has(path)) return files.get(path); throw Object.assign(new Error('absent'), { code: 'ENOENT' }); },
    async access(path) { if (!['/run/systemd/system', '/sys/module/xfrm_interface'].includes(path)) throw new Error('absent'); },
    async lstat(path) { assert.equal(path, plan.viciSocketPath); return { isSocket: () => true, uid: 0, mode: 0o140600 }; },
  };
  const run = async (command, args, options) => {
    calls.push([command, args, options]);
    if (command === '/usr/bin/systemctl') {
      const unit = args.at(-1); const active = ['systemd-resolved.service', 'strongswan.service', 'NetworkManager.service'].includes(unit);
      return { code: 0, stdout: `LoadState=loaded\nActiveState=${active ? 'active' : 'inactive'}\nUnitFileState=${active ? 'enabled' : 'disabled'}\nMainPID=${unit === 'systemd-resolved.service' ? 42 : 43}\n` };
    }
    if (command.endsWith('/NetworkManager')) return { code: 0, stdout: observed().networkManagerConfig };
    if (command.endsWith('/swanctl')) { assert.ok(['--stats', '--list-conns', '--list-sas'].includes(args[0])); return { code: 0, stdout: 'stats reply {}' }; }
    if (args.includes('--check')) { assert.match(options.stdin, /flags timeout/u); return { code: 0, stdout: '' }; }
    assert.deepEqual(args, ['-j', 'list', 'ruleset']); return { code: 0, stdout: '{"nftables":[]}' };
  };
  const result = await collectLinuxPreflight(plan, { filesystem, run, host: 'linux', root: true, architecture: 'x64', nodeMajor: 24 });
  assert.equal(result.ready, true);
  assert.ok(calls.some(([, args]) => args.includes('--check')));
  assert.ok(calls.every(([, args]) => !args.includes('enable') && !args.includes('start') && !args.includes('flush')));
});

function destinationFilesystem(entries = {}) {
  const directories = new Map(['/opt', '/etc', '/etc/systemd', '/etc/systemd/system', '/var', '/var/lib', '/run']
    .map((path) => [path, { uid: 0, mode: 0o755 }]));
  for (const [path, metadata] of Object.entries(entries)) directories.set(path, metadata);
  return {
    async lstat(path) { const entry = directories.get(path); if (!entry) throw Object.assign(new Error('absent'), { code: 'ENOENT' });
      return { isDirectory: () => !entry.file, isSymbolicLink: () => !!entry.symlink, ...entry }; },
    async readdir(path) { return directories.get(path)?.children ?? []; },
  };
}

test('first installation accepts trusted standard parents without inspecting merged-usr aliases', async () => {
  assert.equal(await validateInstallDestinations(['NetworkManager.service', 'strongswan.service'], destinationFilesystem()), true);
});

for (const [name, entries] of [
  ['symlink config directory', { '/etc/secure-transmission': { uid: 0, mode: 0o755, symlink: true } }],
  ['writable /opt', { '/opt': { uid: 0, mode: 0o777 } }],
  ['untrusted unit parent', { '/etc/systemd/system': { uid: 1000, mode: 0o755 } }],
  ['existing config', { '/etc/secure-transmission': { uid: 0, mode: 0o755, children: ['client.json'] } }],
  ['existing installation', { '/opt/secure-transmission-client': { uid: 0, mode: 0o755 } }],
  ['existing unit', { '/etc/systemd/system/secure-transmission-client.service': { uid: 0, mode: 0o644, file: true } }],
  ['symlink service drop-in directory', { '/etc/systemd/system/strongswan.service.d': { uid: 0, mode: 0o755, symlink: true } }],
]) test(`first installation rejects ${name} without changing it`, async () => {
  await assert.rejects(validateInstallDestinations(['NetworkManager.service', 'strongswan.service'], destinationFilesystem(entries)), /Installation path|First installation/u);
});
