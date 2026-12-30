import { execFile } from 'node:child_process';
import * as fs from 'node:fs/promises';
import { posix } from 'node:path';
import { promisify } from 'node:util';
import { compileNftables, LinuxPlatformError, runNative, validateLinuxPlan, verifyDedicatedVici } from './platform.mjs';

const execFileAsync = promisify(execFile);
const SWAN_UNITS = ['strongswan.service', 'strongswan-swanctl.service', 'charon-systemd.service'];
const NETWORK_UNITS = ['NetworkManager.service', 'systemd-networkd.service'];
const CONFLICT_UNITS = ['wicked.service', 'connman.service', 'dhcpcd.service', 'strongswan-starter.service', 'ufw.service', 'nftables.service'];
const UNITS = ['systemd-resolved.service', 'firewalld.service', ...SWAN_UNITS, ...NETWORK_UNITS, ...CONFLICT_UNITS];
const PREPARED_VERSIONS = { ubuntu: /^(?:22\.04|24\.04|26\.04|26\.10)$/u, debian: /^(?:12|13)(?:\.|$)/u,
  linuxmint: /^(?:21|22)(?:\.|$)/u, fedora: /^(?:43|44)$/u, rhel: /^(?:9|10)(?:\.|$)/u,
  rocky: /^(?:9|10)(?:\.|$)/u, almalinux: /^(?:9|10)(?:\.|$)/u, 'opensuse-leap': /^16\.0$/u };

function fail(condition, code, message) { if (!condition) throw new LinuxPlatformError(code, message); }

export function parseOsRelease(text) {
  const values = {};
  for (const line of text.split(/\r?\n/u)) {
    const match = /^([A-Z_]+)=(?:"([^"\\]*)"|'([^']*)'|([a-zA-Z0-9._ -]*))$/u.exec(line);
    if (match) values[match[1]] = match[2] ?? match[3] ?? match[4];
  }
  return { id: values.ID ?? 'unknown', version: values.VERSION_ID ?? '', name: values.PRETTY_NAME ?? values.ID ?? 'unknown' };
}

export function distributionProfile(os) {
  const rolling = os.id === 'arch' || os.id === 'opensuse-tumbleweed';
  const recognized = rolling || !!PREPARED_VERSIONS[os.id]?.test(os.version);
  const vendorApprovalRequired = ['rhel', 'rocky', 'almalinux'].includes(os.id);
  return { ...os, recognized, rolling, profile: 'prepared-systemd-resolved-ipv4', targetAccepted: false,
    productionReady: false, vendorApprovalRequired };
}

function ini(text) {
  const result = {}; let section = '';
  for (const raw of text.split(/\r?\n/u)) {
    const line = raw.trim();
    if (!line || /^[#;]/u.test(line)) continue;
    const header = /^\[([^\]]+)\]$/u.exec(line);
    if (header) { section = header[1]; result[section] ??= {}; continue; }
    const value = /^([^=]+)=(.*)$/u.exec(line);
    if (value) (result[section] ??= {})[value[1].trim()] = value[2].trim();
  }
  return result;
}

export function assessLinuxPreflight(plan, observation) {
  const errors = []; const warnings = [];
  const check = (condition, code, message) => { if (!condition) errors.push({ code, message }); };
  const distribution = distributionProfile(observation.os);
  check(distribution.recognized, 'LINUX_DISTRIBUTION_UNREVIEWED', 'This release is outside the prepared distribution matrix; review and qualify its image first.');
  if (distribution.rolling) warnings.push('Record the exact rolling snapshot, kernel and package versions; rerun qualification after updates.');
  if (distribution.vendorApprovalRequired) warnings.push('RHEL/clone resolved profile requires explicit vendor/customer approval. RHEL 9.8 and 10.0 release notes describe systemd-resolved as an unsupported Technology Preview; verify vendor support for the exact chosen major/minor. This is an acceptance-only exception, without a production SLA claim.');
  check(observation.host === 'linux' && observation.root === true && ['x64', 'arm64'].includes(observation.architecture), 'LINUX_HOST_UNSUPPORTED', 'Use a root console on a full x64/arm64 Linux systemd host.');
  check(observation.systemd === true && observation.container === false, 'LINUX_SYSTEMD_HOST_REQUIRED', 'Container, WSL and non-systemd images are outside this endpoint profile.');
  check(observation.nodeMajor >= 22, 'LINUX_NODE_VERSION', 'Commission an existing Node.js 22+ runtime at /usr/bin/node.');
  check(observation.resolvedActive && observation.resolverUid === plan.resolverUid, 'LINUX_RESOLVER_IDENTITY', 'systemd-resolved must be active under the exact commissioned non-root resolver UID.');
  check(observation.stubNameservers?.length === 1 && observation.stubNameservers[0] === '127.0.0.53', 'LINUX_RESOLVER_STUB_REQUIRED', '/etc/resolv.conf must use only the active systemd-resolved 127.0.0.53 stub.');
  check(observation.desktopUidPresent === true, 'LINUX_DESKTOP_UID_MISSING', 'The commissioned desktop UID must identify a local non-root account.');
  check(observation.xfrmAvailable === true, 'LINUX_XFRM_UNAVAILABLE', 'Preload/commission the xfrm_interface kernel component through the approved OS process.');
  check(observation.nftCheck === true, 'LINUX_NFT_CAPABILITY_MISSING', 'The installed nftables/kernel must accept the complete inet/concatenation/timeout policy in check-only mode.');
  check(observation.nftReadable === true, 'LINUX_NFT_INSPECTION_FAILED', 'The complete current nftables ruleset must be readable before firewall ownership can be checked.');
  check(observation.existingClientTable !== true, 'LINUX_EXISTING_CLIENT_RULESET', 'A client firewall table already exists; preserve containment and use the approved interrupted-install/recovery procedure instead of first installation.');
  check(observation.viciProtected && observation.viciResponsive, 'LINUX_VICI_UNAVAILABLE', 'Provide a root-owned protected active VICI socket and responsive swanctl daemon.');
  check(observation.dedicatedVici === true, 'LINUX_VICI_NOT_DEDICATED', 'Use a dedicated VICI daemon with no foreign connections or IKE SAs; the swanctl loaders reconcile the whole daemon.');
  check(observation.swanUnits.length === 1, 'LINUX_SWAN_UNIT_AMBIGUOUS', 'Exactly one reviewed strongSwan systemd unit must own the active VICI daemon.');
  check(observation.networkUnits.length === 1, 'LINUX_NETWORK_OWNER_AMBIGUOUS', 'Use exactly one reviewed active NetworkManager or systemd-networkd owner.');
  check(observation.conflictingUnits.length === 0, 'LINUX_SERVICE_CONFLICT', `Conflicting active/enabled services must be reconciled by the image owner: ${observation.conflictingUnits.join(', ') || 'none'}.`);
  if (observation.networkUnits.includes('NetworkManager.service')) {
    const config = ini(observation.networkManagerConfig ?? '');
    const unmanaged = (config.keyfile?.['unmanaged-devices'] ?? '').split(/[;,]/u).map((entry) => entry.trim());
    check(config.main?.dns === 'systemd-resolved' && unmanaged.includes(`interface-name:${plan.tunnelInterface}`)
      && unmanaged.every((entry) => !entry.startsWith('except:')), 'LINUX_NETWORKMANAGER_PROFILE', 'Effective NetworkManager config must explicitly select systemd-resolved and strictly leave the tunnel interface unmanaged.');
  }
  if (observation.networkUnits.includes('systemd-networkd.service')) {
    const config = ini(observation.networkdConfig ?? '');
    check(config.Match?.Name === plan.tunnelInterface && config.Link?.Unmanaged === 'yes', 'LINUX_NETWORKD_PROFILE', 'Commission /etc/systemd/network/00-secure-transmission-unmanaged.network with the exact tunnel Name and Link Unmanaged=yes; verify first-match precedence.');
  }
  check(!observation.flowtablePresent, 'LINUX_FIREWALL_FASTPATH_UNREVIEWED', 'Remove/review nft flowtable offload through the image owner before endpoint qualification.');
  if (observation.firewalldActive) {
    const config = ini(observation.firewalldConfig ?? '')[''] ?? {};
    check(config.FirewallBackend === 'nftables' && observation.firewalldNftTable === true
      && ['off', undefined].includes(config.NftablesFlowtable), 'LINUX_FIREWALLD_PROFILE', 'Active firewalld requires an explicit nftables backend, its observed dedicated table, and flowtables off.');
    warnings.push('Retained firewalld policies may also deny traffic: commission exact gateway/control and XFRM return permits, then test reload/stop/reboot without a ruleset flush.');
  }
  return { ready: errors.length === 0, distribution, errors, warnings,
    requiredOrderingUnits: [...observation.networkUnits, ...observation.swanUnits] };
}

export async function runPreflightCommand(command, args, options = {}) {
  if (command !== '/usr/bin/systemctl' && command !== '/usr/sbin/NetworkManager') return runNative(command, args, options);
  fail(command === '/usr/bin/systemctl' ? args[0] === 'show' : args.length === 1 && args[0] === '--print-config', 'LINUX_PREFLIGHT_COMMAND', 'Only read-only preflight commands are accepted.');
  try {
    const result = await execFileAsync(command, args, { cwd: '/', env: { PATH: '/usr/sbin:/usr/bin:/sbin:/bin', LANG: 'C', LC_ALL: 'C' }, timeout: 10000, maxBuffer: 1024 * 1024 });
    return { code: 0, stdout: result.stdout, stderr: result.stderr };
  } catch (error) { return { code: typeof error.code === 'number' ? error.code : 1, stdout: '', stderr: '' }; }
}

export async function collectLinuxPreflight(input, { filesystem = fs, run = runPreflightCommand, host = process.platform,
  root = process.getuid?.() === 0, architecture = process.arch, nodeMajor = Number(process.versions.node.split('.')[0]) } = {}) {
  const plan = validateLinuxPlan(input, Date.now(), { bootstrap: true });
  fail(host === 'linux' && root, 'LINUX_ROOT_REQUIRED', 'Run read-only target preflight as root on the intended Linux endpoint.');
  const read = async (path) => { try { return await filesystem.readFile(path, 'utf8'); } catch { return ''; } };
  const exists = async (path) => { try { await filesystem.access(path); return true; } catch { return false; } };
  const units = {};
  await Promise.all(UNITS.map(async (unit) => {
    const response = await run('/usr/bin/systemctl', ['show', '--property=LoadState', '--property=ActiveState', '--property=MainPID', '--property=UnitFileState', unit]);
    units[unit] = ini(response.stdout)[''] ?? {};
  }));
  const active = (unit) => units[unit]?.ActiveState === 'active';
  const enabled = (unit) => /^(?:enabled|enabled-runtime|linked|linked-runtime)$/u.test(units[unit]?.UnitFileState ?? '');
  let resolverUid = null;
  const pid = units['systemd-resolved.service']?.MainPID;
  if (/^[1-9][0-9]{0,9}$/u.test(pid ?? '')) resolverUid = Number((await read(`/proc/${pid}/status`)).match(/^Uid:\s+(\d+)/mu)?.[1] ?? NaN);
  let viciProtected = false;
  try { const info = await filesystem.lstat(plan.viciSocketPath); viciProtected = info.isSocket() && info.uid === 0 && (info.mode & 0o022) === 0; } catch {}
  let viciResponsive = false; let dedicatedVici = false; let nftCheck = false; let nftReadable = false; let rules = [];
  try { viciResponsive = (await run('/usr/sbin/swanctl', ['--stats', '--raw', '--uri', `unix://${plan.viciSocketPath}`])).code === 0; } catch {}
  try {
    for (const [command, event] of [['--list-conns', 'list-conns'], ['--list-sas', 'list-sa']]) {
      const response = await run('/usr/sbin/swanctl', [command, '--raw', '--uri', `unix://${plan.viciSocketPath}`]);
      fail(response.code === 0, 'LINUX_VICI_UNAVAILABLE', 'VICI inventory is unavailable.');
      verifyDedicatedVici(response.stdout, event);
    }
    dedicatedVici = true;
  } catch {}
  try { const result = await run('/usr/sbin/nft', ['-j', 'list', 'ruleset']); if (result.code === 0) { rules = JSON.parse(result.stdout).nftables; nftReadable = Array.isArray(rules); if (!nftReadable) rules = []; } } catch {}
  // Check only: this sends no committed ruleset changes to the target kernel.
  try { nftCheck = (await run('/usr/sbin/nft', ['--check', '--file', '-'], { stdin: compileNftables(plan, { existing: rules.some((entry) => entry.table?.name === 'secure_transmission_client') }) })).code === 0; } catch {}
  const networkUnits = NETWORK_UNITS.filter(active);
  const nm = networkUnits.includes('NetworkManager.service') ? await run('/usr/sbin/NetworkManager', ['--print-config']) : null;
  const kernel = await read('/proc/sys/kernel/osrelease');
  return assessLinuxPreflight(plan, {
    os: parseOsRelease(await read('/etc/os-release')), host, root, architecture, nodeMajor,
    systemd: await exists('/run/systemd/system'), container: /microsoft|wsl/iu.test(kernel) || await exists('/run/.containerenv') || await exists('/.dockerenv') || !!(await read('/run/systemd/container')).trim(),
    resolvedActive: active('systemd-resolved.service'), resolverUid,
    stubNameservers: [...(await read('/etc/resolv.conf')).matchAll(/^\s*nameserver\s+(\S+)\s*(?:#.*)?$/gmu)].map((match) => match[1]),
    desktopUidPresent: (await read('/etc/passwd')).split('\n').some((line) => Number(line.split(':')[2]) === plan.userUid),
    xfrmAvailable: await exists('/sys/module/xfrm_interface'), nftCheck, nftReadable, viciProtected, viciResponsive, dedicatedVici,
    swanUnits: SWAN_UNITS.filter(active), networkUnits,
    conflictingUnits: CONFLICT_UNITS.filter((unit) => active(unit) || enabled(unit)),
    networkManagerConfig: nm?.code === 0 ? nm.stdout : '', networkdConfig: await read('/etc/systemd/network/00-secure-transmission-unmanaged.network'),
    firewalldActive: active('firewalld.service'), firewalldConfig: await read('/etc/firewalld/firewalld.conf'),
    firewalldNftTable: rules.some((entry) => entry.table?.name === 'firewalld'), flowtablePresent: rules.some((entry) => !!entry.flowtable),
    existingClientTable: rules.some((entry) => entry.table?.name === 'secure_transmission_client'),
  });
}

export async function validateInstallDestinations(orderingUnits, filesystem = fs) {
  fail(orderingUnits.length === 2 && orderingUnits.every((unit) => [...NETWORK_UNITS, ...SWAN_UNITS].includes(unit)), 'LINUX_ORDERING_UNIT_INVALID', 'Only the reviewed network and strongSwan service units can receive containment ordering.');
  const emptyDirectories = ['/etc/secure-transmission', '/var/lib/secure-transmission/client', '/run/secure-transmission'];
  const freshPaths = ['/opt/secure-transmission-client', '/etc/systemd/system/secure-transmission-client.service',
    '/etc/systemd/system/secure-transmission-client-baseline.service',
    ...orderingUnits.map((unit) => `/etc/systemd/system/${unit}.d/90-secure-transmission-baseline.conf`)];
  const checked = new Set();
  for (const target of [...emptyDirectories, ...freshPaths, '/run/secure-transmission']) {
    for (let current = target; current !== '/'; current = posix.dirname(current)) {
      if (checked.has(current)) continue;
      checked.add(current);
      let info;
      try { info = await filesystem.lstat(current); } catch (error) { if (error.code === 'ENOENT') continue; throw error; }
      fail(info.isDirectory() && !info.isSymbolicLink() && info.uid === 0 && (info.mode & 0o022) === 0,
        'LINUX_INSTALL_PATH_UNTRUSTED', `Installation path must be a root-owned non-writable directory without symlink aliases: ${current}`);
      fail(!freshPaths.includes(current), 'LINUX_INSTALL_TARGET_EXISTS', `First installation refuses an existing controlled destination: ${current}`);
      if (emptyDirectories.includes(current)) fail((await filesystem.readdir(current)).length === 0, 'LINUX_INSTALL_TARGET_EXISTS', `First installation refuses existing configuration/state: ${current}`);
    }
  }
  return true;
}
