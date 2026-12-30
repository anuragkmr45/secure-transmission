#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const defaultStrongSwanUnit = 'strongswan.service';
const defaultFirewallUnit = 'secure-transmission-firewall.service';
const defaultGatewayAgentUnit = 'secure-transmission-gateway-agent.service';
const defaultXfrmInterface = 'stxfrm0';

function sha256Hex(text) {
  return createHash('sha256').update(text ?? '', 'utf8').digest('hex');
}

function parseArgs(argv) {
  const options = {
    outputDirectory: undefined,
    siteId: undefined,
    gatewayId: undefined,
    requireXfrm: false,
    timeoutMs: 5000,
    strongSwanUnit: defaultStrongSwanUnit,
    xfrmInterface: defaultXfrmInterface,
    firewallUnit: defaultFirewallUnit,
    gatewayAgentUnit: defaultGatewayAgentUnit,
  };

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--output-directory') {
      index += 1;
      if (!argv[index]) throw new Error('--output-directory requires a path');
      options.outputDirectory = resolve(argv[index]);
    } else if (arg === '--site-id') {
      index += 1;
      if (!argv[index]) throw new Error('--site-id requires a value');
      options.siteId = argv[index];
    } else if (arg === '--gateway-id') {
      index += 1;
      if (!argv[index]) throw new Error('--gateway-id requires a value');
      options.gatewayId = argv[index];
    } else if (arg === '--require-xfrm') {
      options.requireXfrm = true;
    } else if (arg === '--timeout-ms') {
      index += 1;
      const timeoutMs = Number(argv[index]);
      if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1000 || timeoutMs > 60000) {
        throw new Error('--timeout-ms must be an integer from 1000 to 60000');
      }
      options.timeoutMs = timeoutMs;
    } else if (arg === '--strongswan-unit') {
      index += 1;
      if (!argv[index]) throw new Error('--strongswan-unit requires a value');
      options.strongSwanUnit = argv[index];
    } else if (arg === '--xfrm-interface') {
      index += 1;
      if (!argv[index]) throw new Error('--xfrm-interface requires a value');
      options.xfrmInterface = argv[index];
    } else if (arg === '--require-dco' || arg === '--openvpn-unit') {
      throw new Error(`${arg} is retired with the OpenVPN/DCO production path; use --require-xfrm and --strongswan-unit`);
    } else if (arg === '--firewall-unit') {
      index += 1;
      if (!argv[index]) throw new Error('--firewall-unit requires a value');
      options.firewallUnit = argv[index];
    } else if (arg === '--gateway-agent-unit') {
      index += 1;
      if (!argv[index]) throw new Error('--gateway-agent-unit requires a value');
      options.gatewayAgentUnit = argv[index];
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }

  if (!options.outputDirectory) throw new Error('--output-directory is required');
  if (!options.siteId) throw new Error('--site-id is required');
  if (!options.gatewayId) throw new Error('--gateway-id is required');
  return options;
}

function commandSucceeded(result) {
  return result?.exitCode === 0 && result?.timedOut !== true;
}

function firstLine(text) {
  return (text ?? '').split(/\r?\n/u).find((line) => line.trim().length > 0)?.trim() ?? '';
}

function systemdState(activeResult, enabledResult) {
  const rawActive = firstLine(activeResult.stdout);
  const rawEnabled = firstLine(enabledResult.stdout);
  return {
    active: commandSucceeded(activeResult) && rawActive === 'active',
    enabled: commandSucceeded(enabledResult) && rawEnabled === 'enabled',
    rawActive: ['active', 'inactive', 'failed', 'activating'].includes(rawActive) ? rawActive : 'unknown',
    rawEnabled: ['enabled', 'disabled', 'masked', 'static'].includes(rawEnabled) ? rawEnabled : 'unknown',
  };
}

function redactCommandError(result) {
  return {
    command: result.command,
    args: result.args,
    exitCode: result.exitCode,
    timedOut: result.timedOut,
    stdoutSha256: sha256Hex(result.stdout ?? ''),
    stderrSha256: sha256Hex(result.stderr ?? ''),
    stdoutBytes: Buffer.byteLength(result.stdout ?? '', 'utf8'),
    stderrBytes: Buffer.byteLength(result.stderr ?? '', 'utf8'),
  };
}

function redactCommandResult(result) {
  return {
    ...redactCommandError(result),
    passed: commandSucceeded(result),
  };
}

function summarizeCommandMap(commandMap) {
  return Object.fromEntries(
    Object.entries(commandMap).map(([key, result]) => [key, redactCommandResult(result)]),
  );
}

function parseStrongSwanVersion(text) {
  const line = firstLine(text);
  const match = /\b(?:strongSwan(?:\s+swanctl)?|swanctl)\s+([0-9]{1,3}(?:\.[0-9]{1,4}){1,3})\b/iu.exec(line);
  return {
    version: match?.[1] ?? null,
    outputSha256: sha256Hex(text),
  };
}

function parseOpenSslVersion(text) {
  const line = firstLine(text);
  const match = /\bOpenSSL\s+([0-9]{1,3}(?:\.[0-9]{1,4}){1,3}[a-z]?)\b/iu.exec(line);
  return {
    version: match?.[1] ?? null,
    outputSha256: sha256Hex(text),
  };
}

function countNftablesObjects(nftJsonText) {
  try {
    const parsed = JSON.parse(nftJsonText);
    const nftables = Array.isArray(parsed.nftables) ? parsed.nftables : [];
    return {
      parseStatus: 'parsed',
      tables: nftables.filter((item) => item.table).length,
      chains: nftables.filter((item) => item.chain).length,
      rules: nftables.filter((item) => item.rule).length,
    };
  } catch (error) {
    return {
      parseStatus: 'unparsed',
      tables: 0,
      chains: 0,
      rules: 0,
    };
  }
}

function inspectXfrmInterface(ipLinkJsonText, expectedInterfaceName) {
  try {
    const parsed = JSON.parse(ipLinkJsonText);
    const interfaces = Array.isArray(parsed) ? parsed : [];
    const found = interfaces.find((item) => item?.ifname === expectedInterfaceName) ?? null;
    const infoKind = found?.linkinfo?.info_kind ?? found?.linkinfo?.info_data?.kind ?? null;
    return {
      parseStatus: 'parsed',
      name: expectedInterfaceName,
      observed: Boolean(found),
      infoKind: infoKind === 'xfrm' ? 'xfrm' : null,
      isXfrm: infoKind === 'xfrm',
    };
  } catch (error) {
    return {
      parseStatus: 'unparsed',
      name: expectedInterfaceName,
      observed: false,
      infoKind: null,
      isXfrm: false,
    };
  }
}

async function execCommand(command, args, { timeoutMs }) {
  return await new Promise((resolveResult) => {
    const child = execFile(command, args, { timeout: timeoutMs, windowsHide: true }, (error, stdout, stderr) => {
      resolveResult({
        command,
        args,
        exitCode: error === null ? 0 : typeof error.code === 'number' ? error.code : -1,
        timedOut: error?.killed === true && error?.signal === 'SIGTERM',
        stdout,
        stderr,
      });
    });
    child.on('error', (error) => {
      resolveResult({
        command,
        args,
        exitCode: -1,
        timedOut: false,
        stdout: '',
        stderr: error.message,
      });
    });
  });
}

async function safeReadFile(path, adapters) {
  try {
    return await adapters.readFile(path, 'utf8');
  } catch (error) {
    return `UNAVAILABLE: ${error.message}`;
  }
}

async function collectCommandMap(options, adapters) {
  const run = (command, args) => adapters.runCommand(command, args, { timeoutMs: options.timeoutMs });
  const commands = {
    hostname: await run('hostname', []),
    uname: await run('uname', ['-srvm']),
    strongSwanVersion: await run('swanctl', ['--version']),
    opensslVersion: await run('openssl', ['version', '-a']),
    xfrmState: await run('ip', ['xfrm', 'state', 'count']),
    xfrmPolicy: await run('ip', ['xfrm', 'policy', 'count']),
    xfrmInterface: await run('ip', ['-d', '-j', 'link', 'show', 'dev', options.xfrmInterface]),
    nftRuleset: await run('nft', ['-j', 'list', 'ruleset']),
    conntrackStats: await run('conntrack', ['-S']),
    firewallActive: await run('systemctl', ['is-active', options.firewallUnit]),
    firewallEnabled: await run('systemctl', ['is-enabled', options.firewallUnit]),
    gatewayAgentActive: await run('systemctl', ['is-active', options.gatewayAgentUnit]),
    gatewayAgentEnabled: await run('systemctl', ['is-enabled', options.gatewayAgentUnit]),
    strongSwanActive: await run('systemctl', ['is-active', options.strongSwanUnit]),
    strongSwanEnabled: await run('systemctl', ['is-enabled', options.strongSwanUnit]),
    ipAddr: await run('ip', ['-j', 'addr']),
    ipRoute: await run('ip', ['-j', 'route']),
  };

  return {
    commands,
  };
}

export async function collectLinuxTargetPacketPathEvidence(options, adapters = {}) {
  const effectiveAdapters = {
    runCommand: adapters.runCommand ?? execCommand,
    readFile: adapters.readFile ?? readFile,
    now: adapters.now ?? (() => new Date()),
  };

  const generatedAtUtc = effectiveAdapters.now().toISOString();
  const osRelease = await safeReadFile('/etc/os-release', effectiveAdapters);
  const { commands } = await collectCommandMap(options, effectiveAdapters);
  const strongSwan = parseStrongSwanVersion(commands.strongSwanVersion.stdout);
  const openSsl = parseOpenSslVersion(commands.opensslVersion.stdout);
  const nftCounts = countNftablesObjects(commands.nftRuleset.stdout);
  const xfrmInterface = inspectXfrmInterface(commands.xfrmInterface.stdout, options.xfrmInterface);
  const requiredCommandKeys = [
    'hostname',
    'uname',
    'strongSwanVersion',
    'opensslVersion',
    'ipAddr',
    'ipRoute',
    'nftRuleset',
    'conntrackStats',
    'firewallActive',
    'firewallEnabled',
    'gatewayAgentActive',
    'gatewayAgentEnabled',
    'strongSwanActive',
    'strongSwanEnabled',
  ];
  const failedRequiredCommands = requiredCommandKeys
    .map((key) => commands[key])
    .filter((result) => !commandSucceeded(result))
    .map(redactCommandError);
  const state = /^SAD\s+count\s+(\d{1,10})$/u.exec(commands.xfrmState.stdout?.trim() ?? '');
  const policy = /^SPD\s+IN\s+(\d{1,10})\s+OUT\s+(\d{1,10})\s+FWD\s+(\d{1,10})$/u.exec(commands.xfrmPolicy.stdout?.trim() ?? '');
  const stateCount = state ? Number(state[1]) : null;
  const policyCounts = policy ? { in: Number(policy[1]), out: Number(policy[2]), forward: Number(policy[3]) } : null;
  const countsAvailable = commandSucceeded(commands.xfrmState) && commandSucceeded(commands.xfrmPolicy)
    && stateCount !== null && policyCounts !== null;
  const xfrmReady =
    countsAvailable && stateCount > 0 && policyCounts.in > 0 && policyCounts.out > 0 &&
    commandSucceeded(commands.xfrmInterface) &&
    xfrmInterface.isXfrm === true;
  const xfrmRequiredButMissing = options.requireXfrm && !xfrmReady;
  const serviceStates = {
    firewall: systemdState(commands.firewallActive, commands.firewallEnabled),
    gatewayAgent: systemdState(commands.gatewayAgentActive, commands.gatewayAgentEnabled),
    strongSwan: systemdState(commands.strongSwanActive, commands.strongSwanEnabled),
  };
  const allRequiredServicesActiveAndEnabled = Object.values(serviceStates)
    .every((state) => state.active === true && state.enabled === true);
  const componentEvidence = countsAvailable && strongSwan.version !== null && openSsl.version !== null;
  const result = componentEvidence && failedRequiredCommands.length === 0 && !xfrmRequiredButMissing && allRequiredServicesActiveAndEnabled ? 'pass' : 'fail';

  const context = {
    siteId: options.siteId,
    gatewayId: options.gatewayId,
    generated_at_utc: generatedAtUtc,
  };

  return {
    result,
    reports: {
      targetHostInventory: {
        kind: 'secure-transmission.linux-target-host-inventory.v1',
        ...context,
        result: failedRequiredCommands.length === 0 ? 'pass' : 'fail',
        hostname_sha256: sha256Hex(commands.hostname.stdout),
        kernel_sha256: sha256Hex(commands.uname.stdout),
        os_release_sha256: sha256Hex(osRelease),
        interface_inventory_sha256: sha256Hex(commands.ipAddr.stdout),
        route_inventory_sha256: sha256Hex(commands.ipRoute.stdout),
        failed_required_commands: failedRequiredCommands,
        hostInventoryCommands: summarizeCommandMap({
          hostname: commands.hostname,
          uname: commands.uname,
          ipAddr: commands.ipAddr,
          ipRoute: commands.ipRoute,
        }),
        proof_boundary:
          'Read-only target-host inventory. It records host/kernel/interface/route evidence hashes only and does not include private keys, tunnel profiles, passwords, packet payloads, or client bundles.',
      },
      gatewayStrongSwanIpsecVersionReport: {
        kind: 'secure-transmission.gateway-strongswan-ipsec-version-report.v1',
        ...context,
        strongswan: {
          command: 'swanctl --version',
          version: strongSwan.version,
          outputSha256: strongSwan.outputSha256,
        },
        openssl: {
          command: 'openssl version -a',
          version: openSsl.version,
          outputSha256: openSsl.outputSha256,
        },
        xfrm: {
          required: options.requireXfrm,
          ready: xfrmReady,
          stateCommandSucceeded: commandSucceeded(commands.xfrmState),
          policyCommandSucceeded: commandSucceeded(commands.xfrmPolicy),
          interfaceCommandSucceeded: commandSucceeded(commands.xfrmInterface),
          interfaceName: options.xfrmInterface,
          interfaceObserved: xfrmInterface.observed,
          interfaceKind: xfrmInterface.infoKind,
          interfaceIsXfrm: xfrmInterface.isXfrm,
          interfaceParseStatus: xfrmInterface.parseStatus,
          stateCount,
          policyCounts,
          stateSha256: countsAvailable ? sha256Hex(commands.xfrmState.stdout) : null,
          policySha256: countsAvailable ? sha256Hex(commands.xfrmPolicy.stdout) : null,
          interfaceInventorySha256: sha256Hex(commands.xfrmInterface.stdout),
          missingRequiredXfrm: xfrmRequiredButMissing,
        },
        target_packet_path: 'linux-xfrm-ipsec-stxfrm0',
        ikev2_only: true,
        result: !componentEvidence || xfrmRequiredButMissing || !commandSucceeded(commands.strongSwanVersion) || !commandSucceeded(commands.opensslVersion) ? 'fail' : 'pass',
        proof_boundary:
          'Read-only strongSwan/OpenSSL/Linux XFRM version and readiness evidence. It proves the IKEv2/IPsec target packet-path components for review; live ESP traffic, rekey, revocation, NAT-T, and no-bypass behavior still require packet captures and failure injection.',
      },
      nftablesConntrackApplyReport: {
        kind: 'secure-transmission.nftables-conntrack-apply-report.v1',
        ...context,
        nftables: {
          command: 'nft -j list ruleset',
          rulesetSha256: sha256Hex(commands.nftRuleset.stdout),
          ...nftCounts,
        },
        conntrack: {
          command: 'conntrack -S',
          statsSha256: sha256Hex(commands.conntrackStats.stdout),
          commandExitCode: commands.conntrackStats.exitCode,
        },
        systemd: {
          firewall: {
            unit: options.firewallUnit,
            ...serviceStates.firewall,
          },
          gatewayAgent: {
            unit: options.gatewayAgentUnit,
            ...serviceStates.gatewayAgent,
          },
          strongSwan: {
            unit: options.strongSwanUnit,
            ...serviceStates.strongSwan,
          },
        },
        result:
          commandSucceeded(commands.nftRuleset) &&
          commandSucceeded(commands.conntrackStats) &&
          allRequiredServicesActiveAndEnabled
            ? 'pass'
            : 'fail',
        proof_boundary:
          'Read-only nftables/conntrack/systemd evidence. It hash-binds target ruleset and conntrack statistics and requires firewall, gateway-agent, and strongSwan units to be active now and enabled for boot persistence; live allow/drop counters and packet captures remain separate acceptance artifacts.',
      },
    },
  };
}

export async function writeLinuxTargetPacketPathEvidence(options, collection, adapters = {}) {
  const effectiveAdapters = {
    mkdir: adapters.mkdir ?? mkdir,
    writeFile: adapters.writeFile ?? writeFile,
  };
  await effectiveAdapters.mkdir(options.outputDirectory, { recursive: true });

  const files = {
    targetHostInventory: 'target-host-inventory.json',
    gatewayStrongSwanIpsecVersionReport: 'gateway-strongswan-ipsec-version-report.json',
    nftablesConntrackApplyReport: 'nftables-conntrack-apply-report.json',
    summary: 'linux-target-packet-path-evidence-summary.json',
  };

  await Promise.all([
    effectiveAdapters.writeFile(
      resolve(options.outputDirectory, files.targetHostInventory),
      `${JSON.stringify(collection.reports.targetHostInventory, null, 2)}\n`,
      'utf8',
    ),
    effectiveAdapters.writeFile(
      resolve(options.outputDirectory, files.gatewayStrongSwanIpsecVersionReport),
      `${JSON.stringify(collection.reports.gatewayStrongSwanIpsecVersionReport, null, 2)}\n`,
      'utf8',
    ),
    effectiveAdapters.writeFile(
      resolve(options.outputDirectory, files.nftablesConntrackApplyReport),
      `${JSON.stringify(collection.reports.nftablesConntrackApplyReport, null, 2)}\n`,
      'utf8',
    ),
  ]);

  const summary = {
    kind: 'secure-transmission.linux-target-packet-path-evidence-collection.v1',
    generated_at_utc: collection.reports.targetHostInventory.generated_at_utc,
    siteId: options.siteId,
    gatewayId: options.gatewayId,
    result: collection.result,
    retainedEvidence: {
      targetHostInventory: files.targetHostInventory,
      gatewayStrongSwanIpsecVersionReport: files.gatewayStrongSwanIpsecVersionReport,
      nftablesConntrackApplyReport: files.nftablesConntrackApplyReport,
    },
    reportResults: {
      gatewayStrongSwanIpsecVersionReport: collection.reports.gatewayStrongSwanIpsecVersionReport.result,
      nftablesConntrackApplyReport: collection.reports.nftablesConntrackApplyReport.result,
    },
    proof_boundary:
      'Target Linux gateway/firewall evidence collection only. It provides retained inventory, strongSwan/OpenSSL/XFRM, nftables, conntrack, and systemd evidence for production review; it does not replace packet captures, no-bypass traffic matrices, XFRM/IPsec failure injection, HA failover, or owner signatures.',
  };

  await effectiveAdapters.writeFile(resolve(options.outputDirectory, files.summary), `${JSON.stringify(summary, null, 2)}\n`, 'utf8');
  return {
    summary,
    files,
  };
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  const collection = await collectLinuxTargetPacketPathEvidence(options);
  const written = await writeLinuxTargetPacketPathEvidence(options, collection);
  console.log(JSON.stringify({ ...written.summary, output_directory: options.outputDirectory, files: written.files }));
  if (collection.result !== 'pass') process.exitCode = 1;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((error) => {
    console.error('Linux target evidence collection failed; no raw diagnostics emitted.');
    process.exitCode = 1;
  });
}
