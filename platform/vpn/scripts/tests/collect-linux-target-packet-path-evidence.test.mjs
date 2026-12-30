import assert from 'node:assert/strict';
import { mkdtemp, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import {
  collectLinuxTargetPacketPathEvidence,
  writeLinuxTargetPacketPathEvidence,
} from '../assurance/collect-linux-target-packet-path-evidence.mjs';

function fakeResult(command, args, stdout, exitCode = 0) {
  return {
    command,
    args,
    exitCode,
    timedOut: false,
    stdout,
    stderr: '',
  };
}

function fakeRunCommand({ xfrmReady = true, firewallEnabled = true, gatewayAgentEnabled = true, strongSwanEnabled = true } = {}) {
  return async (command, args) => {
    const key = `${command} ${args.join(' ')}`;
    const outputs = new Map([
      ['hostname ', 'gw-a-01\n'],
      ['uname -srvm', 'Linux 6.8.0-secure #1 SMP x86_64\n'],
      ['swanctl --version', 'strongSwan swanctl 6.0.1\n'],
      ['openssl version -a', 'OpenSSL 3.5.7 1 Jul 2026\nbuilt on: reproducible\n'],
      ['ip xfrm state count', xfrmReady ? '\t SAD count 2\n' : ' SAD count 0\n'],
      ['ip xfrm policy count', '\t SPD IN  1 OUT 1 FWD 0\n'],
      ['ip -d -j link show dev stxfrm0', xfrmReady ? '[{"ifname":"stxfrm0","linkinfo":{"info_kind":"xfrm"}}]\n' : '[]\n'],
      ['nft -j list ruleset', '{"nftables":[{"table":{"family":"inet","name":"secure_transmission"}},{"chain":{"family":"inet","table":"secure_transmission","name":"forward"}},{"rule":{"family":"inet","table":"secure_transmission","chain":"forward","expr":[]}}]}\n'],
      ['conntrack -S', 'cpu=0 found=10 invalid=0 ignore=0 insert=10 insert_failed=0 drop=0 early_drop=0 error=0 search_restart=0\n'],
      ['systemctl is-active secure-transmission-firewall.service', 'active\n'],
      ['systemctl is-enabled secure-transmission-firewall.service', firewallEnabled ? 'enabled\n' : 'disabled\n'],
      ['systemctl is-active secure-transmission-gateway-agent.service', 'active\n'],
      ['systemctl is-enabled secure-transmission-gateway-agent.service', gatewayAgentEnabled ? 'enabled\n' : 'disabled\n'],
      ['systemctl is-active strongswan.service', 'active\n'],
      ['systemctl is-enabled strongswan.service', strongSwanEnabled ? 'enabled\n' : 'disabled\n'],
      ['ip -j addr', '[{"ifname":"eth0","addr_info":[{"local":"10.70.10.11"}]}]\n'],
      ['ip -j route', '[{"dst":"default","gateway":"10.70.10.1"}]\n'],
    ]);
    if (outputs.has(key)) return fakeResult(command, args, outputs.get(key));
    return fakeResult(command, args, '', 127);
  };
}

const baseOptions = {
  outputDirectory: 'unused',
  siteId: 'site-prod-001',
  gatewayId: 'gateway-a',
  requireXfrm: true,
  timeoutMs: 5000,
  strongSwanUnit: 'strongswan.service',
  xfrmInterface: 'stxfrm0',
  firewallUnit: 'secure-transmission-firewall.service',
  gatewayAgentUnit: 'secure-transmission-gateway-agent.service',
};

test('Linux target packet-path collector produces exact retained reports without secret bundles', async () => {
  const collection = await collectLinuxTargetPacketPathEvidence(baseOptions, {
    runCommand: fakeRunCommand(),
    readFile: async () => 'ID=secure-linux\nVERSION_ID=1\n',
    now: () => new Date('2026-07-24T11:42:00.000Z'),
  });

  assert.equal(collection.result, 'pass');
  assert.equal(collection.reports.targetHostInventory.kind, 'secure-transmission.linux-target-host-inventory.v1');
  assert.equal(collection.reports.gatewayStrongSwanIpsecVersionReport.kind, 'secure-transmission.gateway-strongswan-ipsec-version-report.v1');
  assert.equal(collection.reports.nftablesConntrackApplyReport.kind, 'secure-transmission.nftables-conntrack-apply-report.v1');
  assert.equal(collection.reports.gatewayStrongSwanIpsecVersionReport.strongswan.version, '6.0.1');
  assert.equal(collection.reports.gatewayStrongSwanIpsecVersionReport.xfrm.ready, true);
  assert.equal(collection.reports.gatewayStrongSwanIpsecVersionReport.xfrm.stateCount, 2);
  assert.deepEqual(collection.reports.gatewayStrongSwanIpsecVersionReport.xfrm.policyCounts, { in: 1, out: 1, forward: 0 });
  assert.equal(collection.reports.gatewayStrongSwanIpsecVersionReport.xfrm.interfaceName, 'stxfrm0');
  assert.equal(collection.reports.gatewayStrongSwanIpsecVersionReport.target_packet_path, 'linux-xfrm-ipsec-stxfrm0');
  assert.equal(collection.reports.nftablesConntrackApplyReport.nftables.rules, 1);
  assert.equal(collection.reports.nftablesConntrackApplyReport.systemd.firewall.active, true);
  assert.equal(collection.reports.nftablesConntrackApplyReport.systemd.firewall.enabled, true);
  assert.equal(collection.reports.nftablesConntrackApplyReport.systemd.firewall.rawActive, 'active');
  assert.equal(collection.reports.nftablesConntrackApplyReport.systemd.firewall.rawEnabled, 'enabled');
  assert.deepEqual(collection.reports.targetHostInventory.failed_required_commands, []);

  const outputDirectory = await mkdtemp(join(tmpdir(), 'st-linux-target-packet-path-'));
  const written = await writeLinuxTargetPacketPathEvidence(
    { ...baseOptions, outputDirectory },
    collection,
  );
  assert.equal(written.summary.kind, 'secure-transmission.linux-target-packet-path-evidence-collection.v1');
  assert.equal(written.summary.retainedEvidence.targetHostInventory, 'target-host-inventory.json');
  assert.equal(written.summary.retainedEvidence.gatewayStrongSwanIpsecVersionReport, 'gateway-strongswan-ipsec-version-report.json');
  assert.equal(written.summary.retainedEvidence.nftablesConntrackApplyReport, 'nftables-conntrack-apply-report.json');

  const targetInventory = JSON.parse(await readFile(join(outputDirectory, 'target-host-inventory.json'), 'utf8'));
  assert.ok(targetInventory.os_release_sha256);
  assert.ok(targetInventory.interface_inventory_sha256);
  assert.ok(targetInventory.route_inventory_sha256);
  assert.equal(targetInventory.os_release, undefined);
  assert.equal(targetInventory.interface_inventory, undefined);
  assert.equal(targetInventory.route_inventory, undefined);
});

test('Linux target packet-path collector fails closed when a required service is active but not enabled at boot', async () => {
  const collection = await collectLinuxTargetPacketPathEvidence(baseOptions, {
    runCommand: fakeRunCommand({ firewallEnabled: false }),
    readFile: async () => 'ID=secure-linux\nVERSION_ID=1\n',
    now: () => new Date('2026-07-24T11:42:00.000Z'),
  });

  assert.equal(collection.result, 'fail');
  assert.equal(collection.reports.nftablesConntrackApplyReport.result, 'fail');
  assert.equal(collection.reports.nftablesConntrackApplyReport.systemd.firewall.active, true);
  assert.equal(collection.reports.nftablesConntrackApplyReport.systemd.firewall.enabled, false);
  assert.equal(collection.reports.nftablesConntrackApplyReport.systemd.firewall.rawEnabled, 'disabled');
});

test('Linux target packet-path collector fails closed when production requires XFRM but the interface is not ready', async () => {
  const collection = await collectLinuxTargetPacketPathEvidence(baseOptions, {
    runCommand: fakeRunCommand({ xfrmReady: false }),
    readFile: async () => 'ID=secure-linux\nVERSION_ID=1\n',
    now: () => new Date('2026-07-24T11:42:00.000Z'),
  });

  assert.equal(collection.result, 'fail');
  assert.equal(collection.reports.gatewayStrongSwanIpsecVersionReport.result, 'fail');
  assert.equal(collection.reports.gatewayStrongSwanIpsecVersionReport.xfrm.ready, false);
  assert.equal(collection.reports.gatewayStrongSwanIpsecVersionReport.xfrm.missingRequiredXfrm, true);
});

test('only aggregate XFRM queries are allowed; unavailable, empty or contaminated replies fail closed', async () => {
  for (const [kind, output, code] of [
    ['state', '', 127], ['state', 'SAD count 0', 0], ['state', 'SAD count 2\nspi SYNTHETIC_KEY', 0],
    ['policy', 'SPD IN 0 OUT 0 FWD 0', 0], ['policy', 'SPD IN 1 OUT 1 FWD 0\nclient SYNTHETIC_ID', 0],
  ]) {
    const run = fakeRunCommand();
    const collection = await collectLinuxTargetPacketPathEvidence(baseOptions, {
      runCommand: async (cmd, args) => {
        if (args[0] === 'xfrm') {
          assert.deepEqual(args, ['xfrm', args[1], 'count']);
          if (args[1] === kind) return fakeResult(cmd, args, output, code);
        }
        return run(cmd, args);
      },
      readFile: async () => '',
    });
    assert.equal(collection.result, 'fail');
    assert.doesNotMatch(JSON.stringify(collection), /SYNTHETIC/u);
  }
});

test('reported inventory never includes untrusted output, raw packets, identities or keys', async () => {
  const marker = 'SYNTHETIC_ID SYNTHETIC_KEY bearer SYNTHETIC_TOKEN packet SYNTHETIC_PACKET';
  const collection = await collectLinuxTargetPacketPathEvidence(baseOptions, {
    runCommand: async (cmd, args) => ({ ...fakeResult(cmd, args, marker), stderr: marker }),
    readFile: async () => marker,
  });
  assert.equal(collection.result, 'fail');
  assert.equal(JSON.stringify(collection).includes('SYNTHETIC'), false);
});
