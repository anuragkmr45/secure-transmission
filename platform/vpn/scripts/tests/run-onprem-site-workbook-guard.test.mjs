import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

const scriptPath = fileURLToPath(new URL('../assurance/run-onprem-site-workbook-guard.mjs', import.meta.url));
const root = fileURLToPath(new URL('../..', import.meta.url));
const examplePath = fileURLToPath(new URL('../../deploy/site-config.example.yaml', import.meta.url));

async function runGuard(args) {
  return await new Promise((resolve) => {
    const child = spawn(process.execPath, [scriptPath, ...args], {
      cwd: root,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

async function completedWorkbook() {
  const workbook = JSON.parse(await readFile(examplePath, 'utf8'));
  const replaceSentinels = (value) => {
    if (Array.isArray(value)) return value.map(replaceSentinels);
    if (value && typeof value === 'object') {
      return Object.fromEntries(Object.entries(value).map(([key, nested]) => [key, replaceSentinels(nested)]));
    }
    if (typeof value === 'string') {
      return value
        .replaceAll(/CHANGE_ME_[A-Z0-9_]+/gu, (match) => `site-${match.toLowerCase().replaceAll(/[^a-z0-9]+/gu, '-')}`)
        .replaceAll('CHANGE_ME', 'site-value');
    }
    return value;
  };
  const completed = replaceSentinels(workbook);
  completed.trust_services.identity_provider.type = 'OIDC';
  completed.integrations.siem.retention_days = 365;
  completed.recovery.rpo_minutes = 15;
  completed.recovery.rto_minutes = 60;
  completed.recovery.database_retention_days = 35;
  completed.recovery.audit_retention_days = 400;
  completed.recovery.last_restore_test = '2026-07-24';
  completed.approvals.approved_at = '2026-07-24T00:00:00Z';
  return completed;
}

test('on-prem site workbook guard emits machine-readable HA workbook evidence', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-onprem-workbook-'));
  const evidencePath = join(directory, 'evidence.json');

  const result = await runGuard([evidencePath]);
  assert.equal(result.code, 0, result.stderr);

  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.kind, 'secure-transmission.onprem-site-workbook-guard-result.v1');
  assert.equal(evidence.result, 'pass');
  assert.equal(evidence.contract_summary.availability_mode, 'external_failure_domains');
  assert.equal(evidence.contract_summary.database_mode, 'external_ha_postgresql');
  assert.equal(evidence.contract_summary.database_tls_mode, 'verify-full');
  assert.equal(evidence.contract_summary.database_tls_server_name, 'CHANGE_ME_EXACT_POSTGRES_CERTIFICATE_DNS_OR_IP_SAN');
  assert.equal(evidence.contract_summary.failure_domains, 3);
  assert.equal(evidence.contract_summary.vpn_gateway_instances, 4);
  assert.equal(evidence.contract_summary.firewall_instances, 4);
  assert.equal(evidence.contract_summary.vpn_surviving_capacity_after_one_loss, 300);
  assert.equal(evidence.contract_summary.forbidden_secret_material_names, 0);
  assert.ok(evidence.checks.length >= 39);
  assert.ok(evidence.checks.every((check) => check.passed));

  await rm(directory, { recursive: true, force: true });
});

test('on-prem site workbook guard accepts completed sentinel-free workbook', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-onprem-workbook-complete-'));
  const workbookPath = join(directory, 'site-config.yaml');
  const evidencePath = join(directory, 'evidence.json');
  await writeFile(workbookPath, `${JSON.stringify(await completedWorkbook(), null, 2)}\n`, 'utf8');

  const result = await runGuard(['--workbook', workbookPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.equal(result.code, 0, result.stderr);

  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.result, 'pass');
  assert.equal(evidence.checked_files.workbook, workbookPath);
  await rm(directory, { recursive: true, force: true });
});

test('on-prem site workbook guard accepts benign embedded pfx-like text in ordinary names', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-onprem-workbook-xpfxparent-'));
  const workbookPath = join(directory, 'site-config.yaml');
  const evidencePath = join(directory, 'evidence.json');
  const workbook = await completedWorkbook();
  workbook.site.name = 'production-xpfxparent-campus';
  workbook.site.id = 'site-xpfxparent-001';
  await writeFile(workbookPath, `${JSON.stringify(workbook, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--workbook', workbookPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.equal(result.code, 0, result.stderr);

  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.result, 'pass');
  assert.equal(evidence.contract_summary.forbidden_secret_material_names, 0);
  await rm(directory, { recursive: true, force: true });
});

test('on-prem site workbook guard rejects real secret-material names', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-onprem-workbook-secret-name-'));
  const workbookPath = join(directory, 'site-config.yaml');
  const evidencePath = join(directory, 'evidence.json');
  const workbook = await completedWorkbook();
  workbook.site.air_gap_import_process = 'operator supplied vpn-client-bundle-private-key.pfx';
  await writeFile(workbookPath, `${JSON.stringify(workbook, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--workbook', workbookPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.notEqual(result.code, 0);

  const evidence = JSON.parse(await readFile(evidencePath, 'utf8'));
  assert.equal(evidence.result, 'fail');
  assert.ok(evidence.contract_summary.forbidden_secret_material_names >= 1);
  await rm(directory, { recursive: true, force: true });
});

test('on-prem site workbook guard rejects single-host local database topology', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-onprem-workbook-single-host-'));
  const workbookPath = join(directory, 'site-config.yaml');
  const evidencePath = join(directory, 'evidence.json');
  const workbook = await completedWorkbook();
  workbook.availability.mode = 'single_host_process_redundancy';
  workbook.database.mode = 'local_compose_postgresql';
  workbook.database.tls_mode = 'disable';
  await writeFile(workbookPath, `${JSON.stringify(workbook, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--workbook', workbookPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.notEqual(result.code, 0);
  assert.match(result.stderr, /availability forbids single-host production/u);
  assert.match(result.stderr, /database is external HA PostgreSQL/u);
  await rm(directory, { recursive: true, force: true });
});

test('on-prem site workbook guard rejects ambiguous PostgreSQL certificate identity', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-onprem-workbook-database-identity-'));
  const workbookPath = join(directory, 'site-config.yaml');
  const evidencePath = join(directory, 'evidence.json');
  const workbook = await completedWorkbook();
  workbook.database.tls_server_name = '*.internal';
  await writeFile(workbookPath, `${JSON.stringify(workbook, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--workbook', workbookPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.notEqual(result.code, 0);
  assert.match(result.stderr, /exact certificate identity/u);
  await rm(directory, { recursive: true, force: true });
});

test('on-prem site workbook guard rejects insufficient VPN gateway fleet', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-onprem-workbook-small-fleet-'));
  const workbookPath = join(directory, 'site-config.yaml');
  const evidencePath = join(directory, 'evidence.json');
  const workbook = await completedWorkbook();
  workbook.trust_services.vpn_gateway.instances = workbook.trust_services.vpn_gateway.instances.slice(0, 3);
  await writeFile(workbookPath, `${JSON.stringify(workbook, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--workbook', workbookPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.notEqual(result.code, 0);
  assert.match(result.stderr, /VPN gateway fleet has at least four instances/u);
  assert.match(result.stderr, /N\+1 capacity preserves at least 300/u);
  await rm(directory, { recursive: true, force: true });
});

test('on-prem site workbook guard rejects firewall and gateway pairing drift', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-onprem-workbook-pairing-'));
  const workbookPath = join(directory, 'site-config.yaml');
  const evidencePath = join(directory, 'evidence.json');
  const workbook = await completedWorkbook();
  workbook.integrations.firewall.instances[3].paired_gateway_id = 'gateway-not-in-vpn-fleet';
  await writeFile(workbookPath, `${JSON.stringify(workbook, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--workbook', workbookPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.notEqual(result.code, 0);
  assert.match(result.stderr, /paired one-to-one with a VPN gateway/u);
  await rm(directory, { recursive: true, force: true });
});

test('on-prem site workbook guard source locks HA, database, fleet, and no-secret invariants', async () => {
  const source = await readFile(scriptPath, 'utf8');
  assert.match(source, /secure-transmission\.onprem-site-workbook-guard-result\.v1/u);
  assert.match(source, /external_failure_domains/u);
  assert.match(source, /external_ha_postgresql/u);
  assert.match(source, /verify-full/u);
  assert.match(source, /VPN gateway fleet has at least four instances/u);
  assert.match(source, /firewall fleet has at least four instances/u);
  assert.match(source, /N\+1 capacity preserves at least 300/u);
  assert.match(source, /Site workbook contains unresolved placeholders/u);
  assert.match(source, /secret-bundle, PFX, private-key, password-bundle/u);
  assert.match(source, /\(\?<!\[a-z0-9\]\)/u);
  assert.match(source, /\(\?!\[a-z0-9\]\)/u);
  assert.match(source, /function exactStringSet/u);
  assert.match(source, /function recordKeysMatchExactly/u);
  assert.match(source, /function recordsKeysMatchExactly/u);
  assert.match(source, /workbook top-level keys exactly match/u);
  assert.match(source, /site keys exactly match/u);
  assert.match(source, /network keys exactly match/u);
  assert.match(source, /availability keys exactly match/u);
  assert.match(source, /database keys exactly match/u);
  assert.match(source, /trust service keys exactly match/u);
  assert.match(source, /identity provider keys exactly match/u);
  assert.match(source, /VPN gateway keys exactly match/u);
  assert.match(source, /VPN gateway instance keys exactly match/u);
  assert.match(source, /integration keys exactly match/u);
  assert.match(source, /firewall keys exactly match/u);
  assert.match(source, /firewall instance keys exactly match/u);
  assert.match(source, /load balancer keys exactly match/u);
  assert.match(source, /SIEM keys exactly match/u);
  assert.match(source, /recovery keys exactly match/u);
  assert.match(source, /approval keys exactly match/u);
});

test('on-prem site workbook guard rejects unknown completed-site shortcut keys', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-onprem-workbook-shortcut-'));
  const workbookPath = join(directory, 'site-config.yaml');
  const evidencePath = join(directory, 'evidence.json');
  const workbook = await completedWorkbook();
  workbook.admin_shortcut = true;
  workbook.site.demo_only_skip_approvals = true;
  workbook.network.allow_direct_backend_access = true;
  workbook.availability.accept_two_zones_without_exception = true;
  workbook.database.allow_local_database_if_fast = true;
  workbook.trust_services.allow_public_dns_fallback = true;
  workbook.trust_services.identity_provider.password_only_admins = true;
  workbook.trust_services.vpn_gateway.disable_capacity_gate = true;
  workbook.trust_services.vpn_gateway.instances[0].shared_firewall_node_ok = true;
  workbook.integrations.allow_unmanaged_firewall = true;
  workbook.integrations.firewall.allow_permissive_rules = true;
  workbook.integrations.firewall.instances[0].bypass_change_window = true;
  workbook.integrations.load_balancer.terminate_broker_mtls = true;
  workbook.integrations.siem.disable_retention_temporarily = true;
  workbook.recovery.skip_restore_test = true;
  workbook.approvals.auto_approved_by_demo = true;
  await writeFile(workbookPath, `${JSON.stringify(workbook, null, 2)}\n`, 'utf8');

  const result = await runGuard(['--workbook', workbookPath, '--require-no-sentinels', '--output', evidencePath]);
  assert.notEqual(result.code, 0);
  assert.match(result.stderr, /workbook top-level keys exactly match/u);
  assert.match(result.stderr, /site keys exactly match/u);
  assert.match(result.stderr, /network keys exactly match/u);
  assert.match(result.stderr, /availability keys exactly match/u);
  assert.match(result.stderr, /database keys exactly match/u);
  assert.match(result.stderr, /trust service keys exactly match/u);
  assert.match(result.stderr, /identity provider keys exactly match/u);
  assert.match(result.stderr, /VPN gateway keys exactly match/u);
  assert.match(result.stderr, /VPN gateway instance keys exactly match/u);
  assert.match(result.stderr, /integration keys exactly match/u);
  assert.match(result.stderr, /firewall keys exactly match/u);
  assert.match(result.stderr, /firewall instance keys exactly match/u);
  assert.match(result.stderr, /load balancer keys exactly match/u);
  assert.match(result.stderr, /SIEM keys exactly match/u);
  assert.match(result.stderr, /recovery keys exactly match/u);
  assert.match(result.stderr, /approval keys exactly match/u);
  await rm(directory, { recursive: true, force: true });
});
