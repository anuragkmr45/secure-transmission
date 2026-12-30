#!/usr/bin/env node
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const profilePath =
  process.env.OPENVPN_MANAGEMENT_PROFILE_PATH
  ?? resolve(root, 'gateway-agent', 'openvpn', 'secure-transmission-management.conf');

const forbiddenProfileDirectives = new Set([
  'auth-user-pass-optional',
  'auth-user-pass-verify',
  'client-config-dir',
  'client-connect',
  'client-disconnect',
  'client-to-client',
  'duplicate-cn',
  'ifconfig-pool',
  'ifconfig-pool-persist',
  'learn-address',
  'plugin',
  'redirect-gateway',
  'route',
  'route-ipv6',
  'script-security',
  'tls-verify',
  'username-as-common-name',
]);

const forbiddenPushedDirectives = new Set([
  'block-outside-dns',
  'dhcp-option',
  'redirect-gateway',
  'register-dns',
  'route',
  'route-ipv6',
]);

const expectedProfileDirectiveCounts = {
  'auth-gen-token': 1,
  'auth-gen-token-secret': 1,
  'block-ipv6': 1,
  management: 1,
  'management-client-auth': 1,
  'management-client-group': 1,
  'management-client-user': 1,
  'management-forget-disconnect': 1,
  'management-hold': 1,
  'management-log-cache': 1,
  push: 1,
  'reneg-sec': 1,
  server: 1,
  topology: 1,
  'verify-client-cert': 1,
};

const expectedPushedDirectiveCounts = {
  'block-ipv6': 1,
};

function line(pattern) {
  return new RegExp(`^${pattern}$`, 'mu');
}

function check(name, source, pattern) {
  return {
    name,
    passed: pattern.test(source),
  };
}

function absent(name, source, pattern) {
  return {
    name,
    passed: !pattern.test(source),
  };
}

function firstDirectiveToken(lineText) {
  const trimmed = lineText.trim();
  if (
    trimmed.length === 0 ||
    trimmed.startsWith('#') ||
    trimmed.startsWith(';')
  ) {
    return null;
  }

  const match = /^(?<token>\S+)/u.exec(trimmed);
  return match?.groups?.token?.replace(/^-+/u, '').toLowerCase() ?? null;
}

function pushedDirectiveToken(lineText) {
  const trimmed = lineText.trim();
  const match = /^(?:--?)?push\s+(?:"(?<quoted>[^"]+)"|'(?<singleQuoted>[^']+)'|(?<bare>.+))$/iu.exec(trimmed);
  const pushed = match?.groups?.quoted ?? match?.groups?.singleQuoted ?? match?.groups?.bare;
  if (!pushed) return null;
  return firstDirectiveToken(pushed);
}

function sameSet(actual, expected) {
  return actual.length === expected.length && expected.every((item) => actual.includes(item));
}

function recordKeysMatchExactly(record, expectedKeys) {
  return sameSet(Object.keys(record).sort(), [...expectedKeys].sort());
}

function incrementCount(record, key) {
  record[key] = (record[key] ?? 0) + 1;
}

function directiveCountsMatchExactly(actual, expected) {
  return (
    recordKeysMatchExactly(actual, Object.keys(expected))
    && Object.entries(expected).every(([key, value]) => actual[key] === value)
  );
}

function inspectProfileDirectives(source) {
  const forbidden = [];
  const profileDirectiveCounts = {};
  const pushedDirectiveCounts = {};
  const lines = source.split(/\r?\n/u);
  for (const [index, lineText] of lines.entries()) {
    const directive = firstDirectiveToken(lineText);
    if (!directive) continue;
    incrementCount(profileDirectiveCounts, directive);

    if (forbiddenProfileDirectives.has(directive)) {
      forbidden.push({
        line: index + 1,
        directive,
      });
      continue;
    }

    if (directive === 'push') {
      const pushedDirective = pushedDirectiveToken(lineText);
      if (pushedDirective) incrementCount(pushedDirectiveCounts, pushedDirective);
      if (pushedDirective && forbiddenPushedDirectives.has(pushedDirective)) {
        forbidden.push({
          line: index + 1,
          directive: `push ${pushedDirective}`,
        });
      }
    }
  }

  return {
    forbidden,
    profileDirectiveCounts,
    pushedDirectiveCounts,
  };
}

function profileDirectivePolicyCheck(source) {
  const inspection = inspectProfileDirectives(source);
  return {
    name: 'profile contains no route, DNS, script, plugin, client-bypass, or pushed bypass directives',
    passed: inspection.forbidden.length === 0,
    details: inspection,
  };
}

function profileDirectiveExactnessCheck(source) {
  const inspection = inspectProfileDirectives(source);
  return {
    name: 'profile directive keys exactly match the approved management-only contract',
    passed: directiveCountsMatchExactly(inspection.profileDirectiveCounts, expectedProfileDirectiveCounts),
    details: {
      actual: inspection.profileDirectiveCounts,
      expected: expectedProfileDirectiveCounts,
    },
  };
}

function pushedDirectiveExactnessCheck(source) {
  const inspection = inspectProfileDirectives(source);
  return {
    name: 'pushed directives exactly match the approved IPv6-block-only contract',
    passed: directiveCountsMatchExactly(inspection.pushedDirectiveCounts, expectedPushedDirectiveCounts),
    details: {
      actual: inspection.pushedDirectiveCounts,
      expected: expectedPushedDirectiveCounts,
    },
  };
}

const outputPath =
  process.env.OPENVPN_MANAGEMENT_PROFILE_GUARD_EVIDENCE_FILE
  ?? resolve(
    root,
    'gateway-agent',
    'test-evidence',
    `openvpn-management-profile-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );

try {
  const source = await readFile(profilePath, 'utf8');
  const checks = [
    check('OpenVPN server pool is broker-assigned only', source, line('server 10\\.64\\.1\\.0 255\\.255\\.255\\.0 nopool')),
    check('management is Unix-socket only with systemd credential password', source, line('management /run/openvpn/secure-transmission\\.management\\.sock unix /run/credentials/openvpn-server@secure-transmission\\.service/management-password')),
    check('management socket user is the gateway agent account', source, line('management-client-user st-gateway-agent')),
    check('management socket group is openvpn-management', source, line('management-client-group openvpn-management')),
    check('management client auth is mandatory', source, line('management-client-auth')),
    check('management hold blocks clients until the agent releases readiness', source, line('management-hold')),
    check('management disconnect state is forgotten', source, line('management-forget-disconnect')),
    check('management log cache is disabled', source, line('management-log-cache 0')),
    check('reauth uses gateway-local auth-token with external authorization', source, line('auth-gen-token 28800 300 external-auth')),
    check('auth-token secret comes from systemd credentials', source, line('auth-gen-token-secret /run/credentials/openvpn-server@secure-transmission\\.service/auth-token-key')),
    check('renegotiation interval is bounded to five minutes', source, line('reneg-sec 300')),
    check('client certificate remains mandatory', source, line('verify-client-cert require')),
    check('IPv6 is blocked unless separately commissioned', source, line('block-ipv6')),
    check('pushed IPv6 block is present', source, line('push "block-ipv6"')),
    absent('TCP management is not configured', source, /^management\s+(?:127\.|0\.0\.0\.0|localhost|\d+\.\d+\.\d+\.\d+)\s+\d+/mu),
    absent('auth-user-pass-optional is absent', source, /^auth-user-pass-optional\b/mu),
    absent('duplicate-cn is absent', source, /^duplicate-cn\b/mu),
    absent('client-to-client is absent', source, /^client-to-client\b/mu),
    absent('ifconfig-pool fallback is absent', source, /^ifconfig-pool\b/mu),
    profileDirectiveExactnessCheck(source),
    pushedDirectiveExactnessCheck(source),
    profileDirectivePolicyCheck(source),
  ];

  const result = {
    kind: 'secure-transmission.openvpn-management-profile-guard-result.v1',
    generated_at_utc: new Date().toISOString(),
    profile: profilePath,
    checks,
    result: checks.every((item) => item.passed) ? 'pass' : 'fail',
    proof_boundary:
      'Static local OpenVPN management-profile evidence. It proves the shipped profile fragment retains Unix-only password-protected management, agent-controlled authorization hold, gateway-local external-auth reauth tokens, broker-assigned nopool addressing, mandatory client certificates, and no broad bypass directives. It does not replace target OpenVPN 2.7/DCO execution, full server profile review, certificate-chain/CRL enforcement, or packet-path acceptance evidence.',
  };

  await mkdir(dirname(outputPath), { recursive: true });
  await writeFile(outputPath, `${JSON.stringify(result, null, 2)}\n`, 'utf8');
  console.log(JSON.stringify({ ...result, evidence_file: outputPath }));
  if (result.result !== 'pass') process.exitCode = 1;
} catch (error) {
  console.error(`${error?.code ?? error?.name ?? 'ERROR'}: ${error?.message ?? error}`);
  process.exitCode = 1;
}
