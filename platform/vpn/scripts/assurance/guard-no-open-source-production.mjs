import { readFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const dispositionPath = resolve(
  process.env.SECURE_TRANSMISSION_NO_OSS_DISPOSITION_PATH
    ?? join(repoRoot, 'governance', 'no-open-source-production-disposition.json'),
);

const disposition = JSON.parse(await readFile(dispositionPath, 'utf8'));
const failures = [
  ...validateDisposition(disposition),
  ...await validateProductionTransportFiles(repoRoot),
];
const components = Array.isArray(disposition.components) ? disposition.components : [];
const blockingComponents = components
  .filter((component) =>
    ['PROHIBITED_PRESENT', 'PENDING_PURCHASER_DECISION', 'UNKNOWN'].includes(component.disposition))
  .map((component) => ({
    id: component.id,
    category: component.category,
    current: component.current,
    disposition: component.disposition,
    target: component.target,
  }));

const payload = {
  kind: 'secure-transmission.open-source-and-tunnel-governance-guard-result.v2',
  result: failures.length === 0 ? 'pass' : 'fail',
  disposition: dispositionPath,
  policyId: disposition.policyId,
  policyStatus: disposition.policyStatus,
  componentCount: components.length,
  blockingComponentCount: blockingComponents.length,
  blockingComponents,
  failures,
  proofBoundary:
    'This guard validates the approved OSS governance interpretation and blocks OpenVPN production-tunnel signals in local manifests. It does not replace legal review, a complete SBOM, strongSwan integration testing, or target-site acceptance.',
};

const output = `${JSON.stringify(payload, null, 2)}\n`;
if (failures.length > 0) {
  process.stderr.write(output);
  process.exit(1);
}
process.stdout.write(output);

export function validateDisposition(value) {
  const errors = [];
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return ['OSS governance disposition must be an object'];
  }
  if (value.schemaVersion !== 2) errors.push('OSS governance disposition schemaVersion must be 2');
  if (value.policyId !== 'ST-OSS-GOV-001') {
    errors.push('OSS governance disposition policyId must be ST-OSS-GOV-001');
  }
  if (value.policyStatus !== 'APPROVED') {
    errors.push(`policy status is ${String(value.policyStatus)}; approved tunnel/OSS interpretation is required`);
  }
  if (typeof value.decision !== 'string' || !/OpenVPN is not the production tunnel/u.test(value.decision)) {
    errors.push('disposition decision must state that OpenVPN is not the production tunnel');
  }
  if (!value.scope || typeof value.scope !== 'object' || Array.isArray(value.scope)) {
    errors.push('OSS governance disposition scope must be an object');
  } else {
    for (const [name, status] of Object.entries(value.scope)) {
      if (typeof status !== 'string' || status.includes('PENDING')) {
        errors.push(`policy scope ${name} is not finally decided: ${String(status)}`);
      }
    }
    if (value.scope.productionTunnel !== 'strongswan-ikev2-ipsec-required') {
      errors.push('productionTunnel scope must require strongSwan IKEv2/IPsec');
    }
    if (value.scope.openVpnProductionPath !== 'prohibited') {
      errors.push('openVpnProductionPath scope must be prohibited');
    }
  }
  if (
    typeof value.releaseRule !== 'string'
    || !/OpenVPN UDP 1194/u.test(value.releaseRule)
    || !/strongSwan/u.test(value.releaseRule)
  ) {
    errors.push('releaseRule must block OpenVPN UDP 1194 and allow governed strongSwan/OSS');
  }
  if (!Array.isArray(value.components) || value.components.length === 0) {
    errors.push('OSS governance disposition components must be a non-empty array');
    return errors;
  }

  const ids = new Set();
  for (const component of value.components) {
    if (!component || typeof component !== 'object' || Array.isArray(component)) {
      errors.push('OSS governance component must be an object');
      continue;
    }
    if (typeof component.id !== 'string' || !/^(?:TUNNEL|OSS|HEX|PQC)-[0-9]{3}$/u.test(component.id)) {
      errors.push(`OSS governance component has invalid id ${String(component.id)}`);
      continue;
    }
    if (ids.has(component.id)) errors.push(`duplicate OSS governance component ${component.id}`);
    ids.add(component.id);
    for (const field of ['category', 'current', 'disposition', 'target']) {
      if (typeof component[field] !== 'string' || component[field].trim() === '') {
        errors.push(`${component.id} has invalid ${field}`);
      }
    }
    if (!Array.isArray(component.closureEvidence) || component.closureEvidence.length < 3) {
      errors.push(`${component.id} must require at least three closure evidence items`);
    }
  }
  if (!ids.has('TUNNEL-001')) errors.push('TUNNEL-001 tunnel replacement component is required');
  return errors;
}

async function validateProductionTransportFiles(root) {
  const checks = [
    ['gateway-agent/config.example.json', { require: [/strongSwan/u, /stxfrm0/u], reject: [/1194/u, /openvpn-management/u] }],
    ['gateway-agent/deploy/secure-transmission-gateway-agent.service', { require: [/strongswan\.service/u], reject: [/openvpn/i, /management-password/u] }],
    ['gateway-agent/deploy/strongswan.service.d/20-gateway-agent-coupling.conf', { require: [/strongSwan|strongswan/u, /secure-transmission-gateway-agent/u], reject: [/openvpn/i] }],
    ['deploy/kubernetes/charts/secure-transmission/values.yaml', { require: [/ikev2:\/\/CHANGE_ME_GATEWAY_IP/u, /natTraversalPort:\s+4500/u], reject: [/1194/u, /\/dev\/net\/tun/u] }],
    ['deploy/kubernetes/charts/secure-transmission/templates/dataplane-daemonsets.yaml', { require: [/containerPort:\s+\{\{ \.Values\.dataPlane\.gateway\.listenPort \}\}/u, /nat-t/u], reject: [/1194/u, /\/dev\/net\/tun/u] }],
    ['deploy/kubernetes/validation/ci-values.yaml', { require: [/gateway-a=ikev2:\/\/10\.20\.50\.11/u], reject: [/1194/u] }],
    ['deploy/kubernetes/validation/validate-ha-render.ps1', { require: [/UDP\/500/u, /UDP\/4500/u], reject: [/UDP\/1194/u, /\/dev\/net\/tun CharDevice mount/u] }],
  ];
  const errors = [];
  for (const [relativePath, { require = [], reject = [] }] of checks) {
    const text = await readFile(join(root, relativePath), 'utf8');
    for (const pattern of require) {
      if (!pattern.test(text)) errors.push(`${relativePath} does not prove ${pattern}`);
    }
    for (const pattern of reject) {
      if (pattern.test(text)) errors.push(`${relativePath} retains prohibited production OpenVPN signal ${pattern}`);
    }
  }
  return errors;
}
