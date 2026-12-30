#!/usr/bin/env node
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');

const projectRoot = process.env.KUBEADM_HA_BOOTSTRAP_GUARD_ROOT
  ? resolve(process.env.KUBEADM_HA_BOOTSTRAP_GUARD_ROOT)
  : root;

const files = {
  init: resolve(projectRoot, 'deploy', 'kubernetes', 'kubeadm', 'kubeadm-init.yaml.tmpl'),
  joinControlPlane: resolve(projectRoot, 'deploy', 'kubernetes', 'kubeadm', 'join-control-plane.yaml.tmpl'),
  joinWorker: resolve(projectRoot, 'deploy', 'kubernetes', 'kubeadm', 'join-worker.yaml.tmpl'),
  nodeLayout: resolve(projectRoot, 'deploy', 'kubernetes', 'bootstrap', 'node-layout.example.sh'),
  validateCluster: resolve(projectRoot, 'deploy', 'kubernetes', 'validation', 'validate-cluster.sh'),
};

const expectedNodeLayout = {
  control_planes: new Map([
    ['CHANGE_ME_CP_1', 'zone-a'],
    ['CHANGE_ME_CP_2', 'zone-b'],
    ['CHANGE_ME_CP_3', 'zone-c'],
  ]),
  control_workers: new Map([
    ['CHANGE_ME_CONTROL_WORKER_1', 'zone-a'],
    ['CHANGE_ME_CONTROL_WORKER_2', 'zone-b'],
    ['CHANGE_ME_CONTROL_WORKER_3', 'zone-c'],
  ]),
  gateway_workers: new Map([
    ['CHANGE_ME_GATEWAY_1', 'zone-a'],
    ['CHANGE_ME_GATEWAY_2', 'zone-b'],
    ['CHANGE_ME_GATEWAY_3', 'zone-c'],
    ['CHANGE_ME_GATEWAY_4', 'zone-a'],
  ]),
};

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

async function loadFiles() {
  return Object.fromEntries(
    await Promise.all(
      Object.entries(files).map(async ([name, filename]) => [
        name,
        await readFile(filename, 'utf8'),
      ]),
    ),
  );
}

function countMatches(source, pattern) {
  return [...source.matchAll(pattern)].length;
}

function sameSet(left, right) {
  return left.size === right.size && [...left].every((item) => right.has(item));
}

function recordKeysMatchExactly(record, expectedKeys) {
  if (record === null || typeof record !== 'object' || Array.isArray(record)) return false;
  const actualKeys = Object.keys(record);
  return (
    actualKeys.length === expectedKeys.length
    && expectedKeys.every((key) => Object.hasOwn(record, key))
    && actualKeys.every((key) => expectedKeys.includes(key))
  );
}

function extractLabelRows(source) {
  return [...source.matchAll(/^kubectl label node (?<node>\S+) (?<labels>.+) --overwrite$/gmu)]
    .map((match) => ({
      node: match.groups.node,
      labels: Object.fromEntries(
        match.groups.labels
          .split(/\s+/u)
          .filter((part) => part.includes('='))
          .map((part) => {
            const [key, value] = part.split('=');
            return [key, value];
          }),
      ),
    }));
}

function roleZoneMap(rows, predicate) {
  return new Map(
    rows
      .filter(predicate)
      .map((row) => [row.node, row.labels['topology.kubernetes.io/zone']]),
  );
}

function mapMatchesExpected(actual, expected) {
  return (
    actual.size === expected.size
    && [...expected].every(([node, zone]) => actual.get(node) === zone)
  );
}

function labelRowsHaveExactKeys(rows, predicate, expectedKeys) {
  return rows.filter(predicate).every((row) => recordKeysMatchExactly(row.labels, expectedKeys));
}

function zoneCounts(actual) {
  const counts = {};
  for (const zone of actual.values()) {
    counts[zone] = (counts[zone] ?? 0) + 1;
  }
  return Object.fromEntries(Object.entries(counts).sort(([left], [right]) => left.localeCompare(right)));
}

function maxCount(counts) {
  return Math.max(0, ...Object.values(counts));
}

const outputPath =
  process.env.KUBEADM_HA_BOOTSTRAP_GUARD_EVIDENCE_FILE
  ?? resolve(
    root,
    'deploy',
    'kubernetes',
    'test-evidence',
    `kubeadm-ha-bootstrap-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );

try {
  const source = await loadFiles();
  const labelRows = extractLabelRows(source.nodeLayout);
  const controlPlaneZones = roleZoneMap(labelRows, (row) => /^CHANGE_ME_CP_\d$/u.test(row.node));
  const controlWorkerZones = roleZoneMap(
    labelRows,
    (row) => row.labels['secure-transmission.io/node-role'] === 'control-workload',
  );
  const gatewayWorkerZones = roleZoneMap(
    labelRows,
    (row) => row.labels['secure-transmission.io/node-role'] === 'gateway-firewall',
  );
  const controlWorkerTaints = new Set(
    [...source.nodeLayout.matchAll(/^kubectl taint node (?<node>CHANGE_ME_CONTROL_WORKER_\d) secure-transmission\.io\/control-workload=true:NoSchedule --overwrite$/gmu)]
      .map((match) => match.groups.node),
  );
  const gatewayWorkerTaints = new Set(
    [...source.nodeLayout.matchAll(/^kubectl taint node (?<node>CHANGE_ME_GATEWAY_\d) secure-transmission\.io\/gateway-firewall=true:NoSchedule --overwrite$/gmu)]
      .map((match) => match.groups.node),
  );
  const allRoleLabelNodes = [
    ...controlPlaneZones.keys(),
    ...controlWorkerZones.keys(),
    ...gatewayWorkerZones.keys(),
  ];
  const gatewayZoneCounts = zoneCounts(gatewayWorkerZones);
  const gatewayWorkersAfterLargestZoneLoss = gatewayWorkerZones.size - maxCount(gatewayZoneCounts);
  const layoutCounts = {
    control_planes: countMatches(source.nodeLayout, /^kubectl label node CHANGE_ME_CP_\d /gmu),
    control_workers: countMatches(source.nodeLayout, /^kubectl label node CHANGE_ME_CONTROL_WORKER_\d /gmu),
    gateway_workers: countMatches(source.nodeLayout, /^kubectl label node CHANGE_ME_GATEWAY_\d /gmu),
    control_worker_taints: countMatches(source.nodeLayout, /^kubectl taint node CHANGE_ME_CONTROL_WORKER_\d secure-transmission\.io\/control-workload=true:NoSchedule --overwrite$/gmu),
    gateway_worker_taints: countMatches(source.nodeLayout, /^kubectl taint node CHANGE_ME_GATEWAY_\d secure-transmission\.io\/gateway-firewall=true:NoSchedule --overwrite$/gmu),
    unique_role_label_nodes: new Set(allRoleLabelNodes).size,
    gateway_workers_after_largest_zone_loss: gatewayWorkersAfterLargestZoneLoss,
  };

  const checks = [
    {
      name: 'checked file keys exactly match the kubeadm HA bootstrap source contract',
      passed: recordKeysMatchExactly(files, ['init', 'joinControlPlane', 'joinWorker', 'nodeLayout', 'validateCluster']),
    },
    {
      name: 'expected node-layout role keys exactly match control-plane, control-worker, and gateway/firewall groups',
      passed: recordKeysMatchExactly(expectedNodeLayout, ['control_planes', 'control_workers', 'gateway_workers']),
    },
    check('init template is kubeadm v1beta4 InitConfiguration', source.init, /^apiVersion: kubeadm\.k8s\.io\/v1beta4$[\s\S]*^kind: InitConfiguration$/mu),
    check('cluster template pins Kubernetes v1.36.3', source.init, /^kubernetesVersion: v1\.36\.3$/mu),
    check('cluster template uses external API load-balancer endpoint', source.init, /^controlPlaneEndpoint: CHANGE_ME_API_LB_FQDN:6443$/mu),
    check('API server certificate includes LB FQDN and IP', source.init, /certSANs:[\s\S]*- CHANGE_ME_API_LB_FQDN[\s\S]*- CHANGE_ME_API_LB_IP/u),
    check('API server disables anonymous auth', source.init, /name: anonymous-auth\s+value: "false"/u),
    check('API server uses Node,RBAC authorization', source.init, /name: authorization-mode\s+value: Node,RBAC/u),
    check('API server enables NodeRestriction', source.init, /name: enable-admission-plugins\s+value: NodeRestriction/u),
    check('audit policy and audit log volumes are mounted', source.init, /audit-policy-file[\s\S]*\/etc\/kubernetes\/audit-policy\.yaml[\s\S]*name: audit-log[\s\S]*\/var\/log\/kubernetes\/audit/u),
    check('local stacked etcd data directory is configured', source.init, /etcd:\s+local:\s+dataDir: \/var\/lib\/etcd/u),
    check('kubelet protects kernel defaults and uses seccomp default', source.init, /protectKernelDefaults: true[\s\S]*seccompDefault: true/u),
    check('kubelet disables anonymous auth and readonly port', source.init, /anonymous:\s+enabled: false[\s\S]*readOnlyPort: 0/u),
    check('control-plane join uses API LB endpoint', source.joinControlPlane, /apiServerEndpoint: CHANGE_ME_API_LB_FQDN:6443/u),
    check('control-plane join requires certificate key', source.joinControlPlane, /certificateKey: CHANGE_ME_TWO_HOUR_CERTIFICATE_KEY/u),
    check('control-plane join advertises a local API endpoint', source.joinControlPlane, /controlPlane:[\s\S]*localAPIEndpoint:[\s\S]*advertiseAddress: CHANGE_ME_THIS_CONTROL_PLANE_IP/u),
    check('worker join uses API LB endpoint', source.joinWorker, /apiServerEndpoint: CHANGE_ME_API_LB_FQDN:6443/u),
    absent('worker join cannot create a control plane', source.joinWorker, /^controlPlane:/mu),
    check('node layout has three control planes', source.nodeLayout, /CHANGE_ME_CP_1[\s\S]*CHANGE_ME_CP_2[\s\S]*CHANGE_ME_CP_3/u),
    check('node layout has three control workers', source.nodeLayout, /CHANGE_ME_CONTROL_WORKER_1[\s\S]*CHANGE_ME_CONTROL_WORKER_2[\s\S]*CHANGE_ME_CONTROL_WORKER_3/u),
    check('node layout has four gateway/firewall workers', source.nodeLayout, /CHANGE_ME_GATEWAY_1[\s\S]*CHANGE_ME_GATEWAY_2[\s\S]*CHANGE_ME_GATEWAY_3[\s\S]*CHANGE_ME_GATEWAY_4/u),
    check('node layout spans three topology zones', source.nodeLayout, /zone-a[\s\S]*zone-b[\s\S]*zone-c/u),
    check('node layout taints control workers', source.nodeLayout, /secure-transmission\.io\/control-workload=true:NoSchedule/u),
    check('node layout taints gateway workers', source.nodeLayout, /secure-transmission\.io\/gateway-firewall=true:NoSchedule/u),
    check('cluster validator requires three control planes', source.validateCluster, /need at least 3 control-plane nodes/u),
    check('cluster validator requires three control workers', source.validateCluster, /need at least 3 control-workload workers/u),
    check('cluster validator requires four gateway workers', source.validateCluster, /need at least 4 gateway\/firewall workers/u),
    check('cluster validator requires three failure domains', source.validateCluster, /assert_three_zones 'node-role\.kubernetes\.io\/control-plane'/u),
    check('cluster validator verifies gateway/firewall capacity after largest zone loss', source.validateCluster, /assert_remaining_after_largest_zone_loss 'secure-transmission\.io\/node-role=gateway-firewall' gateway\/firewall 2/u),
    check('cluster validator rejects control-plane/workload overlap', source.validateCluster, /control-plane and workload roles overlap/u),
    check('cluster validator rejects control-workload and gateway/firewall overlap', source.validateCluster, /control-workload and gateway\/firewall roles overlap/u),
    check('cluster validator requires default-deny namespaces', source.validateCluster, /get networkpolicy default-deny/u),
    {
      name: 'control-plane label rows contain only the commissioned zone label',
      passed: labelRowsHaveExactKeys(
        labelRows,
        (row) => /^CHANGE_ME_CP_\d$/u.test(row.node),
        ['topology.kubernetes.io/zone'],
      ),
    },
    {
      name: 'control-workload label rows contain only the commissioned role and zone labels',
      passed: labelRowsHaveExactKeys(
        labelRows,
        (row) => row.labels['secure-transmission.io/node-role'] === 'control-workload',
        ['secure-transmission.io/node-role', 'topology.kubernetes.io/zone'],
      ),
    },
    {
      name: 'gateway/firewall label rows contain only the commissioned role and zone labels',
      passed: labelRowsHaveExactKeys(
        labelRows,
        (row) => row.labels['secure-transmission.io/node-role'] === 'gateway-firewall',
        ['secure-transmission.io/node-role', 'topology.kubernetes.io/zone'],
      ),
    },
  ];

  checks.push({
    name: 'node layout exact role counts are 3 control planes, 3 control workers, 4 gateway workers',
    passed:
      layoutCounts.control_planes === 3
      && layoutCounts.control_workers === 3
      && layoutCounts.gateway_workers === 4
      && layoutCounts.control_worker_taints === 3
      && layoutCounts.gateway_worker_taints === 4,
  });
  checks.push({
    name: 'node layout placeholders are exact and unique across control-plane, control-worker, and gateway/firewall role labels',
    passed:
      allRoleLabelNodes.length === 10
      && layoutCounts.unique_role_label_nodes === 10
      && sameSet(new Set(controlPlaneZones.keys()), new Set(expectedNodeLayout.control_planes.keys()))
      && sameSet(new Set(controlWorkerZones.keys()), new Set(expectedNodeLayout.control_workers.keys()))
      && sameSet(new Set(gatewayWorkerZones.keys()), new Set(expectedNodeLayout.gateway_workers.keys())),
  });
  checks.push({
    name: 'node layout pins the commissioned three-zone distribution for each role',
    passed:
      mapMatchesExpected(controlPlaneZones, expectedNodeLayout.control_planes)
      && mapMatchesExpected(controlWorkerZones, expectedNodeLayout.control_workers)
      && mapMatchesExpected(gatewayWorkerZones, expectedNodeLayout.gateway_workers),
  });
  checks.push({
    name: 'node layout taints match every dedicated control-worker and gateway/firewall node exactly once',
    passed:
      sameSet(controlWorkerTaints, new Set(expectedNodeLayout.control_workers.keys()))
      && sameSet(gatewayWorkerTaints, new Set(expectedNodeLayout.gateway_workers.keys())),
  });
  checks.push({
    name: 'gateway/firewall workers retain at least two nodes after the largest single-zone loss',
    passed: gatewayWorkersAfterLargestZoneLoss >= 2,
  });

  const result = {
    kind: 'secure-transmission.kubeadm-ha-bootstrap-guard-result.v1',
    generated_at_utc: new Date().toISOString(),
    checked_files: files,
    layout_counts: layoutCounts,
    expected_node_layout: {
      control_planes: Object.fromEntries(expectedNodeLayout.control_planes),
      control_workers: Object.fromEntries(expectedNodeLayout.control_workers),
      gateway_workers: Object.fromEntries(expectedNodeLayout.gateway_workers),
    },
    observed_zone_counts: {
      control_planes: zoneCounts(controlPlaneZones),
      control_workers: zoneCounts(controlWorkerZones),
      gateway_workers: gatewayZoneCounts,
    },
    checks,
    result: checks.every((item) => item.passed) ? 'pass' : 'fail',
    proof_boundary:
      'Static local kubeadm/bootstrap HA evidence. It proves the shipped templates retain an external API load-balancer endpoint, stacked local etcd, hardened API/kubelet settings, control-plane and worker join separation, an exact 3 control-plane / 3 control-worker / 4 gateway-firewall node layout across three zones, unique role placeholders, exact role taints, gateway/firewall capacity after the largest single-zone loss, and a live-cluster validator for those invariants. It does not replace checksum-verified kubeadm native validation or commissioned cluster failover/CNI/load-balancer evidence.',
  };

  await mkdir(dirname(outputPath), { recursive: true });
  await writeFile(outputPath, `${JSON.stringify(result, null, 2)}\n`, 'utf8');
  console.log(JSON.stringify({ ...result, evidence_file: outputPath }));
  if (result.result !== 'pass') process.exitCode = 1;
} catch (error) {
  console.error(`${error?.code ?? error?.name ?? 'ERROR'}: ${error?.message ?? error}`);
  process.exitCode = 1;
}
