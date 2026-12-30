import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const scriptDirectory = path.dirname(fileURLToPath(import.meta.url));
const repositoryRoot = path.resolve(scriptDirectory, '../..');
const docsDirectory = path.join(repositoryRoot, 'tmp', 'document-exports');

mkdirSync(docsDirectory, { recursive: true });

const WIDTH = 4800;
const HEIGHT = 2700;

const C = {
  background: '#F3F6FA',
  panel: '#FFFFFF',
  panelAlt: '#F8FAFC',
  navy: '#102A43',
  navy2: '#163F63',
  text: '#172B3A',
  muted: '#52687A',
  border: '#A9BBC9',
  blue: '#0E5A8A',
  blueLight: '#E6F2FA',
  purple: '#6B46C1',
  purpleLight: '#F1ECFB',
  green: '#247A4A',
  greenLight: '#E7F5ED',
  amber: '#9A5B00',
  amberLight: '#FFF2D5',
  red: '#B4232D',
  redLight: '#FDEBED',
  gray: '#667784',
  grayLight: '#EEF2F5',
  teal: '#087E8B',
  tealLight: '#E4F5F7',
  zoneA: '#EAF3FF',
  zoneB: '#E9F8F1',
  zoneC: '#F5EEFF',
  white: '#FFFFFF',
};

const svg = [];
const drawioCells = [];
let sequence = 0;

function id(prefix) {
  sequence += 1;
  return `${prefix}-${sequence}`;
}

function xml(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&apos;');
}

function drawioValue(value) {
  return xml(value).replaceAll('\n', '&#xa;');
}

function addVertex(cellId, value, x, y, width, height, style) {
  drawioCells.push(
    `<mxCell id="${xml(cellId)}" value="${drawioValue(value)}" style="${xml(style)}" vertex="1" parent="1">` +
      `<mxGeometry x="${x}" y="${y}" width="${width}" height="${height}" as="geometry"/>` +
    '</mxCell>',
  );
}

function rect(x, y, width, height, options = {}) {
  const cellId = options.id ?? id('rect');
  const {
    fill = C.white,
    stroke = C.border,
    strokeWidth = 2,
    radius = 18,
    dash = '',
    opacity = 1,
    shadow = false,
  } = options;
  const dashAttribute = dash ? ` stroke-dasharray="${dash}"` : '';
  const filterAttribute = shadow ? ' filter="url(#shadow)"' : '';
  svg.push(
    `<rect id="${xml(cellId)}" x="${x}" y="${y}" width="${width}" height="${height}" rx="${radius}" ` +
      `fill="${fill}" fill-opacity="${opacity}" stroke="${stroke}" stroke-width="${strokeWidth}"${dashAttribute}${filterAttribute}/>`
  );
  addVertex(
    cellId,
    '',
    x,
    y,
    width,
    height,
    `rounded=${radius > 0 ? 1 : 0};whiteSpace=wrap;html=0;fillColor=${fill};strokeColor=${stroke};` +
      `strokeWidth=${strokeWidth};${dash ? 'dashed=1;dashPattern=8 6;' : ''}opacity=${Math.round(opacity * 100)};`,
  );
  return cellId;
}

function textBlock(x, y, width, lines, options = {}) {
  const cellId = options.id ?? id('text');
  const textLines = Array.isArray(lines) ? lines : String(lines).split('\n');
  const {
    size = 27,
    lineHeight = 1.25,
    weight = 400,
    color = C.text,
    align = 'left',
    italic = false,
    letterSpacing = 0,
  } = options;
  const anchor = align === 'center' ? 'middle' : align === 'right' ? 'end' : 'start';
  const textX = align === 'center' ? x + width / 2 : align === 'right' ? x + width : x;
  const tspans = textLines.map((line, index) =>
    `<tspan x="${textX}" y="${y + index * size * lineHeight}">${xml(line)}</tspan>`
  ).join('');
  svg.push(
    `<text id="${xml(cellId)}" font-family="Segoe UI, Arial, sans-serif" font-size="${size}" ` +
      `font-weight="${weight}" fill="${color}" text-anchor="${anchor}" ` +
      `font-style="${italic ? 'italic' : 'normal'}" letter-spacing="${letterSpacing}">${tspans}</text>`
  );
  const height = Math.max(size * 1.25, textLines.length * size * lineHeight);
  addVertex(
    cellId,
    textLines.join('\n'),
    x,
    y - size,
    width,
    height,
    `text;html=0;strokeColor=none;fillColor=none;whiteSpace=wrap;overflow=hidden;` +
      `fontFamily=Segoe UI;fontSize=${size};fontStyle=${weight >= 600 ? 1 : 0};fontColor=${color};` +
      `align=${align};verticalAlign=top;spacing=0;${italic ? 'italic=1;' : ''}`,
  );
  return cellId;
}

function badge(x, y, width, label, kind = 'implemented', options = {}) {
  const palette = {
    implemented: [C.greenLight, C.green],
    spike: [C.purpleLight, C.purple],
    gated: [C.amberLight, C.amber],
    external: [C.blueLight, C.blue],
    acceptance: [C.grayLight, C.gray],
    rfi: [C.redLight, C.red],
    info: [C.tealLight, C.teal],
  }[kind];
  const height = options.height ?? 36;
  rect(x, y, width, height, {
    id: options.id ?? id('badge-bg'),
    fill: palette[0],
    stroke: palette[1],
    strokeWidth: 1.5,
    radius: height / 2,
  });
  textBlock(x + 10, y + height * 0.69, width - 20, label, {
    id: id('badge-text'),
    size: options.size ?? 19,
    weight: 700,
    color: palette[1],
    align: 'center',
  });
}

function panel(x, y, width, height, title, number, options = {}) {
  const cellId = rect(x, y, width, height, {
    id: options.id ?? id('panel'),
    fill: options.fill ?? C.panel,
    stroke: options.stroke ?? '#8DA4B5',
    strokeWidth: options.strokeWidth ?? 2,
    radius: 24,
    shadow: options.shadow ?? true,
  });
  rect(x, y, width, 64, {
    id: id('panel-header'),
    fill: options.headerFill ?? C.navy2,
    stroke: options.headerFill ?? C.navy2,
    strokeWidth: 0,
    radius: 24,
  });
  rect(x, y + 38, width, 26, {
    id: id('panel-header-square'),
    fill: options.headerFill ?? C.navy2,
    stroke: options.headerFill ?? C.navy2,
    strokeWidth: 0,
    radius: 0,
  });
  if (number) {
    badge(x + 18, y + 14, 48, number, 'info', { height: 36, size: 20 });
  }
  textBlock(x + (number ? 82 : 24), y + 43, width - (number ? 106 : 48), title, {
    id: id('panel-title'),
    size: options.titleSize ?? 30,
    weight: 700,
    color: C.white,
  });
  return cellId;
}

function card(x, y, width, height, title, bodyLines = [], options = {}) {
  const cellId = rect(x, y, width, height, {
    id: options.id ?? id('card'),
    fill: options.fill ?? C.white,
    stroke: options.stroke ?? C.border,
    strokeWidth: options.strokeWidth ?? 2,
    radius: options.radius ?? 16,
    dash: options.dash ?? '',
    shadow: options.shadow ?? false,
  });
  const titleSize = options.titleSize ?? 25;
  textBlock(x + 18, y + 34, width - 36, title, {
    id: id('card-title'),
    size: titleSize,
    weight: 700,
    color: options.titleColor ?? C.navy,
    align: options.titleAlign ?? 'left',
  });
  if (bodyLines.length > 0) {
    textBlock(x + 18, y + 70, width - 36, bodyLines, {
      id: id('card-body'),
      size: options.bodySize ?? 21,
      lineHeight: options.lineHeight ?? 1.28,
      color: options.bodyColor ?? C.text,
      align: options.bodyAlign ?? 'left',
    });
  }
  if (options.status) {
    badge(
      x + 16,
      y + height - (options.statusHeight ?? 42),
      Math.min(width - 32, options.statusWidth ?? width - 32),
      options.status,
      options.statusKind ?? 'implemented',
      { height: options.statusBadgeHeight ?? 30, size: options.statusSize ?? 17 },
    );
  }
  return cellId;
}

function pod(x, y, width, label, kind = 'implemented', options = {}) {
  const palette = {
    implemented: [C.greenLight, C.green],
    gated: [C.amberLight, C.amber],
    transient: [C.grayLight, C.gray],
  }[kind];
  const height = options.height ?? 48;
  rect(x, y, width, height, {
    id: options.id ?? id('pod'),
    fill: palette[0],
    stroke: palette[1],
    strokeWidth: 1.5,
    radius: 22,
  });
  textBlock(x + 8, y + height * 0.67, width - 16, label, {
    id: id('pod-text'),
    size: options.size ?? 18,
    weight: 650,
    color: palette[1],
    align: 'center',
  });
}

function markerFor(color) {
  if (color === C.blue) return 'arrow-blue';
  if (color === C.purple) return 'arrow-purple';
  if (color === C.green) return 'arrow-green';
  if (color === C.red) return 'arrow-red';
  if (color === C.gray) return 'arrow-gray';
  return 'arrow-navy';
}

function edge(points, options = {}) {
  const cellId = options.id ?? id('edge');
  const {
    color = C.navy,
    width = 5,
    dash = '',
    arrow = true,
    opacity = 1,
  } = options;
  const pointString = points.map(([x, y]) => `${x},${y}`).join(' ');
  svg.push(
    `<polyline id="${xml(cellId)}" points="${pointString}" fill="none" stroke="${color}" ` +
      `stroke-width="${width}" stroke-linejoin="round" stroke-linecap="round" ` +
      `${dash ? `stroke-dasharray="${dash}" ` : ''}opacity="${opacity}" ` +
      `${arrow ? `marker-end="url(#${markerFor(color)})"` : ''}/>`
  );

  const source = points[0];
  const target = points.at(-1);
  const waypoints = points.slice(1, -1)
    .map(([x, y]) => `<mxPoint x="${x}" y="${y}"/>`)
    .join('');
  drawioCells.push(
    `<mxCell id="${xml(cellId)}" value="" style="edgeStyle=orthogonalEdgeStyle;rounded=0;html=0;` +
      `strokeColor=${color};strokeWidth=${width};${dash ? 'dashed=1;dashPattern=8 6;' : ''}` +
      `endArrow=${arrow ? 'block' : 'none'};endFill=1;" edge="1" parent="1">` +
      `<mxGeometry relative="1" as="geometry">` +
      `<mxPoint x="${source[0]}" y="${source[1]}" as="sourcePoint"/>` +
      `<mxPoint x="${target[0]}" y="${target[1]}" as="targetPoint"/>` +
      `${waypoints ? `<Array as="points">${waypoints}</Array>` : ''}` +
      `</mxGeometry></mxCell>`
  );
  return cellId;
}

function flowLabel(x, y, width, lines, options = {}) {
  const textLines = Array.isArray(lines) ? lines : [lines];
  const height = options.height ?? Math.max(34, textLines.length * 25 + 12);
  rect(x, y, width, height, {
    id: options.id ?? id('flow-label'),
    fill: options.fill ?? C.white,
    stroke: options.stroke ?? '#C8D4DE',
    strokeWidth: 1.2,
    radius: 12,
    opacity: options.opacity ?? 0.97,
  });
  textBlock(x + 8, y + 24, width - 16, textLines, {
    id: id('flow-label-text'),
    size: options.size ?? 18,
    lineHeight: 1.18,
    weight: options.weight ?? 650,
    color: options.color ?? C.text,
    align: 'center',
  });
}

function stopSymbol(x, y, radius = 30) {
  const cellId = id('stop');
  svg.push(
    `<circle id="${cellId}" cx="${x}" cy="${y}" r="${radius}" fill="${C.redLight}" stroke="${C.red}" stroke-width="5"/>` +
    `<line x1="${x - radius * 0.55}" y1="${y - radius * 0.55}" x2="${x + radius * 0.55}" y2="${y + radius * 0.55}" ` +
      `stroke="${C.red}" stroke-width="7" stroke-linecap="round"/>`
  );
  addVertex(
    cellId,
    'BLOCKED',
    x - radius,
    y - radius,
    radius * 2,
    radius * 2,
    `ellipse;whiteSpace=wrap;html=0;fillColor=${C.redLight};strokeColor=${C.red};strokeWidth=5;` +
      `fontColor=${C.red};fontSize=14;fontStyle=1;`,
  );
}

svg.push(
  `<?xml version="1.0" encoding="UTF-8"?>`,
  `<svg xmlns="http://www.w3.org/2000/svg" width="100%" height="100%" viewBox="0 0 ${WIDTH} ${HEIGHT}" ` +
    `role="img" aria-labelledby="diagram-title diagram-description">`,
  `<title id="diagram-title">Secure Transmission master architecture</title>`,
  `<desc id="diagram-description">Production-oriented Secure Transmission architecture showing physical Proxmox failure domains, virtual machines, Kubernetes nodes and pods, gateway cells, end-to-end traffic, hybrid post-quantum key establishment, signed control artifacts, and high-availability limitations.</desc>`,
  `<defs>`,
  `<filter id="shadow" x="-20%" y="-20%" width="140%" height="140%"><feDropShadow dx="0" dy="5" stdDeviation="8" flood-color="#102A43" flood-opacity="0.13"/></filter>`,
  `<marker id="arrow-navy" markerWidth="12" markerHeight="12" refX="10" refY="6" orient="auto"><path d="M0,0 L12,6 L0,12 z" fill="${C.navy}"/></marker>`,
  `<marker id="arrow-blue" markerWidth="12" markerHeight="12" refX="10" refY="6" orient="auto"><path d="M0,0 L12,6 L0,12 z" fill="${C.blue}"/></marker>`,
  `<marker id="arrow-purple" markerWidth="12" markerHeight="12" refX="10" refY="6" orient="auto"><path d="M0,0 L12,6 L0,12 z" fill="${C.purple}"/></marker>`,
  `<marker id="arrow-green" markerWidth="12" markerHeight="12" refX="10" refY="6" orient="auto"><path d="M0,0 L12,6 L0,12 z" fill="${C.green}"/></marker>`,
  `<marker id="arrow-red" markerWidth="12" markerHeight="12" refX="10" refY="6" orient="auto"><path d="M0,0 L12,6 L0,12 z" fill="${C.red}"/></marker>`,
  `<marker id="arrow-gray" markerWidth="12" markerHeight="12" refX="10" refY="6" orient="auto"><path d="M0,0 L12,6 L0,12 z" fill="${C.gray}"/></marker>`,
  `</defs>`,
  `<rect x="0" y="0" width="${WIDTH}" height="${HEIGHT}" fill="${C.background}"/>`,
);

// Header
rect(0, 0, WIDTH, 170, { id: 'header', fill: C.navy, stroke: C.navy, strokeWidth: 0, radius: 0 });
textBlock(74, 68, 3150, 'Secure Transmission — Master Architecture:', {
  id: 'header-title',
  size: 57,
  weight: 750,
  color: C.white,
});
textBlock(76, 119, 3200, 'Hybrid PQC Key Establishment, High Availability, Machines, VMs, Kubernetes Nodes, and Pods', {
  id: 'header-subtitle',
  size: 27,
  weight: 450,
  color: '#D8E7F1',
});
badge(3410, 34, 410, 'TARGET PRODUCTION ARCHITECTURE', 'external', { height: 42, size: 19 });
badge(3840, 34, 330, 'ACCEPTANCE-GATED', 'gated', { height: 42, size: 19 });
badge(4190, 34, 540, 'SITE VALUES / PHYSICAL HA UNCOMMISSIONED', 'rfi', { height: 42, size: 17 });
textBlock(3410, 113, 1320, 'Target production architecture with implementation and commissioning status', {
  id: 'header-note',
  size: 20,
  weight: 650,
  color: '#C8DCEA',
  align: 'right',
});
textBlock(3410, 143, 1320, 'Repository-grounded • no IPs, FQDNs, products, or backend ports invented', {
  id: 'header-evidence-note',
  size: 16,
  weight: 450,
  color: '#AFC7D8',
  align: 'right',
});

// Top-left physical topology panel.
panel(50, 190, 3550, 870, 'Physical HA and workload placement', '1');
rect(80, 268, 3490, 66, {
  id: 'proxmox-ribbon',
  fill: C.tealLight,
  stroke: C.teal,
  strokeWidth: 1.5,
  radius: 14,
});
textBlock(102, 296, 3446, [
  '3-node Proxmox target • Corosync/quorum • watchdog/fencing • HA groups • Ceph/RBD 3 replicas / min 2 • redundant networks/power • off-cluster backup',
  'Namespace scope is logical across worker nodes; PDBs constrain voluntary disruption only.',
], {
  id: 'proxmox-ribbon-text',
  size: 19,
  lineHeight: 1.18,
  weight: 650,
  color: C.teal,
  align: 'center',
},
);
badge(2985, 344, 565, 'ILLUSTRATIVE VM PLACEMENT — CONFIRM IN LLD', 'rfi', { height: 34, size: 17 });

const zoneX = [80, 1235, 2390];
const zoneNames = ['A', 'B', 'C'];
const zoneLabels = ['zone-a', 'zone-b', 'zone-c'];
const zoneFills = [C.zoneA, C.zoneB, C.zoneC];
const cpNames = ['cp-a / etcd-1', 'cp-b / etcd-2', 'cp-c / etcd-3'];
const workerNames = ['control-worker-a', 'control-worker-b', 'control-worker-c'];
const podSets = [
  [['API-1 • TCP 3000', 'implemented'], ['Web-1 • 8443/8080', 'implemented'], ['Integration-1', 'implemented'], ['Support-1 • 8095', 'gated']],
  [['API-2 • TCP 3000', 'implemented'], ['Web-2 • 8443/8080', 'implemented'], ['Integration-2', 'implemented'], ['Support-2 • 8095', 'gated']],
  [['API-3 • TCP 3000', 'implemented'], ['Migration Job', 'transient'], ['Integration-3', 'implemented'], ['Support-3 • 8095', 'gated']],
];

for (let index = 0; index < 3; index += 1) {
  const x = zoneX[index];
  rect(x, 350, 1120, 680, {
    id: `zone-${zoneNames[index].toLowerCase()}`,
    fill: zoneFills[index],
    stroke: index === 0 ? '#4D88C7' : index === 1 ? '#3B956C' : '#8D65C5',
    strokeWidth: 2.5,
    radius: 20,
  });
  textBlock(x + 22, 392, 1076, `Physical Machine ${zoneNames[index]} / Proxmox / ${zoneLabels[index]}`, {
    id: `zone-${zoneNames[index].toLowerCase()}-title`,
    size: 28,
    weight: 750,
    color: C.navy,
  });
  textBlock(x + 22, 423, 1076, 'TARGET / external commissioning • distinct rack / power / network failure domain', {
    id: `zone-${zoneNames[index].toLowerCase()}-status`,
    size: 18,
    weight: 600,
    color: C.amber,
  });

  card(x + 22, 452, 400, 190, `VM / Kubernetes node: ${cpNames[index]}`, [
    'kube-apiserver + control components',
    'stacked etcd • 2-of-3 quorum',
    'NoSchedule • no application pods',
  ], {
    id: `cp-card-${index + 1}`,
    fill: '#FFFFFFD9',
    stroke: C.blue,
    bodySize: 19,
    titleSize: 22,
    status: 'CONTROL PLANE',
    statusKind: 'external',
    statusWidth: 180,
  });

  card(x + 442, 452, 656, 340, `VM / Kubernetes node: ${workerNames[index]}`, [
    'taint: control-workload • default-deny NetworkPolicy',
    'pods scheduled with hard anti-affinity / topology spread',
  ], {
    id: `worker-card-${index + 1}`,
    fill: '#FFFFFFE8',
    stroke: C.green,
    bodySize: 18,
    titleSize: 22,
  });

  const podStartX = x + 464;
  const podStartY = 570;
  pod(podStartX, podStartY, 290, podSets[index][0][0], podSets[index][0][1]);
  pod(podStartX + 310, podStartY, 290, podSets[index][1][0], podSets[index][1][1]);
  pod(podStartX, podStartY + 62, 290, podSets[index][2][0], podSets[index][2][1]);
  pod(podStartX + 310, podStartY + 62, 290, podSets[index][3][0], podSets[index][3][1]);
  textBlock(x + 464, 714, 610,
    index === 0
      ? 'API ×3 / PDB 2 • api-a + api-b select this same pool'
      : index === 1
        ? 'Web ×2 / PDB 1 • NodePort 32443 → 8443 • Local'
        : 'Integration ×3/PDB 2 • Support ×3/PDB 2 gated • migration blocks',
    {
      id: `worker-summary-${index + 1}`,
      size: 17,
      weight: 600,
      color: C.muted,
      align: 'center',
    },
  );
  textBlock(x + 464, 757, 610, 'namespace: secure-transmission-control (cluster-scoped)', {
    id: `worker-namespace-${index + 1}`,
    size: 14,
    weight: 650,
    color: C.purple,
    align: 'center',
  });
}

function gatewayCard(x, y, width, gatewayId, zoneName) {
  card(x, y, width, 210, `Dedicated gateway/firewall VM: ${gatewayId}`, [
    'NODE-RESIDENT systemd services — not pods',
    'startup: default-drop → firewall Ready → strongSwan → agent → advertise',
    'root reconciler + nftables/conntrack • strongSwan IKEv2/IPsec + XFRM',
    'VICI lifecycle • signed ACK • durable high-water',
    `unique UDP 500/4500 endpoint + pool • 100 sessions/node • ${zoneName}`,
  ], {
    id: `gateway-${gatewayId.toLowerCase()}`,
    fill: C.amberLight,
    stroke: C.amber,
    titleSize: 22,
    bodySize: 16,
    lineHeight: 1.18,
    status: 'TARGET / GATED • tainted; no ordinary workloads',
    statusKind: 'gated',
    statusSize: 15,
  });
}

gatewayCard(102, 808, 526, 'G1', 'zone-a');
gatewayCard(650, 808, 528, 'G4', 'zone-a example / RFI');
gatewayCard(1257, 808, 1076, 'G2', 'zone-b');
gatewayCard(2412, 808, 1076, 'G3', 'zone-c');

// Namespace is cluster-scoped. Dashed local outlines identify its pods on each
// worker without falsely nesting the namespace inside a Kubernetes node.
for (const x of zoneX) {
  rect(x + 452, 548, 636, 132, {
    id: `namespace-local-outline-${x}`,
    fill: C.white,
    stroke: C.purple,
    strokeWidth: 2,
    radius: 14,
    dash: '11 8',
    opacity: 0.01,
  });
}

// HA/quorum rails.
edge([[492, 485], [492, 438], [2812, 438], [2812, 485]], {
  id: 'etcd-quorum-rail',
  color: C.green,
  width: 3.5,
  dash: '10 8',
  arrow: false,
});
flowLabel(1460, 414, 530, 'R1 • stacked-etcd replication • quorum 2/3', {
  id: 'etcd-quorum-label',
  fill: C.greenLight,
  stroke: C.green,
  color: C.green,
  size: 18,
  height: 38,
});

// External services panel.
panel(3630, 190, 1120, 870, 'External HA dependencies', '2', { headerFill: C.blue });
badge(4040, 268, 675, 'EXTERNAL COMMISSIONING REQUIRED — NOT DEPLOYED BY THIS CHART', 'external', {
  height: 36,
  size: 17,
});
card(3660, 320, 1060, 150, 'Entry and endpoint infrastructure', [
  'redundant Kubernetes API LB • TCP 6443',
  'portal/broker L4 LB • TCP 443 TLS pass-through',
  'four health-aware per-gateway LB/BGP advertisements',
], {
  id: 'external-entry',
  fill: C.blueLight,
  stroke: C.blue,
  titleSize: 23,
  bodySize: 19,
});
card(3660, 490, 1060, 170, 'Trust and time services', [
  'HA IdP/MFA • OIDC Authorization Code + PKCE S256',
  'offline Root CA • redundant CA/RA/HSM • CRL/OCSP',
  'authoritative + recursive DNS • UDP/TCP 53 • HA NTP UDP 123',
], {
  id: 'external-trust',
  fill: C.purpleLight,
  stroke: C.purple,
  titleSize: 23,
  bodySize: 19,
});
card(3660, 680, 1060, 150, 'State, operations, and custody', [
  'HA PostgreSQL • TCP 5432 • TLS verify-full • backup/restore',
  'SIEM/WORM + monitoring • offline registry/mirrors',
  'encrypted off-cluster backup • RPO/RTO TBD',
], {
  id: 'external-state',
  fill: C.greenLight,
  stroke: C.green,
  titleSize: 23,
  bodySize: 19,
});
card(3660, 850, 1060, 180, 'External product authorities', [
  'HexDNS manager/resolvers • signed/versioned contract',
  'released-key cryptographic verification: TARGET / GATED',
  'HexShield proxy pool ≥2 • server-edge firewall HA • backends',
  'TLS termination / re-encryption / backend mTLS: TBD in LLD',
], {
  id: 'external-products',
  fill: C.amberLight,
  stroke: C.amber,
  titleSize: 23,
  bodySize: 18,
});

// Main path and control-plane panel.
panel(50, 1080, 4700, 590, 'Authoritative data, administration, identity, and policy paths', '3');
textBlock(82, 1174, 900, 'DATA PLANE — representative active path', {
  id: 'data-lane-label',
  size: 22,
  weight: 750,
  color: C.navy,
});

card(80, 1200, 640, 218, 'Managed Windows PC', [
  'UI + system-browser OIDC',
  'privileged service • TPM ECDSA P-256, non-exportable',
  'IKEv2/IPsec • WFP kill switch • protected DNS/routes',
  'No PFX • [KX-1] handshake endpoint',
], {
  id: 'windows-client',
  fill: C.blueLight,
  stroke: C.blue,
  titleSize: 25,
  bodySize: 19,
  status: 'IMPLEMENTED FOUNDATION / PRODUCTION ACCEPTANCE GATED',
  statusKind: 'gated',
  statusSize: 14,
});
card(820, 1230, 300, 150, 'Access / distribution', [
  'VLAN / VRF / ACL',
  'bootstrap services only',
], {
  id: 'access-network',
  fill: C.grayLight,
  stroke: C.gray,
  titleSize: 22,
  bodySize: 18,
  titleAlign: 'center',
  bodyAlign: 'center',
});
card(1240, 1200, 730, 218, 'Gateway fleet G1–G4', [
  'four configured fixed endpoints • UDP 500/4500 • immutable gateway_id',
  'exclusive tunnel pool + 100-session ceiling per gateway',
  'strict tunnel admission + one-use assertion redemption',
  'exact tuple host nftables / conntrack PEP',
], {
  id: 'gateway-fleet',
  fill: C.amberLight,
  stroke: C.amber,
  titleSize: 25,
  bodySize: 19,
  status: 'NO arbitrary shared UDP VIP — assertions are gateway-ID-bound',
  statusKind: 'gated',
  statusSize: 14,
});
card(2090, 1200, 620, 218, 'Protected VIP / HexShield proxy pool', [
  '≥2 instances across failure domains',
  'exact Host/SNI routing • registered backend projection',
  'TLS termination / re-encryption / backend mTLS: TBD',
], {
  id: 'hexshield-proxy',
  fill: C.purpleLight,
  stroke: C.purple,
  titleSize: 23,
  bodySize: 18,
  status: 'EXTERNAL COMMISSIONING REQUIRED',
  statusKind: 'external',
  statusSize: 15,
});
card(2830, 1200, 500, 218, 'Server-edge firewall HA', [
  'separate routed boundary',
  'default drop • constrained source path',
  'registered backend ports only',
], {
  id: 'server-edge-firewall',
  fill: C.redLight,
  stroke: C.red,
  titleSize: 23,
  bodySize: 18,
  status: 'EXTERNAL HA / NO-BYPASS EVIDENCE',
  statusKind: 'external',
  statusSize: 14,
});
card(3450, 1200, 600, 218, 'Registered backend application pool', [
  'manifest/site-specific listener and health checks',
  'host firewall accepts only protected path',
  'response returns through proxy + firewall + tunnel',
], {
  id: 'backend-pool',
  fill: C.greenLight,
  stroke: C.green,
  titleSize: 23,
  bodySize: 18,
  status: 'BACKEND PORT / TLS BEHAVIOR: TBD IN LLD',
  statusKind: 'rfi',
  statusSize: 14,
});
card(4200, 1225, 500, 165, 'Telemetry rail', [
  'session / decision / auth / deny',
  'nftables / proxy / HA events',
  '→ commissioned SIEM/WORM',
], {
  id: 'telemetry',
  fill: C.grayLight,
  stroke: C.gray,
  titleSize: 22,
  bodySize: 18,
});

edge([[720, 1310], [820, 1310]], { id: 'n1-client-access', color: C.navy, width: 7 });
edge([[1120, 1310], [1240, 1310]], { id: 'n2-access-gateway', color: C.navy, width: 7 });
edge([[1970, 1310], [2090, 1310]], { id: 'n3-gateway-proxy', color: C.navy, width: 7 });
edge([[2710, 1310], [2830, 1310]], { id: 'n4-proxy-firewall', color: C.navy, width: 7 });
edge([[3330, 1310], [3450, 1310]], { id: 'n5-firewall-backend', color: C.navy, width: 7 });
edge([[4050, 1310], [4200, 1310]], { id: 'm1-telemetry', color: C.gray, width: 3, dash: '8 7' });

flowLabel(690, 1158, 170, 'N1 • routed', { size: 16, height: 34 });
flowLabel(1055, 1152, 260, ['N2 • UDP 500/4500', 'IKEv2/IPsec'], {
  size: 15,
  height: 52,
  fill: C.purpleLight,
  stroke: C.purple,
  color: C.purple,
});
flowLabel(1925, 1148, 290, ['N3 • exact allowed tuple', 'tunnel IP → app VIP'], { size: 15, height: 54 });
flowLabel(2660, 1158, 220, 'N4 • proxy path', { size: 15, height: 34 });
flowLabel(3280, 1148, 230, ['N5 • registered', 'backend only'], { size: 15, height: 54 });

// Denied bypass rail.
card(80, 1428, 1210, 82, 'NON-TUNNEL SOURCES', [
  'LAN • admin • pods/nodes • identity/DNS • backup/monitoring',
], {
  id: 'non-tunnel-sources',
  fill: C.redLight,
  stroke: C.red,
  titleSize: 18,
  bodySize: 16,
  titleColor: C.red,
});
edge([[1290, 1473], [1940, 1473]], {
  id: 'blocked-bypass',
  color: C.red,
  width: 5,
  dash: '12 8',
});
stopSymbol(2000, 1473, 30);
flowLabel(1330, 1428, 570, 'NO DIRECT ROUTE OR ALLOW RULE — tunnel path required', {
  id: 'blocked-label',
  fill: C.redLight,
  stroke: C.red,
  color: C.red,
  size: 17,
  height: 38,
});
edge([[2032, 1473], [2330, 1473], [2330, 1420]], {
  id: 'blocked-to-vip',
  color: C.red,
  width: 3,
  dash: '9 7',
  arrow: false,
  opacity: 0.75,
});
edge([[2032, 1473], [3670, 1473], [3670, 1420]], {
  id: 'blocked-to-backend',
  color: C.red,
  width: 3,
  dash: '9 7',
  arrow: false,
  opacity: 0.75,
});

// Compact control/management rail.
textBlock(2110, 1524, 550, 'CONTROL / MANAGEMENT PLANE', {
  id: 'control-lane-label',
  size: 20,
  weight: 750,
  color: C.blue,
});
const controlCards = [
  [80, 1540, 430, 'Admin / jump host', ['named admin • MFA • management VLAN']],
  [570, 1540, 470, 'Redundant L4 LB', ['TCP 443 pass-through • preserves SNI/source']],
  [1100, 1540, 520, 'Web NodePort + NGINX', ['32443 → pod 8443 • TLS terminates here']],
  [1680, 1540, 420, 'API pods ×3', ['TCP 3000 • aliases select same pool']],
  [2160, 1540, 430, 'HA PostgreSQL', ['TCP 5432 • TLS verify-full']],
  [2650, 1540, 470, 'IdP / MFA', ['OIDC Code + PKCE S256 • password + TOTP']],
  [3180, 1540, 470, 'CA / RA / HSM', ['TPM CSR/AIK → public cert chain • no PFX']],
  [3710, 1540, 1010, 'Gateway agent → broker external FQDN', [
    'TLS 1.3 mTLS + gateway-bound bearer • TCP 443',
    'assertion redeem • policy/revocation • runtime heartbeat',
  ]],
];
for (const [x, y, width, title, lines] of controlCards) {
  card(x, y, width, 100, title, lines, {
    id: `control-${title.toLowerCase().replaceAll(/[^a-z0-9]+/g, '-')}`,
    fill: C.blueLight,
    stroke: C.blue,
    titleSize: 18,
    bodySize: 15,
    lineHeight: 1.12,
  });
}
edge([[510, 1590], [570, 1590]], { id: 'c1-admin-lb', color: C.blue, width: 3.5, dash: '9 7' });
edge([[1040, 1590], [1100, 1590]], { id: 'c2-lb-nginx', color: C.blue, width: 3.5, dash: '9 7' });
edge([[1620, 1590], [1680, 1590]], { id: 'c3-nginx-api', color: C.blue, width: 3.5, dash: '9 7' });
edge([[2100, 1590], [2160, 1590]], { id: 'c4-api-postgres', color: C.blue, width: 3.5, dash: '9 7' });
flowLabel(1270, 1507, 270, 'portal SNI: TLS • broker SNI: mTLS + CA/CRL', {
  id: 'sni-label',
  fill: C.blueLight,
  stroke: C.blue,
  color: C.blue,
  size: 14,
  height: 32,
});

// Cryptographic inset.
panel(50, 1690, 1700, 790, 'Tunnel cryptography and key establishment', '4', { headerFill: C.purple });
badge(82, 1770, 310, 'CLASSICAL IKEV2 FIRST', 'spike', { height: 34, size: 17 });
badge(410, 1770, 470, 'PQC / PKI: GATED', 'gated', { height: 34, size: 16 });
badge(900, 1770, 490, 'NO PQC-ONLY TUNNEL MODE', 'acceptance', { height: 34, size: 17 });
badge(1410, 1770, 305, 'NO DOWNGRADE', 'rfi', { height: 34, size: 17 });

card(82, 1830, 450, 112, '[C] P-384 / X25519 contribution', [
  'ephemeral classical shared material',
], {
  id: 'kx-classical',
  fill: C.blueLight,
  stroke: C.blue,
  titleSize: 22,
  bodySize: 18,
});
card(82, 1965, 450, 112, '[P] ML-KEM-768 contribution', [
  'RFC 9370 additional key exchange',
], {
  id: 'kx-pqc',
  fill: C.purpleLight,
  stroke: C.purple,
  titleSize: 22,
  bodySize: 17,
});
card(600, 1830, 250, 112, 'Z_X25519', [
  'local shared material',
], {
  id: 'secret-classical',
  fill: C.grayLight,
  stroke: C.blue,
  titleSize: 21,
  bodySize: 16,
  titleAlign: 'center',
  bodyAlign: 'center',
});
card(600, 1965, 250, 112, 'Z_MLKEM768', [
  'local shared material',
], {
  id: 'secret-pqc',
  fill: C.grayLight,
  stroke: C.purple,
  titleSize: 21,
  bodySize: 16,
  titleAlign: 'center',
  bodyAlign: 'center',
});
card(920, 1840, 750, 190, '[H] IKEv2 RFC 9370 additional key exchange', [
  'independent classical + PQ shared inputs',
  'IKE transcript/evidence binding',
  'IKE_AUTH / key confirmation • no bespoke combiner invented',
  'strict PQC claim only after ML-KEM negotiation',
], {
  id: 'hybrid-key-schedule',
  fill: C.purpleLight,
  stroke: C.purple,
  strokeWidth: 3,
  titleSize: 24,
  bodySize: 18,
});
edge([[532, 1886], [600, 1886]], { id: 'kx-classical-secret-edge', color: C.blue, width: 4 });
edge([[532, 2021], [600, 2021]], { id: 'kx-pqc-secret-edge', color: C.purple, width: 4 });
edge([[850, 1886], [890, 1886], [890, 1905], [920, 1905]], { id: 'kx-classical-combiner-edge', color: C.blue, width: 4 });
edge([[850, 2021], [890, 2021], [890, 1980], [920, 1980]], { id: 'kx-pqc-combiner-edge', color: C.purple, width: 4 });

card(920, 2055, 750, 120, 'IKE SA control channel', [
  'IKEv2 certificate auth • signed Hex trust bundles',
  'IKE keys are separate from ESP / Child SA keys',
], {
  id: 'tls-control-channel',
  fill: C.blueLight,
  stroke: C.blue,
  titleSize: 23,
  bodySize: 17,
});
edge([[1295, 2030], [1295, 2055]], { id: 'hybrid-to-tls', color: C.purple, width: 4 });
card(920, 2200, 750, 105, '[S] ESP Child SA • AES-256-GCM', [
  'fresh ESP keys from IKE SA / Child SA rekey',
  'bounded lifetimes • PFS • no non-IPsec fallback',
], {
  id: 'esp-child-sa-data-channel',
  fill: C.greenLight,
  stroke: C.green,
  titleSize: 22,
  bodySize: 16,
});
edge([[1295, 2175], [1295, 2200]], { id: 'tls-to-data-channel', color: C.green, width: 4 });

card(82, 2110, 768, 170, 'ST-CLASSICAL-1 — separate compatibility profile', [
  'IKEv2 cert auth • P-384 or X25519 where supported',
  'SHA-384 • ESP AES-256-GCM • PFS • bounded lifetimes',
], {
  id: 'classical-profile',
  fill: C.blueLight,
  stroke: C.blue,
  titleSize: 22,
  bodySize: 18,
  status: 'COMPATIBILITY PROFILE [C]',
  statusKind: 'external',
  statusSize: 16,
});
rect(82, 2305, 1588, 135, {
  id: 'crypto-claim-boundary',
  fill: C.amberLight,
  stroke: C.amber,
  strokeWidth: 2,
  radius: 14,
});
textBlock(102, 2340, 1548, [
  'Accurate claim: classical IKEv2/IPsec ships first; strict PQC tunnel remains gated.',
  'Strict PQC requires RFC 9370 additional key exchange with ML-KEM-768 evidence and downgrade rejection.',
  'Do not describe the classical profile as PQC; no fallback claim if ML-KEM is not negotiated.',
], {
  id: 'crypto-claim-boundary-text',
  size: 18,
  lineHeight: 1.25,
  weight: 650,
  color: C.amber,
  align: 'center',
});

// Signed artifact / custody inset.
panel(1780, 1690, 1540, 790, 'Authentication, signed artifacts, and key custody', '5', { headerFill: C.teal });
card(1810, 1775, 370, 170, 'Canonical context-bound envelope', [
  'payload + SHA-256 digest',
  'generation / previous generation',
  'issued-at + context domain separation',
], {
  id: 'signed-envelope-body',
  fill: C.grayLight,
  stroke: C.gray,
  titleSize: 21,
  bodySize: 17,
});
card(2240, 1768, 390, 105, '[C][SIG] Ed25519', [
  'required signature',
], {
  id: 'ed25519-signature',
  fill: C.blueLight,
  stroke: C.blue,
  titleSize: 22,
  bodySize: 17,
  titleAlign: 'center',
  bodyAlign: 'center',
});
card(2240, 1892, 390, 105, '[P][SIG] ML-DSA-65', [
  'required external-provider signature',
], {
  id: 'mldsa-signature',
  fill: C.purpleLight,
  stroke: C.purple,
  titleSize: 22,
  bodySize: 16,
  titleAlign: 'center',
  bodyAlign: 'center',
});
card(2690, 1805, 590, 165, 'Verify both + replay protection', [
  'contexts: policy • tunnel_assertion • firewall_ack',
  'release • backup_attestation',
  'accepted key IDs • generation high-water',
], {
  id: 'dual-signature-verify',
  fill: C.greenLight,
  stroke: C.green,
  titleSize: 22,
  bodySize: 17,
});
edge([[2180, 1860], [2210, 1860], [2210, 1820], [2240, 1820]], {
  id: 'envelope-ed-edge',
  color: C.blue,
  width: 4,
});
edge([[2180, 1860], [2210, 1860], [2210, 1944], [2240, 1944]], {
  id: 'envelope-mldsa-edge',
  color: C.purple,
  width: 4,
});
edge([[2630, 1820], [2660, 1820], [2660, 1850], [2690, 1850]], {
  id: 'ed-verify-edge',
  color: C.blue,
  width: 4,
});
edge([[2630, 1944], [2660, 1944], [2660, 1925], [2690, 1925]], {
  id: 'mldsa-verify-edge',
  color: C.purple,
  width: 4,
});

rect(1810, 2015, 1470, 132, {
  id: 'signed-status-split',
  fill: C.amberLight,
  stroke: C.amber,
  strokeWidth: 2,
  radius: 14,
});
textBlock(1830, 2050, 1430, [
  'STATUS SPLIT — DEV-TESTED / TARGET: firewall ACK, tunnel assertion, release, and backup-attestation V2 code/guards exist;',
  'commissioned ML-DSA provider/key ceremony + Helm composition remain gated. Live gateway policy delivery remains V1 Ed25519;',
  'V2 policy is helper/foundation. ML-DSA-65 is a signature — not a KEM, key exchange, or packet encryption.',
], {
  id: 'signed-status-split-text',
  size: 17,
  lineHeight: 1.22,
  weight: 650,
  color: C.amber,
  align: 'center',
});

card(1810, 2170, 710, 260, 'Key custody', [
  'Offline Root: HSM or approved encrypted offline media + dual control',
  'Issuing CA keys: HSM-backed where commissioned',
  'Windows device: TPM ECDSA P-256, machine-scoped, non-exportable',
  'API signing material: pre-created Secrets, read-only mount',
  'distinct Ed25519 keys: policy • assertion • firewall snapshot',
  'unique gateway ACK key; root service private / agent public keyring',
  'No Vault/cloud KMS product invented',
], {
  id: 'key-custody',
  fill: C.tealLight,
  stroke: C.teal,
  titleSize: 23,
  bodySize: 17,
  lineHeight: 1.16,
});
card(2550, 2170, 730, 260, 'Rotation and revocation targets', [
  'one-use assertion ≤ 2 min • OIDC access token ≤ 5 min',
  'IKE / Child SA lifetimes: bounded; reauth/rekey under policy',
  'tunnel authorization ≤ 8 h • policy/firewall snapshot ≤ 5 min',
  'device/gateway certificate ≤ 90 d; renew before two-thirds',
  'emergency revoke / tuple removal target ≤ 5 s',
  'targets require site load, XFRM/IPsec, PKI, and HA acceptance evidence',
], {
  id: 'rotation-targets',
  fill: C.blueLight,
  stroke: C.blue,
  titleSize: 23,
  bodySize: 17,
  lineHeight: 1.22,
});

// HA failure behavior, acceptance-only and RFI panel.
panel(3350, 1690, 1400, 790, 'Failure behavior, acceptance-only mode, and RFIs', '6', { headerFill: C.amber });
card(3380, 1775, 1340, 286, 'Failure behavior — no unsupported zero-downtime claims', [
  'API pod: readiness/EndpointSlice removes it; Deployment reschedules; two replicas may remain.',
  'Web pod: L4 traffic reaches a remaining Ready local endpoint; Deployment reschedules.',
  'PDB minAvailable 2/1/2/2 limits voluntary disruption only — it does not prevent failure.',
  'Control-worker VM: pods reschedule subject to anti-affinity and surviving dependency/capacity health.',
  'Control-plane VM: 2-of-3 etcd/control-plane quorum remains, subject to dependency health.',
  'Gateway/firewall/IPsec: withdraw endpoint; sessions on that gateway are lost; client reconnects',
  'with a fresh assertion bound to the new gateway. No live encrypted-session migration.',
  'draining stops new sessions; disabled terminates existing sessions.',
  'Proxmox host: fence, then VM restart/migration subject to quorum, storage, placement, and capacity.',
], {
  id: 'failure-behavior',
  fill: C.greenLight,
  stroke: C.green,
  titleSize: 23,
  bodySize: 17,
  lineHeight: 1.20,
});
badge(3380, 2078, 1340, '4 gateways × 100 sessions → 300 target after ONE GATEWAY-NODE loss; target-hardware proof still blocked', 'gated', {
  height: 38,
  size: 17,
});
card(3380, 2132, 1340, 135, 'secure-transmission-dataplane namespace — acceptance only', [
  'paired hostNetwork firewall + gateway DaemonSets • hostPorts 500/4500 • experimental UDP NodePorts',
  'disabled by default and rejected for production; production uses node-resident systemd services',
], {
  id: 'acceptance-only-dataplane',
  fill: C.grayLight,
  stroke: C.gray,
  dash: '11 8',
  titleSize: 22,
  bodySize: 17,
  status: 'ACCEPTANCE-ONLY / NOT PRODUCTION',
  statusKind: 'acceptance',
  statusSize: 16,
});
rect(3380, 2288, 1340, 150, {
  id: 'physical-host-rfi',
  fill: C.redLight,
  stroke: C.red,
  strokeWidth: 3,
  radius: 16,
});
textBlock(3400, 2323, 1300, [
  'MANDATORY RFI — PHYSICAL-HOST N+1',
  'Four 100-session gateway VMs on three Proxmox hosts necessarily place at least two gateways on one host.',
  'Loss of that host can leave only 200 instantaneous capacity. Proxmox restart can restore capacity later,',
  'not sessions. Commission placement, larger per-node capacity, spare capacity, or an additional host before',
  'claiming 300 sessions after physical-host / complete failure-domain loss.',
], {
  id: 'physical-host-rfi-text',
  size: 17,
  lineHeight: 1.17,
  weight: 700,
  color: C.red,
  align: 'center',
});

// Footer legend.
rect(0, 2500, WIDTH, 200, { id: 'footer', fill: C.navy, stroke: C.navy, strokeWidth: 0, radius: 0 });
textBlock(60, 2540, 310, 'FLOW LEGEND', {
  id: 'footer-flow-title',
  size: 22,
  weight: 750,
  color: C.white,
});
edge([[380, 2535], [610, 2535]], { id: 'legend-data-edge', color: C.navy === C.navy ? '#72B8E6' : C.navy, width: 6 });
textBlock(630, 2542, 520, 'solid: user/application data', {
  id: 'legend-data-text',
  size: 19,
  weight: 600,
  color: C.white,
});
edge([[380, 2585], [610, 2585]], { id: 'legend-control-edge', color: '#67B7F0', width: 4, dash: '9 7' });
textBlock(630, 2592, 520, 'dashed: identity / policy / control', {
  id: 'legend-control-text',
  size: 19,
  weight: 600,
  color: C.white,
});
edge([[380, 2635], [610, 2635]], { id: 'legend-crypto-edge', color: '#B69AF4', width: 4 });
textBlock(630, 2642, 520, 'purple: crypto / signature / key derivation', {
  id: 'legend-crypto-text',
  size: 19,
  weight: 600,
  color: C.white,
});
edge([[1180, 2535], [1410, 2535]], { id: 'legend-ha-edge', color: '#72D49B', width: 4, dash: '10 8' });
textBlock(1430, 2542, 500, 'green dotted: health / quorum / failover', {
  id: 'legend-ha-text',
  size: 19,
  weight: 600,
  color: C.white,
});
edge([[1180, 2585], [1410, 2585]], { id: 'legend-deny-edge', color: '#FF8A92', width: 4, dash: '10 8' });
textBlock(1430, 2592, 500, 'red barred: prohibited bypass / risk', {
  id: 'legend-deny-text',
  size: 19,
  weight: 600,
  color: C.white,
});
textBlock(1180, 2642, 770, 'Shape order: physical host → VM / Kubernetes node → pod → container/process', {
  id: 'legend-shape-text',
  size: 18,
  weight: 600,
  color: '#D8E7F1',
});

textBlock(2030, 2540, 420, 'STATUS', {
  id: 'footer-status-title',
  size: 22,
  weight: 750,
  color: C.white,
});
badge(2460, 2518, 250, 'IMPLEMENTED', 'implemented', { height: 34, size: 16 });
badge(2730, 2518, 250, 'SPIKE-PROVEN', 'spike', { height: 34, size: 16 });
badge(3000, 2518, 230, 'TARGET / GATED', 'gated', { height: 34, size: 16 });
badge(2460, 2568, 330, 'EXTERNAL COMMISSIONING', 'external', { height: 34, size: 15 });
badge(2810, 2568, 280, 'ACCEPTANCE-ONLY', 'acceptance', { height: 34, size: 15 });
badge(3110, 2568, 120, 'RFI', 'rfi', { height: 34, size: 16 });
textBlock(2460, 2643, 770, 'Status is per component/claim; multiple pods do not make an external dependency HA.', {
  id: 'legend-status-note',
  size: 18,
  weight: 600,
  color: '#D8E7F1',
});

textBlock(3320, 2540, 410, 'CRYPTO BADGES', {
  id: 'footer-crypto-title',
  size: 22,
  weight: 750,
  color: C.white,
});
textBlock(3320, 2585, 1410, [
  '[C] classical • [P] PQC • [H] hybrid • [S] symmetric • [AUTH] authentication • [SIG] signature',
  'KEM = Key Encapsulation Mechanism • KDF = Key Derivation Function • AEAD = authenticated encryption',
  'HA = High Availability • VM = Virtual Machine • PDB = PodDisruptionBudget • VIP = Virtual IP',
], {
  id: 'footer-crypto-text',
  size: 18,
  lineHeight: 1.35,
  weight: 600,
  color: '#D8E7F1',
});

svg.push('</svg>');

const drawio = [
  '<?xml version="1.0" encoding="UTF-8"?>',
  '<mxfile host="app.diagrams.net" modified="2026-07-27T00:00:00.000Z" agent="Codex" version="24.7.17" type="device">',
  '<diagram id="secure-transmission-master" name="Master Architecture">',
  `<mxGraphModel dx="${WIDTH}" dy="${HEIGHT}" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" ` +
    `fold="1" page="1" pageScale="1" pageWidth="${WIDTH}" pageHeight="${HEIGHT}" math="0" shadow="0">`,
  '<root>',
  '<mxCell id="0"/>',
  '<mxCell id="1" parent="0"/>',
  ...drawioCells,
  '</root>',
  '</mxGraphModel>',
  '</diagram>',
  '</mxfile>',
].join('\n');

const svgPath = path.join(docsDirectory, 'Secure-Transmission-Master-Architecture.svg');
const drawioPath = path.join(docsDirectory, 'Secure-Transmission-Master-Architecture.drawio');

writeFileSync(svgPath, `${svg.join('\n')}\n`, 'utf8');
writeFileSync(drawioPath, `${drawio}\n`, 'utf8');

console.log(`Wrote ${path.relative(repositoryRoot, svgPath)}`);
console.log(`Wrote ${path.relative(repositoryRoot, drawioPath)}`);
