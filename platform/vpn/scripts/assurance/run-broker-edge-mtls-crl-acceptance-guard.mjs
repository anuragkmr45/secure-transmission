#!/usr/bin/env node
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));

function parseArgs(argv) {
  const options = {
    contractPath: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'broker-edge-mtls-crl-acceptance.example.json'),
    outputPath: undefined,
    requireNoSentinels: false,
  };

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--contract') {
      index += 1;
      if (!argv[index]) throw new Error('--contract requires a path');
      options.contractPath = resolve(argv[index]);
    } else if (arg === '--output') {
      index += 1;
      if (!argv[index]) throw new Error('--output requires a path');
      options.outputPath = resolve(argv[index]);
    } else if (arg === '--require-no-sentinels') {
      options.requireNoSentinels = true;
    } else if (!arg.startsWith('--') && options.outputPath === undefined) {
      options.outputPath = resolve(arg);
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }

  return options;
}

const options = parseArgs(process.argv.slice(2));

const files = {
  contract: options.contractPath,
  nginxTemplate: resolve(root, 'deploy', 'nginx', 'site.conf.template'),
  nginxEntrypoint: resolve(root, 'deploy', 'nginx', 'entrypoint.sh'),
  compose: resolve(root, 'compose.yaml'),
  proxySnippet: resolve(root, 'deploy', 'nginx', 'proxy-api.conf'),
  mtlsPeer: resolve(root, 'server', 'src', 'http', 'mtls-peer.ts'),
  serverConfig: resolve(root, 'server', 'src', 'config.ts'),
  tunnelRoutes: resolve(root, 'server', 'src', 'routes', 'tunnel.ts'),
  tunnelTests: resolve(root, 'server', 'test', 'tunnel-routes.test.ts'),
  configTests: resolve(root, 'server', 'test', 'config.test.ts'),
  webDeployment: resolve(root, 'deploy', 'kubernetes', 'charts', 'secure-transmission', 'templates', 'web-deployment.yaml'),
  webService: resolve(root, 'deploy', 'kubernetes', 'charts', 'secure-transmission', 'templates', 'web-service.yaml'),
  networkPolicies: resolve(root, 'deploy', 'kubernetes', 'charts', 'secure-transmission', 'templates', 'networkpolicies.yaml'),
  chartValues: resolve(root, 'deploy', 'kubernetes', 'charts', 'secure-transmission', 'values.yaml'),
  chartSchema: resolve(root, 'deploy', 'kubernetes', 'charts', 'secure-transmission', 'values.schema.json'),
  chartHelpers: resolve(root, 'deploy', 'kubernetes', 'charts', 'secure-transmission', 'templates', '_helpers.tpl'),
  externalAccessContract: resolve(root, 'deploy', 'kubernetes', 'external-access', 'external-access-commissioning.example.json'),
  productionIdentityPkiContract: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'production-identity-pki-acceptance.example.json'),
  productionDossier: resolve(root, 'deploy', 'kubernetes', 'commissioning', 'production-acceptance-dossier.example.json'),
  kubernetesReadme: resolve(root, 'deploy', 'kubernetes', 'README.md'),
  endToEndGuide: resolve(root, 'Docs', 'OPERATIONS.md'),
  status: resolve(root, 'Docs', 'STATUS.md'),
  localProofPack: resolve(root, 'scripts', 'assurance', 'run-local-proof-pack.ps1'),
  manifestWriter: resolve(root, 'scripts', 'assurance', 'write-demo-evidence-manifest.ps1'),
  manifestVerifier: resolve(root, 'scripts', 'assurance', 'verify-demo-evidence-manifest.ps1'),
};

function defaultOutputPath() {
  return resolve(
    root,
    'deploy',
    'kubernetes',
    'test-evidence',
    `broker-edge-mtls-crl-acceptance-guard-${new Date().toISOString().replaceAll(/[-:]/gu, '').replace(/\.\d{3}Z$/u, 'Z')}.json`,
  );
}

function check(name, passed, details = undefined) {
  return { name, passed: Boolean(passed), ...(details === undefined ? {} : { details }) };
}

function allTrue(record, keys) {
  return keys.every((key) => record?.[key] === true);
}

function exactStringSet(actual, expected) {
  if (!Array.isArray(actual) || actual.length !== expected.length) {
    return false;
  }
  const expectedSet = new Set(expected);
  return actual.every((item) => typeof item === 'string' && expectedSet.has(item));
}

function recordKeysMatchExactly(record, expectedKeys) {
  return exactStringSet(Object.keys(record ?? {}).sort(), [...expectedKeys].sort());
}

function countTrue(record) {
  return Object.values(record ?? {}).filter((value) => value === true).length;
}

function hasUniqueValues(values) {
  return Array.isArray(values) && new Set(values).size === values.length;
}

function retainedArtifactLooksLikeForbiddenSecretBundle(name) {
  return /(?:^|[-_.])(pfx|privatekey|private-key|password|bundle-password)(?:[-_.]|$)/iu.test(String(name));
}

const outputPath = options.outputPath ?? defaultOutputPath();
const [
  contractSource,
  nginxTemplate,
  nginxEntrypoint,
  compose,
  proxySnippet,
  mtlsPeer,
  serverConfig,
  tunnelRoutes,
  tunnelTests,
  configTests,
  webDeployment,
  webService,
  networkPolicies,
  chartValues,
  chartSchema,
  chartHelpers,
  externalAccessSource,
  productionIdentityPkiSource,
  productionDossierSource,
  kubernetesReadme,
  endToEndGuide,
  status,
  localProofPack,
  manifestWriter,
  manifestVerifier,
] = await Promise.all([
  readFile(files.contract, 'utf8'),
  readFile(files.nginxTemplate, 'utf8'),
  readFile(files.nginxEntrypoint, 'utf8'),
  readFile(files.compose, 'utf8'),
  readFile(files.proxySnippet, 'utf8'),
  readFile(files.mtlsPeer, 'utf8'),
  readFile(files.serverConfig, 'utf8'),
  readFile(files.tunnelRoutes, 'utf8'),
  readFile(files.tunnelTests, 'utf8'),
  readFile(files.configTests, 'utf8'),
  readFile(files.webDeployment, 'utf8'),
  readFile(files.webService, 'utf8'),
  readFile(files.networkPolicies, 'utf8'),
  readFile(files.chartValues, 'utf8'),
  readFile(files.chartSchema, 'utf8'),
  readFile(files.chartHelpers, 'utf8'),
  readFile(files.externalAccessContract, 'utf8'),
  readFile(files.productionIdentityPkiContract, 'utf8'),
  readFile(files.productionDossier, 'utf8'),
  readFile(files.kubernetesReadme, 'utf8'),
  readFile(files.endToEndGuide, 'utf8'),
  readFile(files.status, 'utf8'),
  readFile(files.localProofPack, 'utf8'),
  readFile(files.manifestWriter, 'utf8'),
  readFile(files.manifestVerifier, 'utf8'),
]);

let contract;
let externalAccess;
let productionIdentityPki;
let productionDossier;
try {
  contract = JSON.parse(contractSource);
  externalAccess = JSON.parse(externalAccessSource);
  productionIdentityPki = JSON.parse(productionIdentityPkiSource);
  productionDossier = JSON.parse(productionDossierSource);
} catch (error) {
  throw new Error(`broker edge mTLS/CRL acceptance input is not valid JSON: ${error.message}`);
}

const contractKeys = ['kind', 'site', 'sniLoadBalancerRequired', 'nginxMtlsRequired', 'revocationRolloverRequired', 'retainedEvidence'];
const siteKeys = ['siteId', 'brokerFqdn', 'portalFqdn', 'acceptedAtUtc'];
const sniLoadBalancerKeys = [
  'brokerSniDedicated',
  'portalSniSeparate',
  'l4TlsPassthrough',
  'tlsTerminationForbiddenAtLoadBalancer',
  'sourceIpPreservationRequired',
  'wrongSniRejected',
  'noSniRejected',
  'twoReadyWebReplicasBeforePublish',
];
const nginxMtlsKeys = [
  'clientCaBundleConfigured',
  'clientCrlConfigured',
  'verifyClientOnBrokerOnly',
  'portalDoesNotRequireClientCertificate',
  'brokerSessionCacheDisabled',
  'brokerSessionTicketsDisabled',
  'forwardedLeafRecomputedByApi',
  'proxyCidrsExact',
  'hostileForwardedCertificateHeadersRejected',
];
const revocationRolloverKeys = [
  'currentCertificateAllowed',
  'revokedSerialRejectedOnEveryReplica',
  'noCertificateRejected',
  'expiredCertificateRejected',
  'crlDigestTriggersRollout',
  'maxUnavailableZeroForBrokerRollout',
  'crlFreshnessAgeAlert',
  'crlFetchFailureFailsClosedOrWithdraws',
];
const retainedEvidenceKeys = [
  'loadBalancerSniPassthroughAndSourceIpReport',
  'nginxConfigTestAndRuntimeDump',
  'currentClientCertificateAllowedReport',
  'revokedSerialRejectedReplicaAReport',
  'revokedSerialRejectedReplicaBReport',
  'noCertificateRejectedReport',
  'expiredCertificateRejectedReport',
  'wrongAndNoSniRejectedReport',
  'portalDoesNotRequestClientCertificateReport',
  'crlDigestRolloutReport',
  'maxUnavailableZeroRolloutReport',
  'hostileForwardedHeaderRejectionReport',
  'trustedProxyCidrInventory',
  'crlFreshnessAndExpiryMonitoringReport',
  'crlFetchFailureFailClosedReport',
  'signedBrokerEdgeAcceptance',
];
const retainedEvidenceArtifacts = {
  loadBalancerSniPassthroughAndSourceIpReport: 'load-balancer-sni-passthrough-source-ip-report.json',
  nginxConfigTestAndRuntimeDump: 'nginx-config-test-and-runtime-dump.tar.zst',
  currentClientCertificateAllowedReport: 'broker-current-client-certificate-allowed.json',
  revokedSerialRejectedReplicaAReport: 'broker-revoked-serial-rejected-replica-a.json',
  revokedSerialRejectedReplicaBReport: 'broker-revoked-serial-rejected-replica-b.json',
  noCertificateRejectedReport: 'broker-no-certificate-rejected.json',
  expiredCertificateRejectedReport: 'broker-expired-certificate-rejected.json',
  wrongAndNoSniRejectedReport: 'broker-wrong-and-no-sni-rejected.json',
  portalDoesNotRequestClientCertificateReport: 'portal-no-client-certificate-request.json',
  crlDigestRolloutReport: 'broker-crl-digest-rollout-report.json',
  maxUnavailableZeroRolloutReport: 'broker-max-unavailable-zero-rollout.json',
  hostileForwardedHeaderRejectionReport: 'broker-hostile-forwarded-header-rejection.json',
  trustedProxyCidrInventory: 'broker-mtls-proxy-cidr-inventory.json',
  crlFreshnessAndExpiryMonitoringReport: 'broker-crl-freshness-expiry-monitoring.json',
  crlFetchFailureFailClosedReport: 'broker-crl-fetch-failure-fail-closed.json',
  signedBrokerEdgeAcceptance: 'signed-broker-edge-mtls-crl-acceptance.pdf',
};

const staticGuards = productionDossier.staticGuardEvidenceRequired ?? {};
const liveEvidence = productionDossier.liveAcceptanceEvidenceRequired ?? {};
const retainedDossierArtifacts = productionDossier.retainedProductionDossierArtifacts ?? [];

const checks = [
  check('contract has expected kind', contract.kind === 'secure-transmission.broker-edge-mtls-crl-acceptance.v1'),
  check('contract top-level keys exactly match the broker edge mTLS/CRL contract', recordKeysMatchExactly(contract, contractKeys)),
  check('completed site contract contains no CHANGE_ME sentinels when required', !options.requireNoSentinels || !contractSource.includes('CHANGE_ME')),
  check('site keys exactly match the broker edge mTLS/CRL contract', recordKeysMatchExactly(contract.site, siteKeys)),
  check('SNI/load-balancer acceptance requires dedicated broker SNI, L4 TLS pass-through, source IP preservation, SNI rejection, and two Ready replicas', allTrue(contract.sniLoadBalancerRequired, sniLoadBalancerKeys)),
  check('SNI/load-balancer keys exactly match the broker edge mTLS/CRL contract', recordKeysMatchExactly(contract.sniLoadBalancerRequired, sniLoadBalancerKeys)),
  check('NGINX mTLS acceptance requires client CA/CRL, broker-only verification, disabled session resumption, recomputed forwarded leaf, exact proxy CIDRs, and hostile-header rejection', allTrue(contract.nginxMtlsRequired, nginxMtlsKeys)),
  check('NGINX mTLS keys exactly match the broker edge mTLS/CRL contract', recordKeysMatchExactly(contract.nginxMtlsRequired, nginxMtlsKeys)),
  check('revocation rollout acceptance requires current/no/revoked/expired certificate tests, CRL digest rollout, maxUnavailable=0, CRL freshness alerting, and fail-closed behavior', allTrue(contract.revocationRolloverRequired, revocationRolloverKeys)),
  check('revocation rollout keys exactly match the broker edge mTLS/CRL contract', recordKeysMatchExactly(contract.revocationRolloverRequired, revocationRolloverKeys)),
  check('retained evidence names every load balancer, NGINX, certificate outcome, two-replica revocation, CRL rollout, proxy trust, monitoring, fail-closed, and signed acceptance artifact exactly once', Object.keys(contract.retainedEvidence ?? {}).length === retainedEvidenceKeys.length && retainedEvidenceKeys.every((key) => contract.retainedEvidence?.[key] === retainedEvidenceArtifacts[key]) && hasUniqueValues(Object.values(contract.retainedEvidence ?? {}))),
  check('retained evidence keys exactly match the broker edge mTLS/CRL contract', recordKeysMatchExactly(contract.retainedEvidence, retainedEvidenceKeys)),
  check('retained broker edge mTLS/CRL evidence does not name PFX, password, or private-key bundle artifacts', !Object.values(contract.retainedEvidence ?? {}).some(retainedArtifactLooksLikeForbiddenSecretBundle)),
  check('external access contract preserves broker L4 pass-through, distinct NodePort routing, and two Ready web endpoint publication', externalAccess.portalBrokerLoadBalancer?.mode === 'l4-tcp-tls-passthrough' && externalAccess.portalBrokerLoadBalancer?.tlsTermination === false && externalAccess.portalBrokerLoadBalancer?.preserveSni === true && externalAccess.portalBrokerLoadBalancer?.requiresTwoReadyWebEndpointsBeforePublish === true && exactStringSet((externalAccess.portalBrokerLoadBalancer?.webBackends ?? []).map((backend) => backend.portSource), ['controlIngress.nodePort', 'tunnelBroker.ingress.nodePort'])),
  check('production identity/PKI contract requires broker CRL reload and revoked/expired edge rejection', productionIdentityPki.pkiRevocationMonitoringAcceptanceRequired?.brokerNginxReloadsCrlWithMaxUnavailableZero === true && productionIdentityPki.pkiRevocationMonitoringAcceptanceRequired?.revokedSerialRejectedAtBrokerEdge === true && productionIdentityPki.pkiRevocationMonitoringAcceptanceRequired?.expiredCertificateRejectedAtBrokerEdge === true),
  check('NGINX default server rejects no-SNI and broker mTLS disables session resumption', /ssl_reject_handshake on/u.test(nginxEntrypoint) && /server_name _/u.test(nginxTemplate) && /ssl_session_cache off;[\s\S]*ssl_session_tickets off;[\s\S]*return 444;/u.test(nginxTemplate) && /listen \$\{TUNNEL_BROKER_LISTEN_PORT\} ssl \$\{EDGE_PROXY_PROTOCOL_LISTEN_PARAMETER\} default_server;[\s\S]*ssl_reject_handshake on;/u.test(nginxTemplate) && /server_name \$\{TUNNEL_BROKER_FQDN\}/u.test(nginxTemplate) && /ssl_session_cache off;[\s\S]*include \/tmp\/nginx\/mtls-server\.conf;/u.test(nginxTemplate)),
  check('NGINX broker requires client CA, client CRL, and verify_client when enabled and fails closed when disabled', /test -s \/run\/secrets\/tunnel_client_ca/u.test(nginxEntrypoint) && /test -s \/run\/secrets\/tunnel_client_crl/u.test(nginxEntrypoint) && /ssl_client_certificate \/run\/secrets\/tunnel_client_ca/u.test(nginxEntrypoint) && /ssl_crl \/run\/secrets\/tunnel_client_crl/u.test(nginxEntrypoint) && /ssl_verify_client on/u.test(nginxEntrypoint) && /ssl_verify_client off;[\s\S]*return 503;/u.test(nginxEntrypoint)),
  check('portal server keeps tunnel broker routes off the browser/admin SNI', /server_name \$\{PUBLIC_FQDN\}/u.test(nginxTemplate) && /location = \/api\/v1\/tunnel\/assertions \{[\s\S]*return 404;/u.test(nginxTemplate) && /location = \/api\/v1\/tunnel\/gateway-policy \{[\s\S]*return 404;/u.test(nginxTemplate)),
  check('proxy snippet overwrites all certificate identity headers from NGINX verified TLS state', /proxy_set_header X-ST-Client-Cert-Verified \$ssl_client_verify/u.test(proxySnippet) && /proxy_set_header X-ST-Client-Cert \$ssl_client_escaped_cert/u.test(proxySnippet) && /proxy_set_header X-ST-Client-Cert-Sha256 ""/u.test(proxySnippet) && /proxy_set_header Forwarded ""/u.test(proxySnippet)),
  check('API mTLS peer handling trusts only allowed immediate proxy CIDRs and recomputes the leaf certificate thumbprint', /immediatePeerIsAllowed/u.test(mtlsPeer) && /BlockList/u.test(mtlsPeer) && /UNTRUSTED_MTLS_PROXY/u.test(mtlsPeer) && /decodeURIComponent\(encodedCertificate\)/u.test(mtlsPeer) && /new X509Certificate\(pem\)/u.test(mtlsPeer) && /certificate\.fingerprint256/u.test(mtlsPeer) && /legacyThumbprint !== undefined/u.test(mtlsPeer)),
  check('API configuration rejects non-canonical mTLS proxy CIDRs before startup', /TUNNEL_TRUST_MTLS_PROXY_HEADERS requires a fixed TRUST_PROXY boundary/u.test(serverConfig) && /parseIpCidrAllowlist/u.test(serverConfig) && /canonical network addresses without host bits/u.test(serverConfig) && /10\.244\.1\.7\/16/u.test(configTests) && /2001:db8::1\/64/u.test(configTests)),
  check('tunnel broker routes require the verified mTLS peer thumbprint for assertions and gateway operations', /peerThumbprint\(request, broker\)/u.test(tunnelRoutes) && /DEVICE_CERTIFICATE_REQUIRED/u.test(mtlsPeer) && /AMBIGUOUS_DEVICE_CERTIFICATE/u.test(mtlsPeer)),
  check('tunnel tests cover device certificate requirement and hostile forwarded certificate header rejection', /DEVICE_CERTIFICATE_REQUIRED/u.test(tunnelTests) && /UNTRUSTED_MTLS_PROXY/u.test(tunnelTests) && /x-st-client-cert/iu.test(tunnelTests)),
  check('Helm web deployment rolls pods on client CRL digest and uses maxUnavailable zero with at least two replicas', /maxUnavailable: 0/u.test(webDeployment) && /secure-transmission\.io\/tunnel-client-crl-sha256/u.test(webDeployment) && /\.Values\.web\.clientCrlSha256/u.test(webDeployment) && /replicas:\s*\{\{ \.Values\.web\.replicas \}\}/u.test(webDeployment) && /clientCrl: tunnel-client-crl\.pem/u.test(chartValues) && /Changing this value is a mandatory pod-template rollout trigger/u.test(chartValues)),
  check('Helm values/schema require broker FQDN, distinct mTLS ingress, and exact proxy CIDR inventories', /publicFqdn: CHANGE_ME_TUNNEL_BROKER_FQDN/u.test(chartValues) && /listenPort: 8447/u.test(chartValues) && /nodePort: 32444/u.test(chartValues) && /mtlsProxyCidrs:/u.test(chartValues) && /tunnelBroker\.mtlsProxyCidrs must identify the immediate web proxy pod network/u.test(chartHelpers) && /"mtlsProxyCidrs"/u.test(chartSchema) && /"brokerIngress"/u.test(chartSchema) && /name: secure-transmission-broker[\s\S]*targetPort: broker-https/u.test(webService) && /port: \{\{ \.Values\.tunnelBroker\.listenPort \}\}/u.test(networkPolicies)),
  check('Kubernetes edge PROXY v2 is opt-in, exact-source trusted, and Compose-safe by default', /EDGE_PROXY_PROTOCOL_ENABLED:-false/u.test(nginxEntrypoint) && /EDGE_PROXY_PROTOCOL_LISTEN_PARAMETER=proxy_protocol/u.test(nginxEntrypoint) && /set_real_ip_from %s/u.test(nginxEntrypoint) && /real_ip_header proxy_protocol/u.test(nginxEntrypoint) && /must not trust all IPv4 sources/u.test(nginxEntrypoint) && /EDGE_PROXY_PROTOCOL_ENABLED: "false"/u.test(compose) && /EDGE_PROXY_PROTOCOL_ENABLED/u.test(webDeployment) && /networkPolicy\.ingressAllowedCidrs/u.test(webDeployment) && /"edgeProxyProtocol"/u.test(chartSchema)),
  check('production dossier requires broker edge static guard, live CRL rollover report, and retained evidence bundle', typeof staticGuards.brokerEdgeMtlsCrlAcceptanceGuard === 'string' && typeof liveEvidence.brokerEdgeMtlsCrlRolloverReport === 'object' && retainedDossierArtifacts.includes('broker-edge-mtls-crl-acceptance.site.json') && retainedDossierArtifacts.includes('broker-edge-mtls-crl-evidence.tar.zst')),
  check('Kubernetes README documents broker edge mTLS/CRL acceptance before production', /broker edge mTLS\/CRL acceptance/u.test(kubernetesReadme) && /run-broker-edge-mtls-crl-acceptance-guard\.mjs/u.test(kubernetesReadme) && /revoked serial rejected on every web replica/u.test(kubernetesReadme)),
  check('end-to-end guide documents broker edge mTLS/CRL acceptance and production stop condition', /broker edge mTLS\/CRL acceptance/u.test(endToEndGuide) && /run-broker-edge-mtls-crl-acceptance-guard\.mjs/u.test(endToEndGuide) && /CRL digest rollout/u.test(endToEndGuide)),
  check('status page records broker edge mTLS/CRL proof and production blocker boundary', /Broker edge mTLS\/CRL acceptance/u.test(status) && /brokerEdgeMtlsCrlAcceptanceGuard/u.test(status) && /broker edge mTLS\/CRL acceptance proof/iu.test(status)),
  check('local proof pack runs and summarizes broker edge mTLS/CRL acceptance before production dossier', /run-broker-edge-mtls-crl-acceptance-guard\.mjs/u.test(localProofPack) && /broker_edge_mtls_crl_acceptance_guard/u.test(localProofPack)),
  check('manifest writer and verifier retain broker edge mTLS/CRL artifact hashes', /BrokerEdgeMtlsCrlAcceptanceGuardEvidenceFile/u.test(manifestWriter) && /broker_edge_mtls_crl_acceptance_guard/u.test(manifestWriter) && /broker_edge_mtls_crl_acceptance_guard/u.test(manifestVerifier) && /secure-transmission\.broker-edge-mtls-crl-acceptance-guard-result\.v1/u.test(manifestVerifier)),
];

const result = checks.every((item) => item.passed) ? 'pass' : 'fail';
const evidence = {
  kind: 'secure-transmission.broker-edge-mtls-crl-acceptance-guard-result.v1',
  generated_at_utc: new Date().toISOString(),
  checked_files: files,
  contract_summary: {
    sni_load_balancer_requirements: countTrue(contract.sniLoadBalancerRequired),
    nginx_mtls_requirements: countTrue(contract.nginxMtlsRequired),
    revocation_rollover_requirements: countTrue(contract.revocationRolloverRequired),
    retained_evidence_artifacts: Object.keys(contract.retainedEvidence ?? {}).length,
    unique_retained_evidence_artifacts: new Set(Object.values(contract.retainedEvidence ?? {})).size,
    forbidden_secret_bundle_retained_artifacts: Object.values(contract.retainedEvidence ?? {}).filter(retainedArtifactLooksLikeForbiddenSecretBundle).length,
  },
  checks,
  result,
  proof_boundary:
    'Static local broker edge mTLS/CRL acceptance evidence. It proves the release package now requires dedicated broker SNI with L4 TLS pass-through, NGINX client CA/CRL verification, broker-only mTLS, disabled mTLS session resumption, trusted-proxy header recomputation, startup rejection of non-canonical mTLS proxy CIDRs, CRL digest-triggered maxUnavailable=0 rollout, current/revoked/no/expired certificate outcomes against both web replicas, CRL freshness monitoring, fail-closed CRL handling, and signed broker edge acceptance. It does not replace live load-balancer, source-IP, NGINX runtime, CA/CRL, packet, or signed site evidence.',
  evidence_file: outputPath,
};

await mkdir(dirname(outputPath), { recursive: true });
await writeFile(outputPath, `${JSON.stringify(evidence, null, 2)}\n`);

if (result !== 'pass') {
  console.error(JSON.stringify(evidence, null, 2));
  process.exitCode = 1;
} else {
  console.log(JSON.stringify(evidence));
}
