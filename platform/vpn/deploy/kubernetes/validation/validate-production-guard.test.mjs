import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

const source = await readFile(new URL('./validate-production-guard.ps1', import.meta.url), 'utf8');

test('production guard rejects acceptance-only Kubernetes-managed data plane', () => {
  assert.match(source, /deploymentStage=production/);
  assert.match(source, /dataPlane\.kubernetesManaged=true/);
  assert.match(source, /dataPlane\.allowExperimentalKubernetesManagedDataPlane=true/);
  assert.match(
    source,
    /production requires the node-resident systemd firewall ordering; the cross-DaemonSet ordering is acceptance-only/,
  );
});

test('production guard rejects pending acceptance evidence', () => {
  assert.match(source, /acceptanceEvidenceId=PENDING_ACCEPTANCE/);
  assert.match(source, /production requires a commissioned acceptance-evidence identifier/);
});

test('production guard rejects placeholder manifest hashes and annotates accepted manifest hash', () => {
  assert.match(source, /ExpectedAcceptanceEvidenceManifestSha256/);
  assert.match(source, /acceptanceEvidenceManifestSha256=0000000000000000000000000000000000000000000000000000000000000000/);
  assert.match(source, /production requires a non-placeholder acceptance evidence manifest SHA-256/);
  assert.match(source, /secure-transmission\.io\/acceptance-evidence-manifest-sha256/);
  assert.match(source, /placeholder_manifest_hash_exit/);
  assert.match(source, /--set-string/);
});

test('production guard proves production render has no Kubernetes data-plane pods', () => {
  assert.match(source, /production_hostNetwork_count/);
  assert.match(source, /production_daemonset_count/);
  assert.match(source, /hostNetworkCount -eq 0/);
  assert.match(source, /daemonSetCount -eq 0/);
  assert.match(source, /secure-transmission\.kubernetes-production-guard\.validated\.v1/);
});

test('production guard can use a cached networkless Docker Helm image', () => {
  assert.match(source, /\[switch\]\$UseDockerHelm/);
  assert.match(source, /alpine\/helm:4\.2\.3/);
  assert.match(source, /--network=none/);
  assert.match(source, /\/work:ro/);
});
