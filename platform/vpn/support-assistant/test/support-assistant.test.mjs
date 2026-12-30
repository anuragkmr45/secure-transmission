import { createServer } from 'node:http';
import { generateKeyPairSync, sign } from 'node:crypto';
import assert from 'node:assert/strict';
import test from 'node:test';
import { canonicalJson } from '../src/canonical-json.mjs';
import { knowledgeBundleSigningMaterial, SUPPORT_KNOWLEDGE_KIND, verifyKnowledgeBundle } from '../src/knowledge-bundle.mjs';
import { createSupportAssistantHttpServer } from '../src/http-service.mjs';
import { redactSupportText, sanitizeAssistantText, validateSupportSnapshotV1 } from '../src/safety.mjs';
import { SupportAssistantError, SupportAssistantService } from '../src/support-assistant.mjs';

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
const keyring = {
  schemaVersion: 1,
  keys: [{ keyId: 'support-kb-current', publicKeyPem }],
};

const snapshot = {
  schemaVersion: 1,
  productVersion: '1.0.0',
  clientVersion: '1.0.0',
  osFamily: 'windows',
  osVersionBucket: 'windows_11',
  connectionState: 'protected',
  serviceHealth: 'healthy',
  wfpState: 'enforced',
  tunnelState: 'connected',
  dnsState: 'protected',
  policyState: 'current',
  certificateExpiryBucket: 'gte_30d',
  policyExpiryBucket: 'gte_30d',
  lastErrorCode: 'APP_UNAVAILABLE',
  timestampUtc: '2026-07-27T00:00:00.000Z',
  correlationId: '2b1d55e8-6ad3-4a1c-8ce3-9b2aa5a4f4c1',
};

function signedKnowledgeBundle(overrides = {}) {
  const body = {
    kind: SUPPORT_KNOWLEDGE_KIND,
    schemaVersion: 1,
    knowledgeVersion: '2026.07.27',
    issuedAt: '2026-07-01T00:00:00.000Z',
    validUntil: '2027-07-01T00:00:00.000Z',
    articles: [
      {
        id: 'HELP-APP-UNAVAILABLE',
        title: 'Application unavailable',
        category: 'troubleshooting',
        keywords: ['application', 'unavailable', 'catalog', 'policy', 'access'],
        answer: 'An application can be unavailable when the current user, device, posture, or policy does not grant access.',
        safeNextSteps: [
          'Use the support code shown in the client.',
          'Ask the help desk to verify your group, device posture, and application approval.',
        ],
        source: 'Windows Client Help Guide',
        supportCodes: ['APP_UNAVAILABLE'],
      },
      {
        id: 'HELP-OFFLINE',
        title: 'Offline help fallback',
        category: 'support_policy',
        keywords: ['offline', 'disconnected', 'fallback', 'help'],
        answer: 'Offline help is deterministic and uses only the signed local guide.',
        safeNextSteps: [
          'Reconnect only through the approved VPN client.',
          'Share the random support correlation ID if you contact the help desk.',
        ],
        source: 'Approved Support Policy',
        supportCodes: ['OFFLINE_HELP', 'VPN_NOT_PROTECTED', 'SUPPORT_OVERLOADED', 'GENERATION_ALREADY_ACTIVE', 'PROMPT_TOO_LARGE'],
      },
    ],
    ...overrides,
  };
  const signature = sign(null, knowledgeBundleSigningMaterial(body), privateKey).toString('base64url');
  return {
    ...body,
    signature: {
      algorithm: 'Ed25519',
      keyId: 'support-kb-current',
      signature,
    },
  };
}

function service(options = {}) {
  return new SupportAssistantService({
    knowledgeBundle: signedKnowledgeBundle(),
    knowledgeKeyring: keyring,
    nowMs: Date.parse('2026-07-27T00:00:00.000Z'),
    clock: () => Date.parse('2026-07-27T00:00:00.000Z'),
    ...options,
  });
}

test('verifies a signed knowledge bundle and rejects tampering', () => {
  const bundle = signedKnowledgeBundle();
  const verified = verifyKnowledgeBundle(bundle, keyring, { nowMs: Date.parse('2026-07-27T00:00:00.000Z') });
  assert.equal(verified.bundle.knowledgeVersion, '2026.07.27');
  assert.match(verified.digestSha256, /^[a-f0-9]{64}$/u);

  assert.throws(() => verifyKnowledgeBundle({
    ...bundle,
    articles: [{ ...bundle.articles[0], answer: 'Tampered answer.' }, bundle.articles[1]],
  }, keyring, { nowMs: Date.parse('2026-07-27T00:00:00.000Z') }), /signature verification failed/u);
});

test('a running assistant stops serving knowledge when the signed bundle expires', async () => {
  let currentTime = Date.parse('2026-07-27T00:00:00.000Z');
  const assistant = service({ clock: () => currentTime });
  const input = { principalHash: 'a'.repeat(64), snapshot, prompt: 'Application unavailable.' };
  assert.equal((await assistant.answer(input)).mode, 'deterministic');
  currentTime = Date.parse('2027-07-01T00:00:00.000Z');
  assert.throws(() => assistant.capabilities(), (error) => (
    error instanceof SupportAssistantError && error.statusCode === 503
      && error.code === 'SUPPORT_KNOWLEDGE_NOT_CURRENT'
  ));
  await assert.rejects(() => assistant.answer(input), (error) => (
    error instanceof SupportAssistantError && error.code === 'SUPPORT_KNOWLEDGE_NOT_CURRENT'
  ));
  assert.throws(() => assistant.offlineAnswer(snapshot, 'OFFLINE_HELP'), /expired or not yet valid/u);
});

test('a model response cannot outlive the knowledge validity window', async () => {
  let currentTime = Date.parse('2026-07-27T00:00:00.000Z');
  const assistant = service({
    clock: () => currentTime,
    inferenceAdapter: {
      generate: async () => {
        currentTime = Date.parse('2027-07-01T00:00:00.000Z');
        return { text: 'Application guidance.' };
      },
    },
  });
  await assert.rejects(() => assistant.answer({
    principalHash: 'a'.repeat(64), snapshot, prompt: 'Application unavailable.',
  }), (error) => error instanceof SupportAssistantError && error.code === 'SUPPORT_KNOWLEDGE_NOT_CURRENT');
  assert.equal(assistant.activeGenerations, 0);
});

test('rejects unsafe knowledge articles before they can become model context', () => {
  const unsafe = signedKnowledgeBundle({
    articles: [{
      id: 'HELP-BAD',
      title: 'Bad',
      category: 'troubleshooting',
      keywords: ['bad'],
      answer: 'Run powershell to fix it.',
      safeNextSteps: ['Open https://unsafe.example'],
      source: 'Unsafe',
      supportCodes: ['BAD_HELP'],
    }],
  });
  assert.throws(() => verifyKnowledgeBundle(unsafe, keyring, {
    nowMs: Date.parse('2026-07-27T00:00:00.000Z'),
  }), /unsafe output/u);
});

test('accepts only exact safe SupportSnapshotV1 fields', () => {
  assert.deepEqual(validateSupportSnapshotV1(snapshot), snapshot);
  assert.throws(() => validateSupportSnapshotV1({
    ...snapshot,
    hostname: 'secret-laptop-01',
  }), /unsafe or unsupported members/u);
  assert.throws(() => validateSupportSnapshotV1({
    ...snapshot,
    lastErrorCode: 'app-unavailable',
  }), /lastErrorCode/u);
});

test('redacts sensitive user prompt content and telemetry retains no prompt or answer', async () => {
  const assistant = service();
  const answer = await assistant.answer({
    principalHash: 'a'.repeat(64),
    snapshot,
    prompt: 'Application unavailable from 10.1.2.3 with password=hunter2 at C:\\Users\\labuser\\secret.txt and https://app.internal/',
  });
  assert.equal(answer.mode, 'deterministic');
  assert.equal(answer.citations[0].articleId, 'HELP-APP-UNAVAILABLE');
  assert.equal(answer.supportCode, 'APP_UNAVAILABLE');

  const telemetry = assistant.telemetryRecords();
  assert.equal(telemetry.length, 1);
  assert.equal(Object.hasOwn(telemetry[0], 'prompt'), false);
  assert.equal(Object.hasOwn(telemetry[0], 'answer'), false);
  assert.equal(telemetry[0].promptRedactionCount > 0, true);
  assert.equal(JSON.stringify(telemetry).includes('hunter2'), false);
});

test('uses signed deterministic offline help when the VPN state is not protected', async () => {
  const assistant = service();
  const answer = await assistant.answer({
    principalHash: 'b'.repeat(64),
    snapshot: { ...snapshot, connectionState: 'disconnected', lastErrorCode: null },
    prompt: 'How do I connect?',
  });
  assert.equal(answer.mode, 'offline');
  assert.equal(answer.supportCode, 'VPN_NOT_PROTECTED');
  assert.equal(answer.citations[0].articleId, 'HELP-OFFLINE');
});

test('enforces one active generation per user and overload behavior', async () => {
  let releaseGeneration;
  const pendingGeneration = new Promise((resolve) => {
    releaseGeneration = () => resolve({ text: 'Application guidance from the commissioned local model.' });
  });
  const assistant = service({
    maxConcurrentGenerations: 1,
    inferenceAdapter: {
      generate: () => pendingGeneration,
    },
    modelVersion: 'test-model-digest',
  });

  const first = assistant.answer({
    principalHash: 'c'.repeat(64),
    snapshot,
    prompt: 'Why is my application unavailable?',
  });

  await assert.rejects(() => assistant.answer({
    principalHash: 'c'.repeat(64),
    snapshot,
    prompt: 'Another question.',
  }), (error) => error instanceof SupportAssistantError && error.statusCode === 409 && error.offlineAnswer.mode === 'offline');

  await assert.rejects(() => assistant.answer({
    principalHash: 'd'.repeat(64),
    snapshot,
    prompt: 'Application unavailable.',
  }), (error) => error instanceof SupportAssistantError && error.statusCode === 429 && error.offlineAnswer.supportCode === 'SUPPORT_OVERLOADED');

  releaseGeneration();
  const completed = await first;
  assert.equal(completed.mode, 'generated');
});

test('timed-out inference stays within capacity until the actual adapter stops', async () => {
  let finishGeneration;
  let adapterSignal;
  const generation = new Promise((resolve) => {
    finishGeneration = () => resolve({ text: 'Application guidance.' });
  });
  const assistant = service({
    maxConcurrentGenerations: 1,
    deadlineMs: 5,
    inferenceAdapter: {
      generate: (_request, { signal }) => {
        adapterSignal = signal;
        return generation;
      },
    },
  });
  const input = { principalHash: 'a'.repeat(64), snapshot, prompt: 'Application unavailable.' };
  try {
    await assert.rejects(() => assistant.answer(input), (error) => (
      error instanceof SupportAssistantError && error.statusCode === 504
        && error.code === 'SUPPORT_GENERATION_TIMEOUT' && error.offlineAnswer.mode === 'offline'
    ));
    assert.equal(adapterSignal.aborted, true);
    assert.equal(assistant.activeGenerations, 1);
    await assert.rejects(() => assistant.answer(input), (error) => error.code === 'GENERATION_ALREADY_ACTIVE');
    await assert.rejects(() => assistant.answer({ ...input, principalHash: 'b'.repeat(64) }),
      (error) => error.code === 'SUPPORT_OVERLOADED');
  } finally {
    finishGeneration();
    await new Promise((resolve) => setImmediate(resolve));
  }
  assert.equal(assistant.activeGenerations, 0);
  assert.equal((await assistant.answer(input)).mode, 'generated');
});

test('rejects invalid generation limits instead of disabling resource bounds', () => {
  for (const maxConcurrentGenerations of [0, -1, 1.5, NaN, Infinity]) {
    assert.throws(() => service({ maxConcurrentGenerations }), /concurrency limit/u);
  }
  for (const deadlineMs of [0, -1, NaN, Infinity, 2_147_483_648]) {
    assert.throws(() => service({ deadlineMs }), /deadline/u);
  }
});

test('sanitizes model output so it cannot become a URI or command', () => {
  const sanitized = sanitizeAssistantText('Open https://evil.example and run powershell <script>');
  assert.equal(sanitized.includes('https://evil.example'), false);
  assert.equal(sanitized.includes('powershell'), false);
  assert.equal(sanitized.includes('<script>'), false);
});

test('HTTP API returns 429 overload with local offline help', async () => {
  let releaseGeneration;
  const pendingGeneration = new Promise((resolve) => {
    releaseGeneration = () => resolve({ text: 'Application guidance.' });
  });
  const assistant = service({
    maxConcurrentGenerations: 1,
    inferenceAdapter: { generate: () => pendingGeneration },
  });
  const server = createSupportAssistantHttpServer(assistant);
  await listen(server);
  try {
    const address = server.address();
    const first = postJson(`http://127.0.0.1:${address.port}/api/v1/support/answer`, {
      principalHash: 'e'.repeat(64),
      snapshot,
      prompt: 'Application unavailable.',
    });
    const overloaded = await postJson(`http://127.0.0.1:${address.port}/api/v1/support/answer`, {
      principalHash: 'f'.repeat(64),
      snapshot,
      prompt: 'Application unavailable.',
    });
    assert.equal(overloaded.status, 429);
    assert.equal(overloaded.body.offlineHelp.mode, 'offline');
    releaseGeneration();
    assert.equal((await first).status, 200);
  } finally {
    await close(server);
  }
});

test('canonical JSON is deterministic for signed fixtures', () => {
  assert.equal(canonicalJson({ z: 1, a: 2 }), '{"a":2,"z":1}');
});

test('HTTP errors never echo malformed request bodies or internal adapter messages', async () => {
  const secretMarker = 'private-value-must-not-leave-service';
  const server = createSupportAssistantHttpServer({
    answer: async () => { throw new Error(secretMarker); },
  });
  await listen(server);
  try {
    const url = `http://127.0.0.1:${server.address().port}/api/v1/support/answer`;
    const malformed = await fetch(url, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: `{"prompt":"${secretMarker}",}`,
    });
    assert.equal(malformed.status, 400);
    assert.equal((await malformed.json()).code, 'INVALID_JSON');

    const internal = await postJson(url, {});
    assert.equal(internal.status, 500);
    assert.equal(internal.body.code, 'INTERNAL_ERROR');
    assert.equal(JSON.stringify(internal.body).includes(secretMarker), false);

    const oversized = await postJson(url, { prompt: secretMarker.repeat(500) });
    assert.equal(oversized.status, 413);
    assert.equal(oversized.body.code, 'PAYLOAD_TOO_LARGE');
    assert.equal(JSON.stringify(oversized.body).includes(secretMarker), false);
  } finally {
    await close(server);
  }
});

test('invalid support snapshots remain classified as client errors', async () => {
  const server = createSupportAssistantHttpServer(service());
  await listen(server);
  try {
    const result = await postJson(`http://127.0.0.1:${server.address().port}/api/v1/support/answer`, {
      principalHash: 'a'.repeat(64), snapshot: { ...snapshot, password: 'private-value' }, prompt: 'Help',
    });
    assert.equal(result.status, 400);
    assert.equal(result.body.code, 'SUPPORT_SNAPSHOT_INVALID');
    assert.equal(JSON.stringify(result.body).includes('private-value'), false);
  } finally {
    await close(server);
  }
});

async function listen(server) {
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
}

async function close(server) {
  await new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  });
}

async function postJson(url, body) {
  const response = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  return {
    status: response.status,
    body: await response.json(),
  };
}
