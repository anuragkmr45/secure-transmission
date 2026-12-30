import { randomUUID } from 'node:crypto';
import { verifyKnowledgeBundle } from './knowledge-bundle.mjs';
import { redactSupportText, sanitizeAssistantText, validateSupportSnapshotV1 } from './safety.mjs';

const PRINCIPAL_HASH = /^[a-f0-9]{64}$/u;

export class SupportAssistantError extends Error {
  constructor(statusCode, code, message, offlineAnswer = null) {
    super(message);
    this.name = 'SupportAssistantError';
    this.statusCode = statusCode;
    this.code = code;
    this.offlineAnswer = offlineAnswer;
  }
}

export class SupportAssistantService {
  constructor(options) {
    if (!options || typeof options !== 'object') throw new Error('support assistant options are required');
    this.clock = options.clock ?? Date.now;
    if (typeof this.clock !== 'function') throw new Error('support assistant clock must be a function');
    const verifiedKnowledge = verifyKnowledgeBundle(options.knowledgeBundle, options.knowledgeKeyring, {
      nowMs: options.nowMs ?? this.clock(),
    });
    this.knowledge = verifiedKnowledge.bundle;
    this.knowledgeDigestSha256 = verifiedKnowledge.digestSha256;
    this.knowledgeKeyId = verifiedKnowledge.keyId;
    this.inferenceAdapter = options.inferenceAdapter ?? null;
    this.modelVersion = options.modelVersion ?? (this.inferenceAdapter ? 'commissioned-model' : 'deterministic-no-model');
    this.maxConcurrentGenerations = options.maxConcurrentGenerations ?? 50;
    this.deadlineMs = options.deadlineMs ?? 30_000;
    if (!Number.isSafeInteger(this.maxConcurrentGenerations) || this.maxConcurrentGenerations < 1) {
      throw new Error('support assistant concurrency limit must be a positive safe integer');
    }
    if (!Number.isSafeInteger(this.deadlineMs) || this.deadlineMs < 1 || this.deadlineMs > 2_147_483_647) {
      throw new Error('support assistant deadline must be a positive supported timer duration');
    }
    this.activeGenerations = 0;
    this.inFlightByPrincipal = new Set();
    this.telemetry = [];
  }

  capabilities() {
    this.requireCurrentKnowledge();
    return {
      schemaVersion: 1,
      service: 'secure-transmission-support-assistant',
      networkAccess: 'vpn_only',
      controlCapabilities: [],
      internetAccess: false,
      promptRetention: false,
      telemetryFields: ['correlationId', 'outcome', 'latencyMs', 'modelVersion', 'knowledgeVersion', 'promptRedactionCount'],
      knowledgeVersion: this.knowledge.knowledgeVersion,
      knowledgeDigestSha256: this.knowledgeDigestSha256,
      limits: {
        promptBytes: 4096,
        responseTokens: 512,
        deadlineMs: this.deadlineMs,
        oneActiveGenerationPerUser: true,
        maxConcurrentGenerations: this.maxConcurrentGenerations,
      },
    };
  }

  telemetryRecords() {
    return this.telemetry.map((record) => ({ ...record }));
  }

  async answer(input) {
    this.requireCurrentKnowledge();
    const startedAt = Date.now();
    let snapshot;
    try {
      snapshot = validateSupportSnapshotV1(input?.snapshot);
    } catch {
      throw new SupportAssistantError(400, 'SUPPORT_SNAPSHOT_INVALID', 'Support snapshot is invalid.');
    }
    const principalHash = input?.principalHash;
    if (typeof principalHash !== 'string' || !PRINCIPAL_HASH.test(principalHash)) {
      throw new SupportAssistantError(401, 'SUPPORT_PRINCIPAL_INVALID', 'Support assistant requires a pseudonymous authenticated principal hash.');
    }
    if (snapshot.connectionState !== 'protected') {
      const offline = this.offlineAnswer(snapshot, 'VPN_NOT_PROTECTED');
      this.recordTelemetry(snapshot.correlationId, 'offline', startedAt, 0);
      return offline;
    }
    let redacted;
    try {
      redacted = redactSupportText(input?.prompt);
    } catch (error) {
      const offline = this.offlineAnswer(snapshot, error.message.includes('4 KiB') ? 'PROMPT_TOO_LARGE' : 'PROMPT_INVALID');
      throw new SupportAssistantError(error.message.includes('4 KiB') ? 413 : 400, offline.supportCode, error.message, offline);
    }
    if (this.inFlightByPrincipal.has(principalHash)) {
      const offline = this.offlineAnswer(snapshot, 'GENERATION_ALREADY_ACTIVE');
      throw new SupportAssistantError(409, 'GENERATION_ALREADY_ACTIVE', 'Only one active support generation is allowed per user.', offline);
    }
    if (this.activeGenerations >= this.maxConcurrentGenerations) {
      const offline = this.offlineAnswer(snapshot, 'SUPPORT_OVERLOADED');
      throw new SupportAssistantError(429, 'SUPPORT_OVERLOADED', 'Support assistant is busy; use offline help and try again later.', offline);
    }

    this.inFlightByPrincipal.add(principalHash);
    this.activeGenerations += 1;
    let pendingAdapterGeneration = null;
    const releaseCapacity = () => {
      this.inFlightByPrincipal.delete(principalHash);
      this.activeGenerations -= 1;
    };
    try {
      const articles = retrieveArticles(this.knowledge.articles, redacted.text, snapshot);
      if (articles.length === 0) {
        const offline = this.offlineAnswer(snapshot, snapshot.lastErrorCode ?? 'NO_MATCHING_HELP');
        this.recordTelemetry(snapshot.correlationId, 'offline', startedAt, redacted.redactions.length);
        return offline;
      }
      const generatedText = await this.generateAnswer(redacted.text, snapshot, articles, (generation) => {
        pendingAdapterGeneration = generation;
      });
      this.requireCurrentKnowledge();
      const answer = {
        schemaVersion: 1,
        mode: this.inferenceAdapter ? 'generated' : 'deterministic',
        answer: generatedText,
        citations: citationsFor(articles, this.knowledge.knowledgeVersion),
        supportCode: snapshot.lastErrorCode ?? articles[0].supportCodes[0] ?? 'SUPPORT_GUIDANCE',
        correlationId: snapshot.correlationId,
        knowledgeVersion: this.knowledge.knowledgeVersion,
        knowledgeDigestSha256: this.knowledgeDigestSha256,
      };
      this.recordTelemetry(snapshot.correlationId, 'answered', startedAt, redacted.redactions.length);
      return answer;
    } finally {
      // A response deadline does not prove the inference process stopped.
      // Keep both user and global reservations until the actual adapter settles.
      if (pendingAdapterGeneration) pendingAdapterGeneration.then(releaseCapacity, releaseCapacity);
      else releaseCapacity();
    }
  }

  offlineAnswer(snapshot, supportCode) {
    this.requireCurrentKnowledge();
    const article = findArticleForSupportCode(this.knowledge.articles, supportCode)
      ?? findArticleForSupportCode(this.knowledge.articles, 'OFFLINE_HELP')
      ?? this.knowledge.articles[0];
    return {
      schemaVersion: 1,
      mode: 'offline',
      answer: sanitizeAssistantText(`${article.answer} ${article.safeNextSteps.join(' ')}`),
      citations: citationsFor([article], this.knowledge.knowledgeVersion),
      supportCode,
      correlationId: snapshot?.correlationId ?? randomUUID(),
      knowledgeVersion: this.knowledge.knowledgeVersion,
      knowledgeDigestSha256: this.knowledgeDigestSha256,
    };
  }

  async generateAnswer(prompt, snapshot, articles, retainCapacityUntilSettled) {
    if (!this.inferenceAdapter) {
      const article = articles[0];
      return sanitizeAssistantText(`${article.answer} ${article.safeNextSteps.join(' ')}`);
    }
    const request = {
      prompt,
      snapshot,
      articles: articles.map((article) => ({
        id: article.id,
        title: article.title,
        answer: article.answer,
        safeNextSteps: article.safeNextSteps,
        source: article.source,
      })),
      limits: {
        contextTokens: 8000,
        responseTokens: 512,
      },
    };
    const controller = new AbortController();
    const generation = Promise.resolve().then(() => this.inferenceAdapter.generate(request, { signal: controller.signal }));
    retainCapacityUntilSettled(generation);
    try {
      const generated = await withDeadline(generation, this.deadlineMs, controller);
      return sanitizeAssistantText(generated?.text ?? '');
    } catch (error) {
      if (error instanceof SupportAssistantError && error.code === 'SUPPORT_GENERATION_TIMEOUT') {
        throw new SupportAssistantError(
          error.statusCode, error.code, error.message, this.offlineAnswer(snapshot, error.code),
        );
      }
      throw error;
    }
  }

  recordTelemetry(correlationId, outcome, startedAt, promptRedactionCount) {
    this.telemetry.push({
      correlationId,
      outcome,
      latencyMs: Math.max(0, Date.now() - startedAt),
      modelVersion: this.modelVersion,
      knowledgeVersion: this.knowledge.knowledgeVersion,
      promptRedactionCount,
    });
    if (this.telemetry.length > 10_000) this.telemetry.splice(0, this.telemetry.length - 10_000);
  }

  requireCurrentKnowledge() {
    const nowMs = this.clock();
    if (
      !Number.isFinite(nowMs)
      || nowMs < Date.parse(this.knowledge.issuedAt)
      || nowMs >= Date.parse(this.knowledge.validUntil)
    ) {
      throw new SupportAssistantError(
        503, 'SUPPORT_KNOWLEDGE_NOT_CURRENT',
        'Support knowledge is expired or not yet valid; contact platform operations for an approved bundle.',
      );
    }
  }
}

function retrieveArticles(articles, prompt, snapshot) {
  const tokens = new Set(`${prompt} ${snapshot.lastErrorCode ?? ''}`
    .toLowerCase()
    .split(/[^a-z0-9_]+/u)
    .filter((token) => token.length >= 3));
  return articles
    .map((article) => ({
      article,
      score: article.keywords.reduce((score, keyword) => score + (tokens.has(keyword.toLowerCase()) ? 2 : 0), 0)
        + article.supportCodes.reduce((score, code) => score + (tokens.has(code.toLowerCase()) ? 5 : 0), 0),
    }))
    .filter((entry) => entry.score > 0)
    .sort((left, right) => right.score - left.score || left.article.id.localeCompare(right.article.id))
    .slice(0, 3)
    .map((entry) => entry.article);
}

function findArticleForSupportCode(articles, supportCode) {
  return articles.find((article) => article.supportCodes.includes(supportCode));
}

function citationsFor(articles, knowledgeVersion) {
  return articles.map((article) => ({
    articleId: article.id,
    title: article.title,
    source: article.source,
    knowledgeVersion,
  }));
}

async function withDeadline(promise, deadlineMs, controller) {
  let timeout;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timeout = setTimeout(() => {
          reject(new SupportAssistantError(
            504, 'SUPPORT_GENERATION_TIMEOUT', 'Support generation timed out; use the approved offline help.',
          ));
          controller.abort();
        }, deadlineMs);
      }),
    ]);
  } finally {
    clearTimeout(timeout);
  }
}
