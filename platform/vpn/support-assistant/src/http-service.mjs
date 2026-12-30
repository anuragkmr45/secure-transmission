import { createServer } from 'node:http';
import { SupportAssistantError } from './support-assistant.mjs';

export function createSupportAssistantHttpServer(service) {
  return createServer(async (request, response) => {
    try {
      if (request.method === 'GET' && request.url === '/healthz') {
        return json(response, 200, { status: 'ok' });
      }
      if (request.method === 'GET' && request.url === '/api/v1/support/capabilities') {
        return json(response, 200, service.capabilities());
      }
      if (request.method === 'POST' && request.url === '/api/v1/support/answer') {
        const body = await readJson(request, 12 * 1024);
        const answer = await service.answer(body);
        return json(response, 200, answer);
      }
      return json(response, 404, { code: 'NOT_FOUND', message: 'Endpoint is not available.' });
    } catch (error) {
      if (error instanceof SupportAssistantError) {
        return json(response, error.statusCode, {
          code: error.code,
          message: error.message,
          offlineHelp: error.offlineAnswer,
        });
      }
      // Parser and adapter errors can contain prompts, credentials or paths.
      // Only explicitly classified public errors may cross this boundary.
      return json(response, 500, { code: 'INTERNAL_ERROR', message: 'Support service could not complete the request.' });
    }
  });
}

async function readJson(request, limitBytes) {
  const chunks = [];
  let total = 0;
  for await (const chunk of request.iterator({ destroyOnReturn: false })) {
    total += chunk.length;
    if (total > limitBytes) {
      request.resume();
      throw new SupportAssistantError(413, 'PAYLOAD_TOO_LARGE', 'Request body exceeds the support assistant limit.');
    }
    chunks.push(chunk);
  }
  if (chunks.length === 0) return {};
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw new SupportAssistantError(400, 'INVALID_JSON', 'Request body must be valid JSON.');
  }
}

function json(response, statusCode, body) {
  const payload = Buffer.from(JSON.stringify(body), 'utf8');
  response.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'content-length': payload.length,
  });
  response.end(payload);
}
