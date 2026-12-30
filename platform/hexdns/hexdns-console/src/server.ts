import "./lib/error-capture";

import { INTERNAL_CSP_NONCE_HEADER, normalizeCspNonce } from "../csp-nonce.mjs";
import { consumeLastCapturedError } from "./lib/error-capture";
import { renderErrorPage } from "./lib/error-page";

type ServerRequestOptions = {
  context?: { nonce?: unknown };
};

type ServerEntry = {
  fetch: (request: Request, options?: ServerRequestOptions) => Promise<Response> | Response;
};

type StreamRequestInit = RequestInit & { duplex?: "half" };

let serverEntryPromise: Promise<ServerEntry> | undefined;

async function getServerEntry(): Promise<ServerEntry> {
  if (!serverEntryPromise) {
    serverEntryPromise = import("@tanstack/react-start/server-entry").then(
      (m) => (m.default ?? m) as ServerEntry,
    );
  }
  return serverEntryPromise;
}

function withTrustedCspNonce(request: Request, nonce: string | undefined): Request {
  const hasSuppliedNonce = request.headers.has(INTERNAL_CSP_NONCE_HEADER);
  if (!hasSuppliedNonce && !nonce) return request;

  const headers = new Headers(request.headers);
  headers.delete(INTERNAL_CSP_NONCE_HEADER);
  if (nonce) headers.set(INTERNAL_CSP_NONCE_HEADER, nonce);

  const method = request.method.toUpperCase();
  const hasBody = method !== "GET" && method !== "HEAD" && request.body !== null;
  const init: StreamRequestInit = { method: request.method, headers };
  if (hasBody) {
    init.body = request.body;
    init.duplex = "half";
  }
  // A production wrapper Request belongs to this realm, so preserve aborts.
  // Vite dev Requests may come from another realm and cannot safely donate
  // private Request/AbortSignal state to the native constructor.
  if (request instanceof Request) init.signal = request.signal;

  return new Request(request.url, init);
}

// h3 swallows in-handler throws into a normal 500 Response with body
// {"unhandled":true,"message":"HTTPError"} — try/catch alone never fires for those.
async function normalizeCatastrophicSsrResponse(
  response: Response,
  nonce: string | undefined,
): Promise<Response> {
  if (response.status < 500) return response;
  const contentType = response.headers.get("content-type") ?? "";
  if (!contentType.includes("application/json")) return response;

  const body = await response.clone().text();
  if (!body.includes('"unhandled":true') || !body.includes('"message":"HTTPError"')) {
    return response;
  }

  console.error(consumeLastCapturedError() ?? new Error(`h3 swallowed SSR error: ${body}`));
  return new Response(renderErrorPage(nonce), {
    status: 500,
    headers: { "content-type": "text/html; charset=utf-8" },
  });
}

export default {
  async fetch(request: Request, options?: ServerRequestOptions) {
    const nonce = normalizeCspNonce(options?.context?.nonce);
    const trustedRequest = withTrustedCspNonce(request, nonce);
    const trustedOptions = nonce ? { context: { nonce } } : undefined;

    try {
      const handler = await getServerEntry();
      const response = await handler.fetch(trustedRequest, trustedOptions);
      return await normalizeCatastrophicSsrResponse(response, nonce);
    } catch (error) {
      console.error(error);
      return new Response(renderErrorPage(nonce), {
        status: 500,
        headers: { "content-type": "text/html; charset=utf-8" },
      });
    }
  },
};
