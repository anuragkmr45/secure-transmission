import { createHash, createPublicKey, randomBytes, timingSafeEqual, verify } from 'node:crypto';
import { createServer } from 'node:http';
import { ClientError, UUID, base64url, exactKeys, parseJson, requireCondition } from './security.mjs';
import { expectResponse } from './transport.mjs';

export function verifyCompactJwt(token, { keys, algorithms = ['RS256', 'ES256', 'EdDSA'], expectedType } = {}) {
  requireCondition(typeof token === 'string' && token.length <= 32768, 'TOKEN_INVALID', 'Token is invalid or too large.');
  const segments = token.split('.'); requireCondition(segments.length === 3, 'TOKEN_INVALID', 'Expected a signed compact token.');
  const header = parseJson(new TextDecoder('utf-8', { fatal: true }).decode(base64url(segments[0], 2, 4096)));
  const claims = parseJson(new TextDecoder('utf-8', { fatal: true }).decode(base64url(segments[1], 2, 24576)));
  exactKeys(header, ['alg', 'kid', 'typ'], ['alg', 'kid']);
  requireCondition(algorithms.includes(header.alg) && typeof header.kid === 'string' && header.kid.length > 0
    && (!expectedType || header.typ === expectedType), 'TOKEN_ALGORITHM_REJECTED', 'Token signing profile is not accepted.');
  requireCondition(Array.isArray(keys) && keys.length <= 64, 'TOKEN_KEY_REJECTED', 'Verifier keys are invalid.');
  const matches = keys.filter((key) => (key.kid ?? key.keyId) === header.kid);
  requireCondition(matches.length === 1, 'TOKEN_KEY_REJECTED', 'Token signer is unknown or ambiguous.');
  const entry = matches[0];
  requireCondition(!['d', 'p', 'q', 'dp', 'dq', 'qi'].some((name) => Object.hasOwn(entry, name))
    && (!entry.use || entry.use === 'sig') && (!entry.alg || entry.alg === header.alg), 'TOKEN_KEY_REJECTED', 'Token verification key is inappropriate.');
  const key = entry.publicKeyPem ? createPublicKey(entry.publicKeyPem) : createPublicKey({ key: entry, format: 'jwk' });
  const rsa = header.alg === 'RS256' && key.asymmetricKeyType === 'rsa' && key.asymmetricKeyDetails.modulusLength >= 2048;
  const ec = header.alg === 'ES256' && key.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails.namedCurve === 'prime256v1';
  const ed = header.alg === 'EdDSA' && key.asymmetricKeyType === 'ed25519';
  requireCondition(rsa || ec || ed, 'TOKEN_KEY_REJECTED', 'Token algorithm and key do not match.');
  requireCondition(verify(ed ? null : 'sha256', Buffer.from(`${segments[0]}.${segments[1]}`),
    ec ? { key, dsaEncoding: 'ieee-p1363' } : key, base64url(segments[2], 32, 1024)), 'TOKEN_SIGNATURE_REJECTED', 'Token signature is invalid.');
  requireCondition(claims && typeof claims === 'object' && !Array.isArray(claims), 'TOKEN_INVALID', 'Token claims are invalid.');
  return { header, claims };
}

function validateClaims(claims, expected, now) {
  const audiences = typeof claims.aud === 'string' ? [claims.aud] : claims.aud;
  requireCondition(claims.iss === expected.issuer && UUID.test(claims.sub) && Array.isArray(audiences)
    && audiences.length > 0 && audiences.every((value) => typeof value === 'string') && new Set(audiences).size === audiences.length
    && audiences.includes(expected.audience), 'OIDC_BINDING_REJECTED', 'Token issuer, subject or audience is invalid.');
  if (expected.idToken && (audiences.length > 1 || claims.azp !== undefined)) requireCondition(claims.azp === expected.clientId, 'OIDC_BINDING_REJECTED', 'Authorized party does not match this client.');
  requireCondition(Number.isSafeInteger(claims.exp) && Number.isSafeInteger(claims.iat) && Number.isSafeInteger(claims.auth_time)
    && claims.exp > now && claims.iat <= now + 60 && claims.iat >= 0 && claims.exp > claims.iat
    && claims.auth_time >= 0 && claims.auth_time <= now + 60 && claims.auth_time <= claims.iat + 60
    && now - claims.auth_time <= expected.maximumMfaAgeSeconds
    && (claims.nbf === undefined || Number.isSafeInteger(claims.nbf) && claims.nbf <= now + 60), 'OIDC_TIME_REJECTED', 'Token lifetime or explicit MFA authentication time is invalid.');
  requireCondition(Array.isArray(claims.amr) && claims.amr.length <= 8 && claims.amr.every((method) => typeof method === 'string')
    && claims.amr.some((method) => expected.mfaMethods.includes(method)), 'OIDC_MFA_REQUIRED', 'Approved MFA evidence is required.');
  if (expected.idToken || claims.nonce !== undefined) requireCondition(claims.nonce === expected.nonce, 'OIDC_NONCE_REJECTED', 'Token is not bound to this login.');
}
export function validateTokenPair(tokens, jwks, configuration, nonce, nowMs = Date.now()) {
  const id = verifyCompactJwt(tokens.id_token, { keys: jwks.keys });
  const access = verifyCompactJwt(tokens.access_token, { keys: jwks.keys });
  const common = { ...configuration, nonce };
  const now = Math.floor(nowMs / 1000);
  validateClaims(id.claims, { ...common, audience: configuration.idTokenAudience, idToken: true }, now);
  validateClaims(access.claims, { ...common, audience: configuration.accessTokenAudience, idToken: false }, now);
  requireCondition(id.claims.sub === access.claims.sub && id.claims.auth_time === access.claims.auth_time
    && JSON.stringify([...new Set(id.claims.amr)].sort()) === JSON.stringify([...new Set(access.claims.amr)].sort()), 'OIDC_PAIR_REJECTED', 'Token pair identity or MFA evidence is inconsistent.');
  if (id.claims.at_hash !== undefined) {
    const digest = createHash(id.header.alg === 'EdDSA' ? 'sha512' : 'sha256').update(tokens.access_token).digest();
    requireCondition(id.claims.at_hash === digest.subarray(0, digest.length / 2).toString('base64url'), 'OIDC_PAIR_REJECTED', 'ID token does not bind the access token.');
  }
  return { subject: id.claims.sub, expiresAt: new Date(Math.min(id.claims.exp, access.claims.exp) * 1000).toISOString() };
}

export async function receiveAuthorizationCode({ port, state, displayUrl, timeoutMs = 180000, signal }) {
  return new Promise((resolve, reject) => {
    let timer; let settled = false;
    const finish = (error, result) => {
      if (settled) return; settled = true; clearTimeout(timer); signal?.removeEventListener('abort', onAbort);
      server.close(); server.closeAllConnections(); error ? reject(error) : resolve(result);
    };
    const onAbort = () => finish(new ClientError('LOGIN_CANCELLED', 'Login was cancelled.'));
    const server = createServer({ maxHeaderSize: 8192 }, (request, response) => {
      response.setHeader('cache-control', 'no-store'); response.setHeader('content-type', 'text/plain; charset=utf-8');
      response.setHeader('content-security-policy', "default-src 'none'; frame-ancestors 'none'");
      const url = new URL(request.url, `http://127.0.0.1:${port}`);
      if (request.method !== 'GET' || request.headers.host !== `127.0.0.1:${port}` || url.pathname !== '/callback') { response.writeHead(404); response.end('Not found.'); return; }
      const returnedState = url.searchParams.get('state');
      if (url.searchParams.getAll('state').length !== 1 || typeof returnedState !== 'string' || !/^[A-Za-z0-9_-]{43}$/u.test(returnedState)
        || Buffer.byteLength(returnedState) !== Buffer.byteLength(state)
        || !timingSafeEqual(Buffer.from(returnedState), Buffer.from(state))) { response.writeHead(403); response.end('Login state rejected.'); return; }
      const code = url.searchParams.get('code');
      if (url.searchParams.has('error') || url.searchParams.getAll('code').length !== 1 || !code || code.length > 4096 || /[\0\r\n]/u.test(code)) {
        response.writeHead(400); response.end('Login was rejected.', () => finish(new ClientError('LOGIN_REJECTED', 'The identity provider rejected login.'))); return;
      }
      response.writeHead(200); response.end('Login received. Return to Secure Transmission.', () => finish(null, code));
    });
    server.on('error', () => finish(new ClientError('LOGIN_CALLBACK_UNAVAILABLE', 'The commissioned loopback callback is unavailable.')));
    server.listen(port, '127.0.0.1', () => { if (settled) return; timer = setTimeout(() => finish(new ClientError('LOGIN_TIMEOUT', 'Login timed out.')), timeoutMs); displayUrl(); });
    if (signal?.aborted) onAbort(); else signal?.addEventListener('abort', onAbort, { once: true });
  });
}

export async function login(config, transport, { displayUrl = () => {}, receiveCode = receiveAuthorizationCode, signal } = {}) {
  const verifier = randomBytes(32).toString('base64url'); const state = randomBytes(32).toString('base64url'); const nonce = randomBytes(32).toString('base64url');
  const redirectUri = `http://127.0.0.1:${config.oidc.callbackPort}/callback`;
  const authorization = new URL(config.oidc.authorizationEndpoint);
  for (const [key, value] of Object.entries({ response_type: 'code', client_id: config.oidc.clientId, redirect_uri: redirectUri,
    scope: config.oidc.scope, state, nonce, code_challenge: createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256', max_age: '0', device_id: config.deviceId })) authorization.searchParams.set(key, value);
  const code = await receiveCode({ port: config.oidc.callbackPort, state, displayUrl: () => displayUrl(authorization.href), signal });
  const response = await expectResponse(transport, { url: config.oidc.tokenEndpoint, method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'authorization_code', code, code_verifier: verifier, client_id: config.oidc.clientId, redirect_uri: redirectUri }).toString() });
  const tokens = typeof response.body === 'string' ? parseJson(response.body) : response.body;
  requireCondition(tokens.token_type?.toLowerCase() === 'bearer', 'OIDC_TOKEN_REJECTED', 'The identity provider returned an unsupported token type.');
  const jwks = (await expectResponse(transport, { url: config.oidc.jwksUri })).body;
  const identity = validateTokenPair(tokens, typeof jwks === 'string' ? parseJson(jwks) : jwks, config.oidc, nonce);
  return { ...identity, idToken: tokens.id_token, accessToken: tokens.access_token };
}
