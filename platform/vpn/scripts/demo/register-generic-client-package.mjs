#!/usr/bin/env node

import { lstat, readFile } from 'node:fs/promises';

function requiredEnvironment(name) {
  const value = process.env[name]?.trim() ?? '';
  if (!value) throw new Error(`${name} is required`);
  return value;
}

async function readSecretFile(environmentName, pattern, minimumBytes, maximumBytes) {
  const path = requiredEnvironment(environmentName);
  const metadata = await lstat(path);
  if (!metadata.isFile() || metadata.isSymbolicLink()
      || metadata.size < minimumBytes || metadata.size > maximumBytes) {
    throw new Error(`${environmentName} must reference a bounded regular file`);
  }
  const value = (await readFile(path, 'utf8')).trim();
  if (!pattern.test(value)) throw new Error(`${environmentName} contains an invalid value`);
  return value;
}

const baseUrl = requiredEnvironment('SECURE_TRANSMISSION_BASE_URL');
if (baseUrl !== 'http://api-a:3000') {
  throw new Error('SECURE_TRANSMISSION_BASE_URL must use the fixed internal demo API endpoint');
}
const publicOrigin = requiredEnvironment('SECURE_TRANSMISSION_PUBLIC_ORIGIN');
const origin = new URL(publicOrigin);
if (origin.protocol !== 'https:' || origin.pathname !== '/'
    || origin.search || origin.hash || origin.origin !== publicOrigin) {
  throw new Error('SECURE_TRANSMISSION_PUBLIC_ORIGIN must be one exact HTTPS origin');
}
const username = requiredEnvironment('SECURE_TRANSMISSION_ADMIN_USERNAME');
if (!/^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$/u.test(username)) {
  throw new Error('SECURE_TRANSMISSION_ADMIN_USERNAME is invalid');
}
const relativePath = requiredEnvironment('SECURE_TRANSMISSION_GENERIC_CLIENT_RELATIVE_PATH');
if (!/^[A-Za-z0-9][A-Za-z0-9._/-]{0,499}$/u.test(relativePath)
    || /(?:^|\/)\.\.?($|\/)/u.test(relativePath)) {
  throw new Error('The generic client package path is unsafe');
}
const password = await readSecretFile(
  'SECURE_TRANSMISSION_ADMIN_PASSWORD_FILE',
  /^[^\u0000\r\n]{15,512}$/u,
  15,
  512,
);
const mfaCode = await readSecretFile(
  'SECURE_TRANSMISSION_MFA_CODE_FILE',
  /^\d{6}$/u,
  6,
  32,
);

const loginResponse = await fetch(`${baseUrl}/api/v1/auth/login`, {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ username, password, mfa_code: mfaCode }),
});
if (!loginResponse.ok) {
  throw new Error(`Administrator login failed with HTTP ${loginResponse.status}`);
}
const login = await loginResponse.json();
if (typeof login.csrf_token !== 'string' || !/^[A-Za-z0-9_-]{43}$/u.test(login.csrf_token)) {
  throw new Error('Administrator login returned no valid CSRF token');
}
const cookie = loginResponse.headers
  .getSetCookie()
  .map((value) => value.split(';', 1)[0])
  .find((value) => value.startsWith('st_session='));
if (!cookie || !/^st_session=st_session_[A-Za-z0-9_-]{43}$/u.test(cookie)) {
  throw new Error('Administrator login returned no valid session cookie');
}

const authenticatedHeaders = {
  accept: 'application/json',
  cookie,
  origin: publicOrigin,
  'x-csrf-token': login.csrf_token,
};
let registered;
let operationError;
try {
  const response = await fetch(`${baseUrl}/api/v1/demo-onboarding/generic-package`, {
    method: 'PUT',
    headers: { ...authenticatedHeaders, 'content-type': 'application/json' },
    body: JSON.stringify({ relative_path: relativePath }),
  });
  if (!response.ok) {
    throw new Error(`Generic Windows client registration failed with HTTP ${response.status}`);
  }
  registered = await response.json();
  if (registered.relative_path !== relativePath
      || typeof registered.filename !== 'string'
      || typeof registered.sha256 !== 'string'
      || !/^[a-f0-9]{64}$/u.test(registered.sha256)
      || !Number.isSafeInteger(registered.size_bytes)
      || registered.size_bytes < 1) {
    throw new Error('Generic Windows client registration returned incomplete evidence');
  }
} catch (error) {
  operationError = error;
}

const logoutResponse = await fetch(`${baseUrl}/api/v1/auth/logout`, {
  method: 'POST',
  headers: authenticatedHeaders,
}).catch(() => null);
if (!logoutResponse || !logoutResponse.ok) {
  const logoutError = new Error('The temporary administrator registration session could not be revoked');
  if (operationError) throw new AggregateError([operationError, logoutError], logoutError.message);
  throw logoutError;
}
if (operationError) throw operationError;

process.stdout.write(`${JSON.stringify({
  registered: true,
  filename: registered.filename,
  relative_path: registered.relative_path,
  sha256: registered.sha256,
  size_bytes: registered.size_bytes,
  release_label: registered.release_label,
}, null, 2)}\n`);
