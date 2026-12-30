#!/usr/bin/env node

import { createHash } from 'node:crypto';
import { loadRegistrationInputs } from '../lib/register-lan-inventory-inputs.mjs';

const {
  baseUrl,
  publicOrigin,
  username,
  password,
  totpSecret,
  mfaCode,
  devicesJson,
} = loadRegistrationInputs();
let loginMfaCode = mfaCode;
if (!loginMfaCode) {
  const mfaModule = process.env.SECURE_TRANSMISSION_MFA_MODULE
    ?? new URL('../../server/dist/auth/mfa.js', import.meta.url).href;
  const { totpCode } = await import(mfaModule);
  if (typeof totpCode !== 'function') throw new Error('The configured MFA module does not export totpCode');
  loginMfaCode = totpCode(totpSecret);
}

const discoveredDevices = JSON.parse(devicesJson);
if (!Array.isArray(discoveredDevices) || discoveredDevices.length === 0) {
  throw new Error('The LAN device inventory must be a non-empty JSON array');
}

const loginResponse = await fetch(`${baseUrl}/api/v1/auth/login`, {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ username, password, mfa_code: loginMfaCode }),
});
if (!loginResponse.ok) throw new Error(`Login failed: ${loginResponse.status} ${await loginResponse.text()}`);
const login = await loginResponse.json();
const cookie = loginResponse.headers.getSetCookie().map((value) => value.split(';', 1)[0]).join('; ');

async function api(path, options = {}) {
  const response = await fetch(`${baseUrl}/api/v1${path}`, {
    ...options,
    headers: {
      accept: 'application/json',
      cookie,
      ...(options.body ? { 'content-type': 'application/json', origin: publicOrigin, 'x-csrf-token': login.csrf_token } : {}),
      ...options.headers,
    },
  });
  if (!response.ok) throw new Error(`${options.method ?? 'GET'} ${path} failed: ${response.status} ${await response.text()}`);
  return response.json();
}

function items(page) {
  return Array.isArray(page) ? page : page.items ?? [];
}

const applicationFqdn = 'restricted-app.campus.internal';
const existingApplications = items(await api('/applications?page_size=100'));
let application = existingApplications.find((value) => value.fqdn === applicationFqdn);
let applicationCreated = false;
if (!application) {
  application = await api('/applications', {
    method: 'POST',
    body: JSON.stringify({
      name: 'Restricted LAN Application',
      fqdn: applicationFqdn,
      business_owner: 'Demo Owner',
      technical_owner: 'Secure Transmission Demo',
      criticality: 'medium',
      status: 'draft',
      vip_address: null,
      backends: [],
      tls_mode: 'reencrypt',
      certificate_profile: 'pending-device-and-application-enrollment',
      logging_profile: 'full',
      metadata: {
        purpose: 'LAN device access-control demonstration',
        access_state: 'default-deny',
        backend_configuration: 'pending',
      },
    }),
  });
  applicationCreated = true;
}

const existingDevices = items(await api('/devices?page_size=100'));
const existingByExternalId = new Map(existingDevices.map((device) => [device.external_id, device]));
const now = new Date();
const certificateNotBefore = new Date(now.getTime() - 5 * 60_000).toISOString();
const certificateNotAfter = new Date(now.getTime() + 30 * 86_400_000).toISOString();
const registered = [];
const skipped = [];
const suppliedExternalIds = new Set();

for (const [index, discovered] of discoveredDevices.entries()) {
  if (!discovered || typeof discovered !== 'object' || Array.isArray(discovered)) {
    throw new Error(`LAN device inventory entry ${index} must be an object`);
  }
  const ip = String(discovered.ip ?? '');
  const octets = ip.split('.');
  if (
    octets.length !== 4
    || octets.some((octet) => !/^(?:0|[1-9][0-9]{0,2})$/u.test(octet) || Number(octet) > 255)
  ) {
    throw new Error(`LAN device inventory entry ${index} has an invalid canonical IPv4 address`);
  }
  const mac = String(discovered.mac).toUpperCase().replaceAll('-', ':');
  if (!/^(?:[0-9A-F]{2}:){5}[0-9A-F]{2}$/u.test(mac) || mac === '00:00:00:00:00:00') {
    throw new Error(`LAN device inventory entry ${index} has an invalid MAC address`);
  }
  const compactMac = mac.replaceAll(':', '').toLowerCase();
  const externalId = `lan-mac-${compactMac}`;
  if (suppliedExternalIds.has(externalId)) {
    throw new Error(`LAN device inventory contains duplicate MAC address ${mac}`);
  }
  suppliedExternalIds.add(externalId);
  if (existingByExternalId.has(externalId)) {
    skipped.push(existingByExternalId.get(externalId));
    continue;
  }
  const certificateSerial = createHash('sha256').update(`unenrolled-demo-device:${mac}`).digest('hex').slice(0, 32).toUpperCase();
  const ipSuffix = ip.replaceAll('.', '-');
  const hostname = discovered.hostname || `device-${ipSuffix}`;
  const created = await api('/devices', {
    method: 'POST',
    body: JSON.stringify({
      external_id: externalId,
      hostname,
      serial_number: null,
      owner_identity_id: null,
      device_group: `lan-${compactMac}`,
      certificate_serial: certificateSerial,
      certificate_status: 'revoked',
      certificate_not_before: certificateNotBefore,
      certificate_not_after: certificateNotAfter,
      certificate_revoked_at: now.toISOString(),
      posture_state: 'unknown',
      status: 'quarantined',
      attributes: {
        ipv4_address: ip,
        mac_address: mac,
        discovery_method: discovered.discovery_method ?? 'active-icmp-arp-sweep',
        discovery_scope: discovered.discovery_scope ?? '192.168.0.0/24',
        classification: discovered.classification ?? 'endpoint',
        enrollment_state: 'certificate-required',
        note: 'Inventory record only; enroll a real device certificate before granting access.',
      },
      last_seen_at: now.toISOString(),
    }),
  });
  registered.push(created);
}

process.stdout.write(`${JSON.stringify({
  application: {
    id: application.id,
    name: application.name,
    fqdn: application.fqdn,
    status: application.status,
    created: applicationCreated,
  },
  registered_devices: registered.map((device) => ({
    id: device.id,
    hostname: device.hostname,
    device_group: device.device_group,
    ip: device.attributes.ipv4_address,
    mac: device.attributes.mac_address,
    status: device.status,
  })),
  already_registered: skipped.map((device) => ({ id: device.id, hostname: device.hostname, device_group: device.device_group })),
}, null, 2)}\n`);
