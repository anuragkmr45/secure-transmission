import { GatewayAgentError } from './errors.mjs';
import { requireUuid } from './validation.mjs';

const BASE32_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';

export function deviceCertificateIkeIdentities(deviceId, serialNumber) {
  const canonicalDeviceId = requireUuid(deviceId, 'device certificate device ID');
  if (typeof serialNumber !== 'string') {
    throw new GatewayAgentError(
      'INVALID_DEVICE_IKE_IDENTITY',
      'Device certificate serial is unavailable for IKE identity binding',
    );
  }
  const normalized = serialNumber.trim().replaceAll(':', '').replaceAll('-', '').toLowerCase();
  if (!/^[a-f0-9]{1,32}$/u.test(normalized)) {
    throw new GatewayAgentError(
      'INVALID_DEVICE_IKE_IDENTITY',
      'Device certificate serial must be a canonical 128-bit value',
    );
  }
  const serial = normalized.padStart(32, '0');
  const encodedSerial = base32(Buffer.from(serial, 'hex'));
  const ikeIdentity = `st-${canonicalDeviceId.replaceAll('-', '')}-${encodedSerial}`;
  if (ikeIdentity.length !== 62) {
    throw new GatewayAgentError('INVALID_DEVICE_IKE_IDENTITY', 'Device IKE identity length invariant failed');
  }
  const credentialUri = `urn:secure-transmission:device:${canonicalDeviceId}:certificate:${serial}`;
  return Object.freeze({
    serialNumber: serial,
    ikeIdentity,
    subjectDn: `CN=${ikeIdentity}`,
    deviceUri: `urn:secure-transmission:device:${canonicalDeviceId}`,
    credentialUri,
    allowedIkeIdentities: Object.freeze([
      ikeIdentity,
      `CN=${ikeIdentity}`,
      credentialUri,
    ]),
  });
}

function base32(bytes) {
  let output = '';
  let value = 0;
  let bits = 0;
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
    value &= bits === 0 ? 0 : (1 << bits) - 1;
  }
  if (bits > 0) output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return output;
}
