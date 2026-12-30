import { createHash, timingSafeEqual } from "node:crypto";

const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu;
const certificateSerialPattern = /^[a-f0-9]{1,128}$/u;
const certificateThumbprintPattern = /^[a-f0-9]{64}$/u;
const maximumCertificateBytes = 128 * 1024;

export function normalizeCertificateSerialNumber(value) {
  if (typeof value !== "string") return null;
  const normalized = value.trim().replaceAll(":", "").replaceAll("-", "").toLowerCase();
  if (!certificateSerialPattern.test(normalized)) return null;
  return normalized.replace(/^0+(?=[a-f0-9])/u, "");
}

export function verifiedClientDevice(socket) {
  if (!socket?.authorized || typeof socket.getPeerCertificate !== "function") return null;
  const peer = socket.getPeerCertificate();
  const deviceId = String(peer?.subject?.CN ?? "");
  const certificateSerial = normalizeCertificateSerialNumber(peer?.serialNumber);
  const rawCertificate = peer?.raw;
  if (
    !uuidPattern.test(deviceId)
    || certificateSerial === null
    || !Buffer.isBuffer(rawCertificate)
    || rawCertificate.length < 1
    || rawCertificate.length > maximumCertificateBytes
  ) return null;
  return Object.freeze({
    deviceId: deviceId.toLowerCase(),
    certificateSerial,
    certificateThumbprintSha256: createHash("sha256").update(rawCertificate).digest("hex"),
  });
}

export function bindDemoSessionToDevice(authenticated, device, expiresAtMs) {
  if (
    !authenticated
    || !uuidPattern.test(String(authenticated.identityId ?? ""))
    || typeof authenticated.username !== "string"
    || authenticated.username.length < 1
    || !validDeviceBinding(device)
    || !Number.isSafeInteger(expiresAtMs)
  ) throw new Error("demo session binding input is invalid");
  return Object.freeze({
    identityId: authenticated.identityId,
    username: authenticated.username,
    deviceId: device.deviceId,
    certificateSerial: device.certificateSerial,
    certificateThumbprintSha256: device.certificateThumbprintSha256,
    expiresAtMs,
  });
}

export function sessionMatchesVerifiedDevice(session, device, now = Date.now()) {
  return Boolean(
    session
    && validDeviceBinding(device)
    && Number.isFinite(now)
    && Number.isSafeInteger(session.expiresAtMs)
    && session.expiresAtMs > now
    && session.deviceId === device.deviceId
    && session.certificateSerial === device.certificateSerial
    && safeThumbprintEqual(session.certificateThumbprintSha256, device.certificateThumbprintSha256)
  );
}

function validDeviceBinding(device) {
  const certificateSerial = normalizeCertificateSerialNumber(device?.certificateSerial);
  return Boolean(
    device
    && uuidPattern.test(String(device.deviceId ?? ""))
    && certificateSerial !== null
    && certificateSerial === device.certificateSerial
    && certificateThumbprintPattern.test(String(device.certificateThumbprintSha256 ?? ""))
  );
}

function safeThumbprintEqual(left, right) {
  if (!certificateThumbprintPattern.test(String(left ?? "")) || !certificateThumbprintPattern.test(String(right ?? ""))) {
    return false;
  }
  return timingSafeEqual(Buffer.from(left, "hex"), Buffer.from(right, "hex"));
}
