import { createHash, generateKeyPairSync, sign } from 'node:crypto';

// Actual signed, short-lived test certificates. No external process/package
// or production private-key material participates in these regressions.
export function certificateFixture(now) {
  const keys = Array.from({ length: 4 }, () => generateKeyPairSync('ec', { namedCurve: 'prime256v1' }));
  const root = certificate('Mac test root', 'Mac test root', keys[0], keys[0], true, now, 1);
  const intermediate = certificate('Mac test intermediate', 'Mac test root', keys[1], keys[0], true, now, 2);
  const substitutedIntermediate = certificate('Mac test intermediate', 'Mac test root', keys[3], keys[0], true, now, 6);
  const leaf = certificate('Mac test device', 'Mac test intermediate', keys[2], keys[1], false, now, 3);
  const otherLeaf = certificate('Other Mac device', 'Mac test intermediate', keys[3], keys[1], false, now, 4);
  const direct = certificate('Direct Mac device', 'Mac test root', keys[2], keys[0], false, now, 5);
  const thumbprint = (pem) => createHash('sha256').update(Buffer.from(pem.replaceAll(/-----[A-Z ]+-----|\s/gu, ''), 'base64')).digest('hex');
  return { root, intermediate, substitutedIntermediate, leaf, otherLeaf, direct, thumbprint };
}
function der(tag, ...values) {
  const bytes = Buffer.concat(values); let length = bytes.length; const encoded = [];
  if (length < 128) encoded.push(length);
  else { while (length) { encoded.unshift(length & 255); length >>>= 8; } encoded.unshift(0x80 | encoded.length); }
  return Buffer.concat([Buffer.from([tag, ...encoded]), bytes]);
}
const sequence = (...parts) => der(0x30, ...parts);
const oid = (hex) => der(0x06, Buffer.from(hex, 'hex'));
const algorithm = () => sequence(oid('2a8648ce3d040302'));
const name = (commonName) => sequence(der(0x31, sequence(oid('550403'), der(0x0c, Buffer.from(commonName)))));
function certificate(subject, issuer, key, signer, ca, now, serial) {
  const time = (value) => der(0x18, Buffer.from(new Date(value).toISOString().replaceAll(/[-:T]/gu, '').replace('.000', '')));
  const constraints = sequence(oid('551d13'), der(0x01, Buffer.from([255])), der(0x04, ca ? sequence(der(0x01, Buffer.from([255]))) : sequence()));
  const extendedUsage = sequence(oid('551d25'), der(0x04, sequence(oid('2b06010505070302'))));
  const tbs = sequence(der(0xa0, der(0x02, Buffer.from([2]))), der(0x02, Buffer.from([serial])), algorithm(), name(issuer),
    sequence(time(now - 60000), time(now + 3600000)), name(subject), key.publicKey.export({ type: 'spki', format: 'der' }),
    der(0xa3, sequence(constraints, ...(!ca ? [extendedUsage] : []))));
  const bytes = sequence(tbs, algorithm(), der(0x03, Buffer.from([0]), sign('sha256', tbs, signer.privateKey)));
  return `-----BEGIN CERTIFICATE-----\n${bytes.toString('base64').match(/.{1,64}/gu).join('\n')}\n-----END CERTIFICATE-----\n`;
}
