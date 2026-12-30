import { toString as qrToString } from 'qrcode';
import { totpUri } from './mfa.js';

export async function oneTimeTotpEnrollment(secret: string, username: string) {
  const otpauthUri = totpUri(secret, username);
  const qrSvg = await qrToString(otpauthUri, {
    type: 'svg',
    errorCorrectionLevel: 'M',
    margin: 2,
    width: 256,
  });
  return {
    otpauth_uri: otpauthUri,
    qr_code_data_uri: `data:image/svg+xml;base64,${Buffer.from(qrSvg, 'utf8').toString('base64')}`,
    algorithm: 'SHA1',
    digits: 6,
    period_seconds: 30,
  };
}
