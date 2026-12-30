import { lstatSync, readFileSync } from 'node:fs';

function readInput(environment, valueName, fileName) {
  const directValue = environment[valueName];
  const filePath = environment[fileName];

  if (directValue && filePath) {
    throw new Error(`${valueName} and ${fileName} are mutually exclusive`);
  }

  let value = directValue;
  if (filePath) {
    const file = lstatSync(filePath);
    if (!file.isFile() || file.isSymbolicLink()) {
      throw new Error(`${fileName} must identify a regular, non-symlink file`);
    }
    value = readFileSync(filePath, 'utf8').replace(/[\r\n]+$/u, '');
  }

  return value;
}

function readRequiredInput(environment, valueName, fileName) {
  const value = readInput(environment, valueName, fileName);
  if (!value) throw new Error(`${valueName} or ${fileName} is required`);
  return value;
}

export function loadRegistrationInputs(environment = process.env) {
  const baseUrl = environment.SECURE_TRANSMISSION_BASE_URL ?? 'https://192.168.0.8:8443';
  const totpSecret = readInput(
    environment,
    'SECURE_TRANSMISSION_TOTP_SECRET',
    'SECURE_TRANSMISSION_TOTP_SECRET_FILE',
  );
  const mfaCode = readInput(
    environment,
    'SECURE_TRANSMISSION_MFA_CODE',
    'SECURE_TRANSMISSION_MFA_CODE_FILE',
  );

  if (totpSecret && mfaCode) {
    throw new Error('SECURE_TRANSMISSION_TOTP_SECRET(_FILE) and SECURE_TRANSMISSION_MFA_CODE(_FILE) are mutually exclusive');
  }
  if (!totpSecret && !mfaCode) {
    throw new Error('SECURE_TRANSMISSION_TOTP_SECRET(_FILE) or SECURE_TRANSMISSION_MFA_CODE(_FILE) is required');
  }
  if (mfaCode && !/^\d{6}$/u.test(mfaCode)) {
    throw new Error('SECURE_TRANSMISSION_MFA_CODE(_FILE) must contain exactly six digits');
  }

  return {
    baseUrl,
    publicOrigin: environment.SECURE_TRANSMISSION_PUBLIC_ORIGIN ?? baseUrl,
    username: environment.SECURE_TRANSMISSION_ADMIN_USERNAME ?? 'demo.admin',
    password: readRequiredInput(
      environment,
      'SECURE_TRANSMISSION_ADMIN_PASSWORD',
      'SECURE_TRANSMISSION_ADMIN_PASSWORD_FILE',
    ),
    totpSecret,
    mfaCode,
    devicesJson: readRequiredInput(
      environment,
      'SECURE_TRANSMISSION_LAN_DEVICES',
      'SECURE_TRANSMISSION_LAN_DEVICES_FILE',
    ),
  };
}
