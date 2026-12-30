import { createHash } from 'node:crypto';

const operation = process.argv.at(-1);
let input = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => {
  input += chunk;
});
process.stdin.on('end', () => {
  try {
    const request = JSON.parse(input);
    if (
      request.protocol !== 'secure-transmission.ml-dsa65-provider.v1'
      || request.operation !== operation
      || (operation !== 'sign' && operation !== 'verify')
      || typeof request.context !== 'string'
      || typeof request.keyId !== 'string'
      || !Number.isSafeInteger(request.generation)
      || typeof request.payloadDigestSha256 !== 'string'
      || typeof request.signingMaterialBase64Url !== 'string'
    ) {
      throw new Error('invalid request');
    }
    const signature = fixtureSignature(request);
    if (operation === 'sign') {
      process.stdout.write(JSON.stringify({ signature }));
      return;
    }
    process.stdout.write(JSON.stringify({ valid: request.signature === signature }));
  } catch (error) {
    process.stderr.write(error instanceof Error ? error.message : 'fixture provider failed');
    process.exitCode = 1;
  }
});

function fixtureSignature(request) {
  return createHash('sha512')
    .update('secure-transmission-test-ml-dsa65-provider\0')
    .update(request.context)
    .update('\0')
    .update(request.keyId)
    .update('\0')
    .update(String(request.generation))
    .update('\0')
    .update(request.payloadDigestSha256)
    .update('\0')
    .update(request.signingMaterialBase64Url)
    .digest('base64url');
}
