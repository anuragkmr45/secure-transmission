// Test-only peer. Read the disposable server's public trust anchor from stdin.
import { connect, createSecureContext } from 'node:tls';

const [port, group, version] = process.argv.slice(2);
const chunks = [];
for await (const chunk of process.stdin) chunks.push(chunk);
const options = {
  ca: Buffer.concat(chunks), minVersion: version, maxVersion: version, ecdhCurve: group,
};
try {
  createSecureContext(options);
} catch {
  console.log(JSON.stringify({ result: 'unsupported', library: process.versions.openssl }));
  process.exit(2);
}
const socket = connect({
  host: '127.0.0.1', port: Number(port), ...options, rejectUnauthorized: true,
});
socket.setTimeout(3000, () => socket.destroy(new Error('deadline')));
socket.once('secureConnect', () => {
  console.log(JSON.stringify({
    result: socket.authorized ? 'connected' : 'untrusted',
    protocol: socket.getProtocol(), suite: socket.getCipher().standardName, library: process.versions.openssl,
  }));
  socket.end();
});
socket.once('error', () => {
  console.log(JSON.stringify({ result: 'refused', library: process.versions.openssl }));
});
