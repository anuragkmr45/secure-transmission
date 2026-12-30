import { readFile } from 'node:fs/promises';
import { createSupportAssistantHttpServer } from './http-service.mjs';
import { SupportAssistantService } from './support-assistant.mjs';

const bundlePath = requiredEnv('SUPPORT_ASSISTANT_KNOWLEDGE_BUNDLE');
const keyringPath = requiredEnv('SUPPORT_ASSISTANT_KNOWLEDGE_KEYRING');
const listenHost = process.env.SUPPORT_ASSISTANT_LISTEN_HOST ?? '127.0.0.1';
const listenPort = Number(process.env.SUPPORT_ASSISTANT_LISTEN_PORT ?? '8095');

if (!Number.isSafeInteger(listenPort) || listenPort < 1 || listenPort > 65_535) {
  throw new Error('SUPPORT_ASSISTANT_LISTEN_PORT is invalid');
}

const service = new SupportAssistantService({
  knowledgeBundle: JSON.parse(await readFile(bundlePath, 'utf8')),
  knowledgeKeyring: JSON.parse(await readFile(keyringPath, 'utf8')),
});

createSupportAssistantHttpServer(service).listen(listenPort, listenHost, () => {
  process.stdout.write(`secureTransmission support assistant listening on ${listenHost}:${listenPort}\n`);
});

function requiredEnv(name) {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is required`);
  return value;
}
