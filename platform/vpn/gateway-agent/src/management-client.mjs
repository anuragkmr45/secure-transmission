import net from 'node:net';
import { lstat } from 'node:fs/promises';
import { GatewayAgentError } from './errors.mjs';
import { ManagementNotificationParser } from './management-protocol.mjs';
import { readProtectedFile } from './protected-file.mjs';
import { ipv4ToInteger, parseUint32 } from './validation.mjs';

const SAFE_REASON_PATTERN = /^[a-z][a-z0-9_-]{0,63}$/u;
const MANAGEMENT_PASSWORD_PATTERN = /^[A-Za-z0-9_-]{32,256}$/u;

export function validateManagementPasswordSecret(value) {
  if (typeof value !== 'string' || value.length === 0) {
    throw new GatewayAgentError(
      'INVALID_MANAGEMENT_PASSWORD',
      'Management password must be a single base64url line',
    );
  }
  const password = value.endsWith('\n') ? value.slice(0, -1) : value;
  if (
    password.includes('\n')
    || password.includes('\r')
    || !MANAGEMENT_PASSWORD_PATTERN.test(password)
  ) {
    throw new GatewayAgentError(
      'INVALID_MANAGEMENT_PASSWORD',
      'Management password must be 32 to 256 base64url characters on one line',
    );
  }
  return password;
}

export async function loadManagementPasswordFile(path, options = {}) {
  const secret = await readProtectedFile(path, {
    name: 'OpenVPN management password',
    maxBytes: 257,
    ...options,
  });
  return validateManagementPasswordSecret(secret);
}

export function quoteManagementArgument(value) {
  if (
    typeof value !== 'string'
    || value.length === 0
    || Buffer.byteLength(value, 'utf8') > 256
    || /[\0\r\n]/u.test(value)
  ) {
    throw new GatewayAgentError('UNSAFE_MANAGEMENT_ARGUMENT', 'Management argument contains forbidden data');
  }
  return `"${value.replaceAll('\\', '\\\\').replaceAll('"', '\\"')}"`;
}

function requireCidKid(value, name) {
  return parseUint32(String(value), name);
}

function validateCommandLine(line) {
  if (
    typeof line !== 'string'
    || line.length === 0
    || Buffer.byteLength(line, 'utf8') > 1024
    || /[\0\r\n]/u.test(line)
  ) {
    throw new GatewayAgentError('UNSAFE_MANAGEMENT_COMMAND', 'Management command is invalid');
  }
}

export async function verifyManagementSocket(path, expectedOwnerUid, platform = process.platform) {
  if (platform === 'win32') {
    throw new GatewayAgentError('UNSUPPORTED_PLATFORM', 'The gateway agent requires a Unix-domain socket host');
  }
  let stat;
  try {
    stat = await lstat(path);
  } catch (error) {
    throw new GatewayAgentError('MANAGEMENT_SOCKET_UNAVAILABLE', 'OpenVPN management socket is unavailable', {
      cause: error,
    });
  }
  if (!stat.isSocket() || stat.isSymbolicLink()) {
    throw new GatewayAgentError('UNSAFE_MANAGEMENT_SOCKET', 'OpenVPN management endpoint is not a real Unix socket');
  }
  if (stat.uid !== expectedOwnerUid || (stat.mode & 0o007) !== 0) {
    throw new GatewayAgentError(
      'UNSAFE_MANAGEMENT_SOCKET',
      'OpenVPN management socket ownership or other-user permissions are unsafe',
    );
  }
}

export class OpenVpnManagementClient {
  #config;
  #password;
  #onEvent;
  #onFatal;
  #socket = null;
  #parser = null;
  #writeTail = Promise.resolve();
  #pendingResponse = null;

  constructor({ config, password, onEvent, onFatal }) {
    const validatedPassword = validateManagementPasswordSecret(password);
    this.#config = config;
    this.#password = validatedPassword;
    this.#onEvent = onEvent;
    this.#onFatal = onFatal;
  }

  async connect({ verifySocket = verifyManagementSocket, createConnection = net.createConnection } = {}) {
    await verifySocket(this.#config.socketPath, this.#config.socketOwnerUid);
    await new Promise((resolve, reject) => {
      let settled = false;
      const socket = createConnection({ path: this.#config.socketPath });
      this.#socket = socket;
      this.#parser = new ManagementNotificationParser({
        blockTimeoutMs: this.#config.blockTimeoutMs,
        onEvent: this.#onEvent,
        onError: (error) => {
          socket.destroy();
          this.#onFatal(error);
        },
        onLine: (line) => this.#handleResponseLine(line),
      });
      socket.on('data', (chunk) => this.#parser.feed(chunk));
      socket.once('connect', () => {
        settled = true;
        resolve();
      });
      socket.once('error', (error) => {
        if (!settled) {
          settled = true;
          reject(new GatewayAgentError('MANAGEMENT_CONNECT_FAILED', 'Unable to connect to OpenVPN', { cause: error }));
        } else {
          this.#onFatal(new GatewayAgentError('MANAGEMENT_SOCKET_ERROR', 'OpenVPN management socket failed', {
            cause: error,
          }));
        }
      });
      socket.once('close', () => {
        this.#parser?.finish();
        if (settled) {
          this.#onFatal(new GatewayAgentError('MANAGEMENT_SOCKET_CLOSED', 'OpenVPN management socket closed'));
        }
      });
    });
    // OpenVPN expects the password as the first raw management line. It is
    // written directly and is never sent through logging or command builders.
    await this.#sendLines([this.#password]);
    this.#password = '';
    await this.#sendLines(['version 5']);
  }

  async releaseHold() {
    await this.#sendLines(['hold release']);
  }

  async authorize(cid, kid, ip, netmask) {
    const safeCid = requireCidKid(cid, 'CID');
    const safeKid = requireCidKid(kid, 'KID');
    ipv4ToInteger(ip, 'Assigned tunnel IP');
    ipv4ToInteger(netmask, 'Assigned tunnel netmask');
    await this.#sendLines([
      `client-auth ${safeCid} ${safeKid}`,
      `ifconfig-push ${ip} ${netmask}`,
      'END',
    ]);
  }

  async deny(cid, kid, reason = 'authorization_failed') {
    const safeCid = requireCidKid(cid, 'CID');
    const safeKid = requireCidKid(kid, 'KID');
    if (!SAFE_REASON_PATTERN.test(reason)) {
      throw new GatewayAgentError('UNSAFE_MANAGEMENT_ARGUMENT', 'Client denial reason is invalid');
    }
    await this.#sendLines([`client-deny ${safeCid} ${safeKid} ${quoteManagementArgument(reason)}`]);
  }

  async kill(cid) {
    const safeCid = requireCidKid(cid, 'CID');
    await this.#sendLines([`client-kill ${safeCid}`]);
  }

  close() {
    this.#rejectPending(new GatewayAgentError('MANAGEMENT_SOCKET_CLOSED', 'OpenVPN management socket closed'));
    this.#parser?.close();
    this.#socket?.destroy();
    this.#socket = null;
  }

  async #sendLines(lines) {
    for (const line of lines) validateCommandLine(line);
    const payload = `${lines.join('\n')}\n`;
    const operation = this.#writeTail
      .catch(() => undefined)
      .then(() => new Promise((resolve, reject) => {
        if (this.#socket === null || this.#socket.destroyed) {
          reject(new GatewayAgentError('MANAGEMENT_SOCKET_CLOSED', 'OpenVPN management socket is not connected'));
          return;
        }
        if (this.#pendingResponse !== null) {
          reject(new GatewayAgentError('MANAGEMENT_PROTOCOL_STATE', 'Another OpenVPN command response is pending'));
          return;
        }
        const timer = setTimeout(() => {
          this.#rejectPending(new GatewayAgentError(
            'MANAGEMENT_COMMAND_TIMEOUT',
            'OpenVPN did not acknowledge a management command in time',
          ));
        }, this.#config.blockTimeoutMs);
        timer.unref?.();
        this.#pendingResponse = {
          resolve: () => {
            clearTimeout(timer);
            this.#pendingResponse = null;
            resolve();
          },
          reject: (error) => {
            clearTimeout(timer);
            this.#pendingResponse = null;
            reject(error);
          },
        };
        this.#socket.write(payload, 'utf8', (error) => {
          if (error) {
            this.#rejectPending(new GatewayAgentError(
              'MANAGEMENT_WRITE_FAILED',
              'OpenVPN command write failed',
              { cause: error },
            ));
          }
        });
      }));
    this.#writeTail = operation.catch(() => undefined);
    return operation;
  }

  #handleResponseLine(line) {
    if (line.startsWith('SUCCESS:')) {
      this.#pendingResponse?.resolve();
      return;
    }
    if (line.startsWith('ERROR:')) {
      const error = new GatewayAgentError(
        'MANAGEMENT_COMMAND_REJECTED',
        'OpenVPN rejected a management command',
      );
      if (this.#pendingResponse !== null) this.#pendingResponse.reject(error);
      else this.#onFatal(error);
    }
    // Welcome banners, password prompts, END markers, and other asynchronous
    // non-CLIENT notices are intentionally ignored and never logged.
  }

  #rejectPending(error) {
    this.#pendingResponse?.reject(error);
  }
}
