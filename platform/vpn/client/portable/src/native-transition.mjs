import { randomUUID } from 'node:crypto';
import { lstat, mkdir, mkdtemp, open, readFile, rename, rmdir, unlink } from 'node:fs/promises';
import { isAbsolute, join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { ClientError, parseJson, requireCondition, UUID } from './security.mjs';

const delay = (milliseconds) => new Promise((resolve) => setTimeout(resolve, milliseconds));
function processAlive(pid) {
  try { process.kill(pid, 0); return true; }
  catch (error) { if (error.code === 'ESRCH') return false; if (error.code === 'EPERM') return true; throw error; }
}
function error(code, message) { return new ClientError(code, message); }

// One native transition spans the kernel mutation and its durable readback.
// A separate watch process must observe either side of that transition, never
// compare the new kernel ruleset with the previous on-disk acknowledgement.
export class NativeTransitionLock {
  constructor(stateDirectory, { sleep = delay, clock = Date.now, timeoutMs = 5000,
    pollIntervalMs = 25, isProcessAlive = processAlive } = {}) {
    requireCondition(typeof stateDirectory === 'string' && isAbsolute(stateDirectory)
      && !stateDirectory.includes('\0') && typeof sleep === 'function' && typeof clock === 'function'
      && typeof isProcessAlive === 'function' && Number.isInteger(timeoutMs) && timeoutMs >= 1 && timeoutMs <= 30000
      && Number.isInteger(pollIntervalMs) && pollIntervalMs >= 1 && pollIntervalMs <= 1000,
    'NATIVE_LOCK_CONFIG_INVALID', 'The native transition lock configuration is invalid.');
    this.stateDirectory = stateDirectory; this.lockDirectory = join(stateDirectory, 'native-transition.lock');
    this.sleep = sleep; this.clock = clock; this.timeoutMs = timeoutMs;
    this.pollIntervalMs = pollIntervalMs; this.isProcessAlive = isProcessAlive;
  }

  async ensureStateDirectory() {
    try { await mkdir(this.stateDirectory, { mode: 0o700 }); } catch (failure) { if (failure.code !== 'EEXIST') throw failure; }
    await this.requirePrivate(this.stateDirectory, true);
  }

  async requirePrivate(path, directory) {
    const information = await lstat(path);
    requireCondition(!information.isSymbolicLink() && (directory ? information.isDirectory() : information.isFile()),
      'NATIVE_OWNER_UNVERIFIED', 'Native lock state contains an unexpected filesystem entry.');
    if (process.platform !== 'win32') requireCondition((information.uid === 0 || information.uid === process.getuid())
      && (information.mode & 0o077) === 0, 'NATIVE_OWNER_UNVERIFIED', 'Native lock state must have trusted ownership and private permissions.');
    return information;
  }

  async readOwner() {
    try { await this.requirePrivate(this.lockDirectory, true); }
    catch (failure) { if (failure.code === 'ENOENT') return null; throw failure; }
    const path = join(this.lockDirectory, 'owner.json');
    let information;
    try { information = await this.requirePrivate(path, false); }
    catch (failure) {
      if (failure.code === 'ENOENT') throw error('NATIVE_OWNER_UNVERIFIED', 'Native lock owner metadata is missing; retain containment and investigate.');
      throw failure;
    }
    requireCondition(information.size <= 4096, 'NATIVE_OWNER_UNVERIFIED', 'Native lock owner metadata exceeds its limit.');
    let owner;
    try { owner = parseJson(await readFile(path, 'utf8'), 4096); }
    catch { throw error('NATIVE_OWNER_UNVERIFIED', 'Native lock owner metadata is invalid.'); }
    requireCondition(owner?.schemaVersion === 1 && Number.isSafeInteger(owner.ownerPid) && owner.ownerPid > 1
      && owner.ownerPid <= 2147483647 && UUID.test(owner.operationId ?? '')
      && typeof owner.createdAt === 'string' && Number.isFinite(Date.parse(owner.createdAt))
      && Object.keys(owner).length === 4, 'NATIVE_OWNER_UNVERIFIED', 'Native lock owner metadata is invalid.');
    return owner;
  }

  ownerAlive(owner) {
    let alive;
    try { alive = this.isProcessAlive(owner.ownerPid); }
    catch { throw error('NATIVE_OWNER_UNVERIFIED', 'The native lock owner process cannot be verified.'); }
    requireCondition(typeof alive === 'boolean', 'NATIVE_OWNER_UNVERIFIED', 'The native lock owner process cannot be verified.');
    return alive;
  }

  async run(operation) {
    requireCondition(typeof operation === 'function', 'NATIVE_LOCK_CONFIG_INVALID', 'A native transition operation is required.');
    await this.ensureStateDirectory();
    const now = this.clock();
    requireCondition(Number.isSafeInteger(now) && now >= 0, 'NATIVE_LOCK_CLOCK_INVALID', 'The native lock clock is invalid.');
    const owner = { schemaVersion: 1, ownerPid: process.pid, operationId: randomUUID(), createdAt: new Date(now).toISOString() };
    const preparedDirectory = await mkdtemp(join(this.stateDirectory, '.native-transition-'));
    let acquired = false;
    try {
      const metadata = await open(join(preparedDirectory, 'owner.json'), 'wx', 0o600);
      try { await metadata.writeFile(`${JSON.stringify(owner)}\n`); await metadata.sync(); } finally { await metadata.close(); }
      const deadline = performance.now() + this.timeoutMs;
      while (!acquired) {
        let current;
        try { current = await this.readOwner(); }
        catch (failure) {
          if (failure.code !== 'NATIVE_OWNER_UNVERIFIED') throw failure;
          if (performance.now() >= deadline) throw failure;
          await this.sleep(this.pollIntervalMs); continue;
        }
        if (current) {
          if (!this.ownerAlive(current)) throw error('NATIVE_OWNER_DEAD', 'A dead process retains the native transition lock; run approved recovery.');
          if (performance.now() >= deadline) throw error('NATIVE_TRANSITION_BUSY', 'A live process is completing a native transition; retry inspection.');
          await this.sleep(this.pollIntervalMs); continue;
        }
        try { await rename(preparedDirectory, this.lockDirectory); acquired = true; }
        catch (failure) {
          if (!['EEXIST', 'ENOTEMPTY', 'EPERM', 'EACCES'].includes(failure.code)) throw failure;
          if (performance.now() >= deadline) throw error('NATIVE_TRANSITION_BUSY', 'The native transition lock is busy.');
          await this.sleep(this.pollIntervalMs);
        }
      }
      return await operation();
    } finally {
      if (acquired) {
        const current = await this.readOwner();
        requireCondition(current && current.operationId === owner.operationId && current.ownerPid === owner.ownerPid,
          'NATIVE_OWNER_CHANGED', 'Native transition ownership changed; the new owner metadata was retained.');
        await unlink(join(this.lockDirectory, 'owner.json'));
        // If another owner atomically replaces this now-empty directory, rmdir
        // refuses its nonempty directory; never recursively remove lock state.
        try { await rmdir(this.lockDirectory); }
        catch (failure) { if (!['ENOENT', 'ENOTEMPTY', 'EEXIST'].includes(failure.code)) throw failure; }
      } else {
        await unlink(join(preparedDirectory, 'owner.json')).catch((failure) => { if (failure.code !== 'ENOENT') throw failure; });
        await rmdir(preparedDirectory).catch((failure) => { if (failure.code !== 'ENOENT') throw failure; });
      }
    }
  }

  // The caller holds the portable client's recovery.lock and blocks new normal
  // operations while this runs. Never clear a live or unverifiable owner.
  async recoverDeadOwner() {
    await this.ensureStateDirectory();
    const owner = await this.readOwner();
    if (!owner) return { recovered: false };
    requireCondition(!this.ownerAlive(owner), 'NATIVE_OWNER_ALIVE', 'The native transition owner is still alive; retain its lock.');
    const current = await this.readOwner();
    requireCondition(current && current.operationId === owner.operationId && current.ownerPid === owner.ownerPid
      && current.createdAt === owner.createdAt, 'NATIVE_OWNER_CHANGED', 'Native transition ownership changed during recovery.');
    await unlink(join(this.lockDirectory, 'owner.json'));
    await rmdir(this.lockDirectory);
    return { recovered: true, ownerPid: owner.ownerPid, operationId: owner.operationId };
  }
}
