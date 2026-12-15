// SPDX-License-Identifier: AGPL-3.0-only
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { createHash } from 'node:crypto';
import { createConnection } from 'node:net';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { crc32 } from 'node:zlib';
import { samePath } from '../apk/config.js';

const denied = code => { throw Object.assign(new Error('AgentOS adapter rejected the request.'), { code }); };
const approved = (actual, expected) => typeof actual === 'string' && path.isAbsolute(actual) &&
  samePath(path.resolve(actual), expected);

function absolute(value) {
  if (!value || !path.isAbsolute(value)) denied('AGENTOS_CONFIGURATION_REQUIRED');
  const resolved = path.resolve(value);
  if (!samePath(fs.realpathSync.native(resolved), resolved)) denied('LINKED_PATH');
  return resolved;
}

export function checkGuest(guest, id, avd) {
  if (guest?.managedOwner) denied('MANAGED_CONTROL_REQUIRED');
  return checkBinding(guest, id, avd);
}

function checkBinding(guest, id, avd) {
  if (guest?.id !== id || guest.backend !== 'android' || guest.kind !== 'emulator' ||
      guest.avdName !== 'agentos-' + id || !approved(guest.avdPath, avd) ||
      !approved(guest.avdHome, path.join(path.dirname(avd), 'avd')) ||
      !approved(guest.storageDir, path.dirname(path.dirname(avd))) ||
      path.basename(avd) !== 'device.avd' || path.basename(path.dirname(avd)) !== 'android') denied('GUEST_MISMATCH');
  return guest;
}

function pidStatus(pid) {
  if (!Number.isSafeInteger(pid) || pid < 1 || pid > 0x7fffffff) return 'UNKNOWN';
  // Signal zero only tests existence. A reused PID cannot establish an emulator's identity or readiness.
  try { process.kill(pid, 0); return 'EXISTS_UNVERIFIED'; }
  catch (error) { return error.code === 'ESRCH' ? 'MISSING' : 'UNKNOWN'; }
}

export function diagnoseAndroid(env = process.env, probe = pidStatus) {
  const id = env.REVERSELAB_ANDROID_ID;
  guestPolicy(id);
  const file = absolute(path.join(absolute(env.AGENTOS_HOME), 'registry.json'));
  const stat = fs.lstatSync(file);
  if (!stat.isFile() || stat.nlink !== 1 || stat.size > 4 * 1024 * 1024) denied('INVALID_REGISTRY');
  const data = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (data.version !== 1 || !Array.isArray(data.environments)) denied('INVALID_REGISTRY');
  const matches = data.environments.filter(row => row?.id === id);
  if (matches.length !== 1) denied('GUEST_MISMATCH');
  const guest = checkBinding(matches[0], id, absolute(env.REVERSELAB_AVD_PATH));
  const managed = env.REVERSELAB_ANDROID_ACCESS !== 'standard' || !!guest.managedOwner;
  const running = guest.status === 'running';
  const stale = running && probe(guest.pid) === 'MISSING';
  const reason = managed ? 'MANAGED_CONTROL_REQUIRED' : stale ? 'STALE_REGISTRY' : undefined;
  return { guest: id, status: reason ? 'BLOCKED_ENV' : 'BINDING_ONLY', reason,
    registry: stale ? 'STALE_RUNNING' : running ? 'RUNNING_UNVERIFIED' : 'NOT_RUNNING_OR_UNKNOWN',
    adbReady: null };
}

export function guestPolicy(id) {
  if (typeof id !== 'string' || !/^[a-z0-9][a-z0-9_-]{0,63}$/i.test(id)) denied('INVALID_GUEST');
  return Object.freeze({
    allowRoot: false,
    allowsEnv: candidate => candidate === id,
    check(name, args) {
      const start = name === 'agentos_env_start';
      if ((!start && name !== 'agentos_device_screenshot') || args?.id !== id ||
          Object.keys(args).length !== (start ? 2 : 1) ||
          (start && args.waitMs !== 180000)) denied('GUEST_OPERATION_DENIED');
    },
  });
}

// AgentOS explicitly uses -H 127.0.0.1. That client cannot auto-start a missing
// local daemon. Never restart an existing listener or change the shared server.
function listening() {
  return new Promise((resolve, reject) => {
    const socket = createConnection({ host: '127.0.0.1', port: 5037 });
    function done(value) { socket.destroy(); resolve(value); }
    socket.setTimeout(1500, () => socket.destroy(new Error('ADB timeout')));
    socket.once('connect', () => done(true));
    socket.once('error', error => error.code === 'ECONNREFUSED' ? done(false) : reject(error));
  });
}

export async function ensureAdb(env, check = listening, launch = promisify(execFile)) {
  if (await check()) return;
  const root = absolute(env.ANDROID_SDK_ROOT || env.ANDROID_HOME);
  const exe = absolute(path.join(root, 'platform-tools', process.platform === 'win32' ? 'adb.exe' : 'adb'));
  const allowed = /^(?:SystemRoot|WinDir|USERPROFILE|HOME|LOCALAPPDATA|TEMP|TMP|TMPDIR|SystemDrive)$/i;
  const clean = Object.fromEntries(Object.entries(env).filter(([key]) => allowed.test(key)));
  try {
    await launch(exe, ['start-server'], {
      cwd: path.dirname(exe), env: clean, windowsHide: true, shell: false, timeout: 15000, maxBuffer: 16384,
    });
    if (await check()) return;
  } catch { /* Keep adb diagnostics local. */ }
  denied('ADB_SERVER_UNAVAILABLE');
}

export async function openAgentOS(env) {
  // A reserved device must use its own AgentOS service. Never fall back to the shared daemon.
  if (env.REVERSELAB_ANDROID_ACCESS !== 'standard') denied('MANAGED_CONTROL_REQUIRED');
  const plugin = absolute(env.REVERSELAB_AGENTOS_PLUGIN);
  const home = absolute(env.AGENTOS_HOME);
  const id = env.REVERSELAB_ANDROID_ID;
  const avd = absolute(env.REVERSELAB_AVD_PATH);
  const policy = guestPolicy(id);
  const load = file => import(pathToFileURL(absolute(path.join(plugin, 'server', file))).href);
  const [{ createRegistry }, { createTools }, { defaultSpawnDetached }] =
    await Promise.all(['registry.js', 'tools.js', 'runtime.js'].map(load));
  const registry = createRegistry({ home });
  const get = registry.get.bind(registry);
  // Check the actual registry record used by the handler, including on repeated calls.
  registry.get = candidate => {
    if (!policy.allowsEnv(candidate)) denied('GUEST_MISMATCH');
    return checkGuest(get(candidate), id, avd);
  };
  registry.get(id);
  const catalog = JSON.parse(fs.readFileSync(path.join(plugin, 'catalog', 'images.json'), 'utf8'));
  const tools = createTools({ registry, catalog, spawnDetached: defaultSpawnDetached, policy });
  return async (name, args) => {
    policy.check(name, args);
    if (name === 'agentos_env_start') await ensureAdb(env);
    const frame = await tools.call(name, args);
    const value = JSON.parse(frame.content[0].text);
    if (frame.isError) denied(value.code || 'AGENTOS_FAILED');
    return value;
  };
}

export async function android(action, input, env, connect = openAgentOS) {
  if (!['start', 'screenshot'].includes(action) || !input || typeof input !== 'object' ||
      Array.isArray(input) || Object.keys(input).length) denied('EMPTY_ARGUMENTS_REQUIRED');
  const id = env.REVERSELAB_ANDROID_ID;
  const call = await connect(env);
  if (action === 'start') {
    const { result } = await call('agentos_env_start', { id, waitMs: 180000 });
    const ready = result.status === 'running' && result.adbReady === true;
    return { report: {
      status: ready ? 'READY' : 'NOT_READY', adbReady: ready, alreadyRunning: result.alreadyRunning === true,
      guest: id, serial: result.androidSerial,
    } };
  }
  const { mimeType, data, bytes } = await call('agentos_device_screenshot', { id });
  if (mimeType !== 'image/png' || typeof data !== 'string' || data.length > 409600) denied('INVALID_PNG');
  const png = Buffer.from(data, 'base64');
  if (png.length !== bytes || bytes < 45 || png.toString('base64') !== data ||
      png.subarray(0, 16).toString('hex') !== '89504e470d0a1a0a0000000d49484452' ||
      png.subarray(-12).toString('hex') !== '0000000049454e44ae426082') denied('INVALID_PNG');
  const width = png.readUInt32BE(16), height = png.readUInt32BE(20);
  if (!width || !height || width * height > 32 * 1024 * 1024) denied('INVALID_PNG');
  let hasImage = false;
  for (let pos = 8; pos < png.length;) {
    if (png.length - pos < 12) denied('INVALID_PNG');
    const size = png.readUInt32BE(pos);
    const end = pos + 12 + size;
    const type = png.toString('ascii', pos + 4, pos + 8);
    if (end > png.length || crc32(png.subarray(pos + 4, end - 4)) !== png.readUInt32BE(end - 4) ||
        (type === 'IHDR' && pos !== 8) || (type === 'IEND' && end !== png.length)) denied('INVALID_PNG');
    if (type === 'IDAT' && size > 0) hasImage = true;
    pos = end;
  }
  if (!hasImage) denied('INVALID_PNG');
  return {
    report: { status: 'CAPTURED', guest: id, mimeType, bytes, width, height,
      sha256: createHash('sha256').update(png).digest('hex') },
    png,
  };
}
