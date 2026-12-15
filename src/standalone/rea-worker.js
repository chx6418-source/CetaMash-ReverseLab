// SPDX-License-Identifier: AGPL-3.0-only
import { spawn } from 'node:child_process';
import { openSync, writeSync, closeSync, mkdirSync } from 'node:fs';
import { dirname, join, parse } from 'node:path';
import { reverseLabError } from '../reverselab/engine-assets.js';
import { archiveProtocol } from './transcript.js';
import metadata from '../../package.json' with { type: 'json' };

const fail = code => reverseLabError(code, 'Local REA static analysis did not complete.');

function environment(nodePath, root) {
  const env = {
    PATH: dirname(nodePath), HOME: root, USERPROFILE: root, TEMP: root, TMP: root, TMPDIR: root,
    XDG_CONFIG_HOME: join(root, 'config'), XDG_CACHE_HOME: join(root, 'cache'),
    XDG_STATE_HOME: join(root, 'state'), REA_LOG_LEVEL: 'error', REA_MCP_INPUT_SCHEMA_PROFILE: 'full',
  };
  if (process.platform === 'win32') {
    env.SystemRoot = process.env.SystemRoot;
    env.HOMEDRIVE = parse(root).root.slice(0, 2);
    env.HOMEPATH = root.slice(2);
  }
  return env;
}

// The engine transport stays private. There is no arbitrary MCP or CLI pass-through.
export function createReaWorker({ assets, runRoot, signal, onProcessStart }) {
  signal.throwIfAborted();
  const rawProtocolPath = join(runRoot, 'mcp-stdout.jsonl');
  const home = join(runRoot, 'worker');
  mkdirSync(home, { mode: 0o700 });
  const fd = openSync(rawProtocolPath, 'wx', 0o600);
  let child;
  try {
    child = spawn(assets.nodePath, [assets.entryPath, 'mcp'], {
      cwd: home, env: environment(assets.nodePath, home), windowsHide: true,
      shell: false, stdio: ['pipe', 'pipe', 'pipe'],
    });
  } catch (cause) {
    closeSync(fd);
    throw cause;
  }
  let pending, closing, stopped = false, fatal, line = '', bytes = 0, seq = 0;
  let offset = 0, catalog;
  const finished = new Promise(resolve => child.once('close', (code, reason) => {
    stopped = true;
    signal.removeEventListener('abort', abort);
    try { closeSync(fd); } catch { fatal ??= fail('REA_TRANSCRIPT_ERROR'); }
    if (pending) rejectPending(fail('REA_EARLY_EXIT'));
    resolve({ code, reason });
  }));

  function rejectPending(error) {
    const slot = pending;
    pending = null;
    slot?.reject(error);
  }
  function cancel(error) {
    fatal ??= error;
    rejectPending(fatal);
    if (!stopped) child.kill();
  }
  function abort() { cancel(fail('REA_ABORTED')); }
  signal.addEventListener('abort', abort, { once: true });
  child.on('error', () => cancel(fail('REA_LAUNCH_ERROR')));
  child.stdin.on('error', () => { if (!closing) cancel(fail('REA_PIPE_ERROR')); });
  child.stderr.on('data', data => {
    if ((bytes += data.length) > 64 * 1024 * 1024) cancel(fail('REA_OUTPUT_LIMIT'));
  });
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', chunk => {
    if (stopped || fatal) return;
    if ((bytes += Buffer.byteLength(chunk)) > 64 * 1024 * 1024) return cancel(fail('REA_OUTPUT_LIMIT'));
    try {
      const data = Buffer.from(chunk);
      if (writeSync(fd, data) !== data.length) throw fail('REA_TRANSCRIPT_ERROR');
      line += chunk;
      for (let at; (at = line.indexOf('\n')) >= 0;) {
        const raw = line.slice(0, at);
        line = line.slice(at + 1);
        const range = { offset, length: Buffer.byteLength(raw) + 1 };
        offset += range.length;
        if (!raw.trim()) continue;
        const frame = JSON.parse(raw);
        if (frame.jsonrpc !== '2.0') throw fail('REA_PROTOCOL_ERROR');
        if (frame.method && !Object.hasOwn(frame, 'id')) continue;
        if (!pending || frame.id !== pending.id || frame.method) throw fail('REA_UNEXPECTED_FRAME');
        const slot = pending;
        if (slot.method === 'tools/list' && Array.isArray(frame.result?.tools)) catalog = range;
        pending = null;
        if (frame.error || !frame.result) slot.reject(fail('REA_RPC_ERROR'));
        else slot.resolve(frame.result);
      }
    } catch (error) {
      cancel(error.code?.startsWith('REA_') ? error : fail('REA_PROTOCOL_ERROR'));
    }
  });
  function send(frame) {
    if (fatal || stopped || closing) throw fatal ?? fail('REA_EARLY_EXIT');
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', ...frame }) + '\n');
  }
  function request(method, params) {
    signal.throwIfAborted();
    if (pending) throw fail('REA_REQUEST_PENDING');
    return new Promise((resolve, reject) => {
      const id = ++seq;
      pending = { id, method, resolve, reject };
      try { send({ id, method, params }); } catch (error) { rejectPending(error); }
    });
  }
  async function finish() {
    if (!stopped) child.stdin.end();
    const timer = setTimeout(() => { if (!stopped) cancel(fail('REA_STOP_TIMEOUT')); }, 8000);
    try {
      const { code } = await finished;
      if (fatal) throw fatal;
      if (code !== 0 || line.trim()) throw fail('REA_EXIT_UNCONFIRMED');
    } finally {
      clearTimeout(timer);
    }
  }
  if (child.pid) {
    try { onProcessStart({ pid: child.pid }); } catch (error) { cancel(error); throw error; }
  }
  return {
    pid: child.pid,
    get exited() { return stopped; },
    archive(mode) {
      if (!stopped || fatal) throw fail('REA_EXIT_UNCONFIRMED');
      return archiveProtocol(runRoot, catalog, mode);
    },
    rawProtocolPath,
    async initialize() {
      const info = await request('initialize', {
        protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'reverselab', version: metadata.version },
      });
      if (info.serverInfo?.version !== assets.version) throw fail('REA_VERSION_MISMATCH');
      send({ method: 'notifications/initialized' });
    },
    listTools: () => request('tools/list', {}),
    callTool(name, input) {
      if (name !== 'analyze_javascript_application' && name !== 'export_evidence_bundle') {
        throw fail('REA_UNSUPPORTED_OPERATION');
      }
      return request('tools/call', { name, arguments: input });
    },
    close() {
      closing ??= finish();
      return closing;
    },
  };
}
