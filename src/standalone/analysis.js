// SPDX-License-Identifier: AGPL-3.0-only
import fs from 'node:fs';
import path from 'node:path';
import { randomUUID, createHash } from 'node:crypto';
import { createReverseLabAnalyzer } from '../reverselab/static-analysis.js';
import { reverseLabError } from '../reverselab/engine-assets.js';
import { hasUniqueEvidenceIds } from '../reverselab/run-contracts.js';
import { createReaWorker } from './rea-worker.js';
import { readProtocol } from './transcript.js';

const fail = code => { throw reverseLabError(code, 'Check the approved local workspace and runtime.'); };
const key = value => process.platform === 'win32' ? value.toLowerCase() : value;
export function directory(file) {
  const stat = fs.lstatSync(file);
  if (!stat.isDirectory() || stat.isSymbolicLink() || key(fs.realpathSync.native(file)) !== key(file)) fail('INVALID_DIRECTORY');
  return file;
}

export function standaloneConfig(env = process.env) {
  const { REVERSELAB_WORKSPACE: root, REVERSELAB_ENGINE: engine, REVERSELAB_MANIFEST_SHA256: digest } = env;
  if (!root || !engine || !path.isAbsolute(root) || !path.isAbsolute(engine) || !/^[a-f0-9]{64}$/.test(digest ?? '')) {
    fail('REA_CONFIGURATION_REQUIRED');
  }
  const workspace = directory(path.resolve(root));
  const engineDir = directory(path.resolve(engine));
  for (const [a, b] of [[workspace, engineDir], [engineDir, workspace]]) {
    const relative = path.relative(a, b);
    if (!path.isAbsolute(relative) && relative !== '..' && !relative.startsWith('..' + path.sep)) fail('OVERLAPPING_RUNTIME');
  }
  const protocolMode = env.REVERSELAB_PROTOCOL_MODE ?? 'shared';
  if (!['full', 'shared'].includes(protocolMode)) fail('INVALID_PROTOCOL_MODE');
  return { workspace, engine: { root: engineDir, manifestSha256: digest }, protocolMode };
}

function writeJsonAtomic(file, value) {
  directory(path.dirname(file));
  const tmp = path.join(path.dirname(file), '.' + randomUUID() + '.tmp');
  fs.writeFileSync(tmp, JSON.stringify(value), { flag: 'wx', mode: 0o600, flush: true });
  fs.renameSync(tmp, file);
}
export function readData(file) {
  const stat = fs.lstatSync(file);
  if (!stat.isFile() || stat.nlink !== 1 || stat.size > 32 * 1024 * 1024) fail('INVALID_EVIDENCE');
  const bytes = fs.readFileSync(file);
  if (bytes.length !== stat.size) fail('INVALID_EVIDENCE');
  return bytes;
}
const readJsonFile = file => JSON.parse(readData(file).toString('utf8'));

// Only self-contained application folders are admitted. Do not descend into links or dependencies.
export function inventory(target) {
  const hash = createHash('sha256');
  let count = 0, bytes = 0, files = 0;
  function visit(root, depth) {
    if (depth > 12) fail('APP_LIMIT');
    directory(root);
    for (const name of fs.readdirSync(root).sort()) {
      if (++count > 1024 || name.startsWith('.') || name.toLowerCase() === 'node_modules') fail('APP_SCOPE');
      const file = path.join(root, name);
      const stat = fs.lstatSync(file);
      if (stat.isDirectory()) {
        visit(file, depth + 1);
      } else {
        if (!stat.isFile() || stat.nlink !== 1 || !/\.(?:[cm]?[jt]sx?|json|html?|css)$/i.test(name)) fail('APP_SCOPE');
        if ((bytes += stat.size) > 16 * 1024 * 1024 || stat.size > 4 * 1024 * 1024) fail('APP_LIMIT');
        files++;
        hash.update(JSON.stringify([path.relative(target, file), stat.size])).update(fs.readFileSync(file));
      }
    }
  }
  visit(target, 0);
  if (!files) fail('EMPTY_APP');
  return hash.digest('hex');
}

function validApp(app) {
  return typeof app === 'string' && /^[a-z0-9][a-z0-9_-]{0,79}$/i.test(app) &&
    !/^(con|prn|aux|nul|com\d|lpt\d)$/i.test(app);
}

export async function analyzeApplication(input, config = standaloneConfig(), { signal } = {}) {
  const app = input?.app;
  if (!validApp(app) || Object.keys(input).length !== 1) fail('INVALID_APPLICATION_NAME');
  signal?.throwIfAborted();
  const apps = directory(path.join(config.workspace, 'apps'));
  const results = directory(path.join(config.workspace, 'results'));
  const target = directory(path.join(apps, app));
  const sourceDigest = inventory(target);
  const runId = randomUUID();
  const artifactRoot = path.join(results, runId);
  const validateOutput = () => {
    directory(results);
    if (fs.existsSync(artifactRoot)) directory(artifactRoot);
    if (inventory(target) !== sourceDigest) fail('INPUT_CHANGED');
  };
  const analyzer = createReverseLabAnalyzer({
    engine: config.engine, maxWorkers: 1, timeoutMs: 150000, verifyOnCreate: false,
    readJsonFile, writeJsonAtomic, createReaWorker,
    // Only the live ChildProcess handle is used. Never use a saved PID as a restart/kill token.
    probeProcessIdentity: () => ({ identity: null }),
  });
  try {
    const report = await analyzer.analyze({ target, artifactRoot, validateOutput, operationId: runId,
      workspaceId: 'local', taskId: runId, identity: { mode: 'local-static' }, source: { app, sourceDigest },
      protocolMode: config.protocolMode ?? 'shared', signal });
    return {
      status: report.status, runId, app, sourceDigest, startedAt: report.startedAt, endedAt: report.endedAt,
      engineVersion: report.engineVersion, assetDigest: report.assetDigest,
      evidenceIds: report.evidenceIds, bundleSha256: report.bundleSha256,
      index: 'results/' + runId + '/index.json', summary: readRun(runId, config.workspace).summary,
    };
  } finally {
    await analyzer.close();
  }
}

const uuid = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const timestamp = text => typeof text === 'string' && Number.isFinite(Date.parse(text)) && new Date(text).toISOString() === text;

function sourceBinding(index, start, state) {
  if (index.schemaVersion !== 2) {
    if ((index.schemaVersion !== undefined && index.schemaVersion !== 1) ||
        [start, state, index].some(row => 'sourceDigest' in row || 'app' in row || 'protocol' in row)) fail('EVIDENCE_MISMATCH');
    return {};
  }
  const { app, sourceDigest, startedAt, endedAt } = index;
  if (!validApp(app) || typeof sourceDigest !== 'string' || !/^[a-f0-9]{64}$/.test(sourceDigest) ||
      !timestamp(startedAt) || !timestamp(endedAt) || startedAt > endedAt || state.endedAt !== endedAt ||
      !index.protocol || state.protocolSha256 !== index.protocol.sha256 ||
      [start, state].some(row => row.app !== app || row.sourceDigest !== sourceDigest || row.startedAt !== startedAt)) {
    fail('EVIDENCE_MISMATCH');
  }
  return { app, sourceDigest, startedAt, endedAt };
}

export function readRun(id, workspace) {
  if (typeof id !== 'string' || !uuid.test(id) || !workspace || !path.isAbsolute(workspace)) fail('INVALID_RUN');
  const dir = directory(path.join(directory(path.resolve(workspace)), 'results', id));
  const index = readJsonFile(path.join(dir, 'index.json'));
  const state = readJsonFile(path.join(dir, 'run-state.json'));
  const start = readJsonFile(path.join(dir, 'run-start.json'));
  const binding = sourceBinding(index, start, state);
  const file = path.join(dir, 'evidence-bundle.json');
  const bytes = readData(file);
  const data = JSON.parse(bytes.toString('utf8'));
  const actual = createHash('sha256').update(bytes).digest('hex');
  if (state.cleanup !== 'confirmed' || state.status !== 'succeeded' || state.taskId !== id ||
      start.taskId !== id || !uuid.test(start.analysisRunId) || start.analysisRunId !== state.runId ||
      !['COMPLETED','COMPLETED_DELIVERY_LIMIT'].includes(index.status) || start.assetDigest !== index.assetDigest ||
      !/^[a-f0-9]{64}$/.test(index.assetDigest) || start.engineVersion !== index.engineVersion || index.engineVersion !== '6.8.0' ||
      start.operationId !== id || state.operationId !== id || state.process?.pid !== index.workerPid ||
      state.runId !== index.analysisRunId || index.taskId !== id || index.bundleSha256 !== actual ||
      !hasUniqueEvidenceIds(data.records) ||
      JSON.stringify(data.records.map(r => r.evidence_id)) !== JSON.stringify(index.evidenceIds)) fail('EVIDENCE_MISMATCH');
  const primary = data.records.find(r => r.operation === 'analyze_javascript_application');
  if (!primary || (primary.subject?.digest?.sha256 ?? null) !== index.targetSha256) fail('EVIDENCE_MISMATCH');
  const stats = primary.normalized_result?.statistics;
  const summary = {};
  for (const field of ['parsed_javascript_files','relevant_files','parse_failures','skipped_javascript_files','text_bytes_read']) {
    if (Number.isSafeInteger(stats?.[field]) && stats[field] >= 0) summary[field] = stats[field];
  }
  const transcript = index.schemaVersion === 2 ? readProtocol(dir, index.protocol) : undefined;
  return { dir, index, bytes, summary, binding, transcript };
}

export function readTranscript(id, workspace) {
  const { dir, transcript } = readRun(id, workspace);
  return transcript ?? readData(path.join(dir, 'mcp-stdout.jsonl'));
}

export function verifyRun(id, workspace) {
  const { index, binding } = readRun(id, workspace);
  return { status: 'CONSISTENT', runId: id, ...binding, evidenceCount: index.evidenceIds.length, bundleSha256: index.bundleSha256 };
}

function historyEntry(root, id) {
  const dir = directory(path.join(root, id));
  const file = path.join(dir, 'run-state.json');
  const startFile = path.join(dir, 'run-start.json');
  const small = file => {
    if (!fs.existsSync(file)) return null;
    if (fs.lstatSync(file).size > 65536) fail('INVALID_EVIDENCE');
    return readJsonFile(file);
  };
  const state = small(file);
  const start = small(startFile);
  if ((state && (state.taskId !== id || state.operationId !== id || !uuid.test(state.runId))) ||
      (start && (start.taskId !== id || start.operationId !== id || (state && state.runId !== start.analysisRunId)))) {
    fail('EVIDENCE_MISMATCH');
  }
  const time = state?.startedAt ?? start?.startedAt;
  const startedAt = timestamp(time) ? time : fs.statSync(start ? startFile : dir).mtime.toISOString();
  const row = { runId: id, startedAt, verification: 'NOT_CHECKED' };
  if (validApp(state?.app)) row.app = state.app;
  if (timestamp(state?.endedAt)) row.endedAt = state.endedAt;
  if (['confirmed','unconfirmed','pending','not_started'].includes(state?.cleanup)) row.cleanup = state.cleanup;
  if (/^[a-z_]{1,32}$/.test(state?.phase ?? '')) row.phase = state.phase;
  if (/^[A-Z][A-Z0-9_]{1,70}$/.test(state?.reason ?? '')) row.reason = state.reason;
  if (['failed', 'timed_out', 'cancelled'].includes(state?.status)) return { ...row, status: state.status.toUpperCase() };
  return { ...row, status: state?.status === 'succeeded' && start && fs.existsSync(path.join(dir, 'index.json')) ?
    'INDEXED' : 'INCOMPLETE' };
}

// Preserve verification by default for existing JS callers. The CLI requests an inexpensive summary by default.
export function history(workspace, { limit = 50, offset = 0, verify = true } = {}) {
  if (!workspace || !path.isAbsolute(workspace)) fail('INVALID_DIRECTORY');
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 500 || !Number.isSafeInteger(offset) || offset < 0 ||
      typeof verify !== 'boolean') fail('HISTORY_PAGE');
  const root = directory(path.join(path.resolve(workspace), 'results'));
  const rows = fs.readdirSync(root).filter(id => uuid.test(id)).map(id => {
    try { return historyEntry(root, id); }
    catch { return { runId: id, status: 'INVALID', startedAt: null }; }
  });
  rows.sort((a, b) => (b.startedAt ?? '').localeCompare(a.startedAt ?? '') || a.runId.localeCompare(b.runId));
  return rows.slice(offset, offset + limit).map(row => {
    if (row.status !== 'INDEXED') return row;
    try {
      if (verify) return { ...row, ...verifyRun(row.runId, workspace), verification: 'CONSISTENT' };
      const dir = directory(path.join(root, row.runId));
      const index = readJsonFile(path.join(dir, 'index.json'));
      if (index.taskId !== row.runId || !['COMPLETED','COMPLETED_DELIVERY_LIMIT'].includes(index.status)) fail('INVALID_EVIDENCE');
      return { ...row, status: index.status };
    } catch { return { ...row, status: 'INVALID' }; }
  });
}
