// SPDX-License-Identifier: AGPL-3.0-only
import fs from 'node:fs';
import path from 'node:path';
import { randomUUID, createHash } from 'node:crypto';
import { createReverseLabAnalyzer } from '../reverselab/static-analysis.js';
import { reverseLabError } from '../reverselab/engine-assets.js';
import { createReaWorker } from './rea-worker.js';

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
  return { workspace, engine: { root: engineDir, manifestSha256: digest } };
}

function writeJsonAtomic(file, value) {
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

export async function analyzeApplication(input, config = standaloneConfig()) {
  const app = input?.app;
  if (typeof app !== 'string' || !/^[a-z0-9][a-z0-9_-]{0,79}$/i.test(app) || Object.keys(input).length !== 1 ||
      /^(con|prn|aux|nul|com\d|lpt\d)$/i.test(app)) fail('INVALID_APPLICATION_NAME');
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
    engine: config.engine, maxWorkers: 1, timeoutMs: 150000,
    readJsonFile, writeJsonAtomic, createReaWorker,
    // Only the live ChildProcess handle is used. Never use a saved PID as a restart/kill token.
    probeProcessIdentity: () => ({ identity: null }),
  });
  try {
    await analyzer.ready();
    const report = await analyzer.analyze({ target, artifactRoot, validateOutput, operationId: runId,
      workspaceId: 'local', taskId: runId, identity: { mode: 'local-static' } });
    return {
      status: report.status, runId, app, sourceDigest,
      engineVersion: report.engineVersion, assetDigest: report.assetDigest,
      evidenceIds: report.evidenceIds, bundleSha256: report.bundleSha256,
      index: 'results/' + runId + '/index.json', summary: readRun(runId, config.workspace).summary,
    };
  } finally {
    await analyzer.close();
  }
}

const uuid = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
export function readRun(id, workspace) {
  if (typeof id !== 'string' || !uuid.test(id) || !workspace || !path.isAbsolute(workspace)) fail('INVALID_RUN');
  const dir = directory(path.join(directory(path.resolve(workspace)), 'results', id));
  const index = readJsonFile(path.join(dir, 'index.json'));
  const state = readJsonFile(path.join(dir, 'run-state.json'));
  const start = readJsonFile(path.join(dir, 'run-start.json'));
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
      !Array.isArray(data.records) || !data.records.every(r => typeof r?.evidence_id === 'string' && r.evidence_id.length > 0) ||
      JSON.stringify(data.records.map(r => r.evidence_id)) !== JSON.stringify(index.evidenceIds)) fail('EVIDENCE_MISMATCH');
  const primary = data.records.find(r => r.operation === 'analyze_javascript_application');
  if (!primary || (primary.subject?.digest?.sha256 ?? null) !== index.targetSha256) fail('EVIDENCE_MISMATCH');
  const stats = primary.normalized_result?.statistics;
  const summary = {};
  for (const field of ['parsed_javascript_files','relevant_files','parse_failures','skipped_javascript_files','text_bytes_read']) {
    if (Number.isSafeInteger(stats?.[field]) && stats[field] >= 0) summary[field] = stats[field];
  }
  return { dir, index, bytes, summary };
}

export function verifyRun(id, workspace) {
  const { index } = readRun(id, workspace);
  return { status: 'CONSISTENT', runId: id, evidenceCount: index.evidenceIds.length, bundleSha256: index.bundleSha256 };
}

export function history(workspace) {
  if (!workspace || !path.isAbsolute(workspace)) fail('INVALID_DIRECTORY');
  const entries = fs.readdirSync(directory(path.join(path.resolve(workspace), 'results'))).filter(id => uuid.test(id));
  if (entries.length > 1000) fail('HISTORY_LIMIT');
  return entries.sort().map(id => {
    try { return verifyRun(id, workspace); }
    catch (error) { return { runId: id, status: error.code === 'ENOENT' ? 'INCOMPLETE' : 'INVALID' }; }
  });
}
