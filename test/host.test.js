// SPDX-License-Identifier: AGPL-3.0-only
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createReverseLabAnalyzer, loadEngineAssets, prepareStaticPlugin, staticManifest } from '../src/index.js';

const sha = value => createHash('sha256').update(value).digest('hex');
const writeJson = (file, obj) => fs.writeFileSync(file, JSON.stringify(obj));
const readJson = file => JSON.parse(fs.readFileSync(file, 'utf8'));

function dir(t) {
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'reverselab-host-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

function fakeAssets(root) {
  fs.mkdirSync(root);
  const files = ['runtime', 'entry.js'].map(name => {
    const bytes = Buffer.from('placeholder-' + name);
    fs.writeFileSync(path.join(root, name), bytes);
    return { path: name, bytes: bytes.length, sha256: sha(bytes) };
  });
  const data = JSON.stringify({
    schemaVersion: 1, engine: { name: 'rea-agents', version: '6.8.0' },
    node: 'runtime', entry: 'entry.js', files,
  });
  fs.writeFileSync(path.join(root, 'engine-manifest.json'), data);
  return { root, manifestSha256: sha(data) };
}

test('static installation preparation binds an existing Workspace without enabling a plugin', async t => {
  const root = dir(t);
  const workspace = path.join(root, 'workspace');
  const out = path.join(root, 'package');
  for (const item of [workspace, path.join(workspace, 'apps'), path.join(workspace, 'results')]) fs.mkdirSync(item);
  assert.throws(() => staticManifest('../no'));
  await assert.rejects(prepareStaticPlugin('ws-test', workspace, path.join(workspace, 'nested')));
  const ready = await prepareStaticPlugin('ws-test', workspace, out);
  assert.equal(ready.status, 'PREPARED');
  assert.deepEqual(fs.readdirSync(out).sort(), ['analysis.json', 'extension.json']);
  const manifest = readJson(path.join(out, 'extension.json'));
  assert.equal(manifest.name, 'ReverseLab');
  assert.equal(manifest.id, 'org.cetamesh.reverselab');
  assert.deepEqual(manifest.permissions, ['analysis.static']);
  assert.deepEqual(manifest.network.hosts, []);
  assert.deepEqual(manifest.scope, { workspace: 'ws-test', paths: ['apps', 'results'] });
  assert.equal(staticManifest('ws-other').scope.workspace, 'ws-other');
  await assert.rejects(prepareStaticPlugin('ws-test', workspace, out), { code: 'EEXIST' });
});

test('asset validation rejects the wrong lock, unlisted files and byte changes', async t => {
  const engine = fakeAssets(path.join(dir(t), 'engine'));
  assert.equal((await loadEngineAssets(engine)).version, '6.8.0');
  const invalid = { code: 'REVERSELAB_ENGINE_IDENTITY' };
  await assert.rejects(loadEngineAssets({ ...engine, manifestSha256: sha('other') }), invalid);
  const extra = path.join(engine.root, 'extra.js');
  fs.writeFileSync(extra, 'unlisted');
  await assert.rejects(loadEngineAssets(engine), invalid);
  fs.unlinkSync(extra);
  fs.writeFileSync(path.join(engine.root, 'entry.js'), 'different');
  await assert.rejects(loadEngineAssets(engine), invalid);
});

test('the host adapter only commits an index after evidence export and worker exit', async t => {
  const root = dir(t);
  const target = path.join(root, 'app');
  const artifactRoot = path.join(root, 'output');
  fs.mkdirSync(target);
  const events = [];
  const analyzer = createReverseLabAnalyzer({
    engine: fakeAssets(path.join(root, 'engine')),
    probeProcessIdentity: () => ({ identity: 'fixture' }),
    readJsonFile: readJson,
    writeJsonAtomic(file, obj) {
      if (path.basename(file) === 'index.json') events.push('index');
      writeJson(file, obj);
    },
    createReaWorker({ onProcessStart }) {
      onProcessStart({ pid: 42 });
      return {
        pid: 42,
        async initialize() {},
        async listTools() { return { tools: [{ name: 'analyze_javascript_application' }] }; },
        async callTool(name, input) {
          events.push(name);
          if (name === 'export_evidence_bundle') {
            assert.equal(input.overwrite, false);
            writeJson(input.path, { records: [{ operation: 'analyze_javascript_application', evidence_id: 'synthetic' }] });
          }
          return { isError: false };
        },
        async close() { events.push('close'); },
      };
    },
  });
  t.after(() => analyzer.close());
  await analyzer.ready();
  const request = { target, artifactRoot, validateOutput() {} };
  const report = await analyzer.analyze(request);
  assert.deepEqual(events, ['analyze_javascript_application', 'export_evidence_bundle', 'close', 'index']);
  assert.deepEqual(readJson(report.indexPath).evidenceIds, ['synthetic']);
  await assert.rejects(analyzer.analyze(request), { code: 'REVERSELAB_OUTPUT_EXISTS' });
  assert.equal(analyzer.health().active, 0);
});

function analysisFixture(t, worker, options = {}) {
  const root = dir(t);
  const target = path.join(root, 'app');
  const artifactRoot = path.join(root, 'result');
  fs.mkdirSync(target);
  const engine = fakeAssets(path.join(root, 'engine'));
  const analyzer = createReverseLabAnalyzer({
    engine, probeProcessIdentity: () => ({ identity: null }),
    readJsonFile: readJson, writeJsonAtomic: writeJson,
    createReaWorker({ onProcessStart, signal }) {
      onProcessStart({ pid: 71 });
      return { pid: 71, async close() {}, ...worker(signal) };
    },
    ...options,
  });
  t.after(() => analyzer.close());
  const request = { target, artifactRoot, validateOutput() {} };
  const state = () => readJson(path.join(artifactRoot, 'run-state.json'));
  return { analyzer, request, state, engine };
}

test('a secondary close failure cannot hide the stage, primary error or uncertain cleanup', async t => {
  const first = Object.assign(new Error('private path'), { code: 'REA_RPC_ERROR' });
  let closed = 0;
  const { analyzer, request, state } = analysisFixture(t, () => ({
    async initialize() { throw first; },
    async close() { closed++; throw new Error('other private information'); },
  }));
  await assert.rejects(analyzer.analyze(request), e => e === first);
  const row = state();
  assert.equal(row.status, 'failed');
  assert.equal(row.phase, 'initialize');
  assert.equal(row.reason, 'REA_RPC_ERROR');
  assert.equal(row.cleanup, 'unconfirmed');
  assert.ok(Date.parse(row.endedAt) >= Date.parse(row.startedAt));
  assert.doesNotMatch(JSON.stringify(row), /private/);
  assert.equal(closed, 1);
  assert.equal(fs.existsSync(path.join(request.artifactRoot, 'index.json')), false);
  assert.equal(analyzer.health().active, 0);
});

for (const timeout of [false, true]) {
  test(timeout ? 'worker timeout is recorded separately' : 'host stop records cancellation after cleanup', async t => {
    const started = Promise.withResolvers();
    const { analyzer, request, state } = analysisFixture(t, signal => ({
      async initialize() {
        started.resolve();
        await new Promise((_, reject) => signal.addEventListener('abort', () => reject(new Error('killed')), { once: true }));
      },
    }), { timeoutMs: timeout ? 300 : 5000 });
    const keep = setTimeout(() => started.reject(new Error('worker not started')), 5000);
    t.after(() => clearTimeout(keep));
    const failed = assert.rejects(analyzer.analyze(request), { code: timeout ? 'REVERSELAB_TIMEOUT' : 'REVERSELAB_CANCELLED' });
    await started.promise;
    if (!timeout) await analyzer.stop();
    await failed;
    assert.equal(state().status, timeout ? 'timed_out' : 'cancelled');
    assert.equal(state().cleanup, 'confirmed');
  });
}

test('lazy host checks the lock once per analysis and detects changes on the next run', async t => {
  let checks = 0;
  const { analyzer, request, engine } = analysisFixture(t, () => ({
    async initialize() { throw Object.assign(new Error('stop here'), { code: 'REA_RPC_ERROR' }); },
  }), { verifyOnCreate: false });
  const pin = engine.manifestSha256;
  Object.defineProperty(engine, 'manifestSha256', { get() { checks++; return pin; } });
  assert.equal(analyzer.health().verification, 'pending');
  await assert.rejects(analyzer.analyze(request), { code: 'REA_RPC_ERROR' });
  assert.equal(checks, 1);
  fs.writeFileSync(path.join(engine.root, 'entry.js'), 'changed');
  const artifactRoot = request.artifactRoot + '-next';
  await assert.rejects(analyzer.analyze({ ...request, artifactRoot }), { code: 'REVERSELAB_ENGINE_IDENTITY' });
  assert.equal(checks, 2);
  const row = readJson(path.join(artifactRoot, 'run-state.json'));
  assert.equal(row.phase, 'verify');
  assert.equal(row.cleanup, 'not_started');
});

test('blank or duplicate evidence ids never commit a successful index', async t => {
  for (const ids of [[''], ['one', 'one']]) {
    const { analyzer, request, state } = analysisFixture(t, () => ({
      async initialize() {},
      async listTools() { return { tools: [{ name: 'analyze_javascript_application' }] }; },
      async callTool(name, input) {
        if (name === 'export_evidence_bundle') {
          writeJson(input.path, { records: ids.map(evidence_id => ({ operation: 'analyze_javascript_application', evidence_id })) });
        }
        return { isError: false };
      },
    }));
    await assert.rejects(analyzer.analyze(request), { code: 'REVERSELAB_ANALYSIS_FAILED' });
    assert.equal(state().status, 'failed');
    assert.equal(state().phase, 'evidence');
    assert.equal(state().cleanup, 'confirmed');
    assert.equal(fs.existsSync(path.join(request.artifactRoot, 'index.json')), false);
  }
});
