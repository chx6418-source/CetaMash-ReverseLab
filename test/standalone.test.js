// SPDX-License-Identifier: AGPL-3.0-only
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { analyzeApplication, history, exportRun, verifyRun, verifyExportBundle, standaloneConfig,
  offline, writeThreatProfileExport, renderIocsCsv } from '../src/index.js';
import { inventory } from '../src/standalone/analysis.js';
import { createReaWorker } from '../src/standalone/rea-worker.js';

const sha = data => createHash('sha256').update(data).digest('hex');
function tmp(t) {
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'rl-test-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

function runFixture(workspace) {
  const id = randomUUID();
  const dir = path.join(workspace, 'results', id);
  fs.mkdirSync(dir, { recursive: true });
  const write = (name, content) => fs.writeFileSync(path.join(dir, name), JSON.stringify(content));
  const evidence = { records: [{ operation: 'analyze_javascript_application', evidence_id: 'ev_one' }] };
  const core = { taskId: id, analysisRunId: randomUUID(), engineVersion: '6.8.0', assetDigest: sha('assets') };
  const index = { ...core, status: 'COMPLETED', workerPid: 100, targetSha256: null,
    evidenceIds: ['ev_one'], bundleSha256: sha(JSON.stringify(evidence)) };
  write('run-start.json', { ...core, operationId: id });
  write('run-state.json', { taskId: id, operationId: id, runId: core.analysisRunId, process: { pid: 100 },
    status: 'succeeded', cleanup: 'confirmed' });
  write('evidence-bundle.json', evidence);
  write('index.json', index);
  return { id, index, write };
}

test('run history checks task binding and does not resume or delete incomplete runs', t => {
  const root = tmp(t);
  const { id, index, write } = runFixture(root);
  const other = randomUUID();
  fs.mkdirSync(path.join(root, 'results', other));
  assert.equal(verifyRun(id, root).status, 'CONSISTENT');
  assert.equal(history(root).find(row => row.runId === other).status, 'INCOMPLETE');
  write('index.json', { ...index, taskId: other });
  assert.throws(() => verifyRun(id, root), { code: 'EVIDENCE_MISMATCH' });
  write('index.json', index);
  write('evidence-bundle.json', { records: [] });
  assert.equal(history(root).find(row => row.runId === id).status, 'INVALID');
  assert.throws(() => verifyRun('../' + id, root), { code: 'INVALID_RUN' });
});

test('static export copies the checked bytes, rejects edits and keeps an external manifest pin', t => {
  const root = tmp(t);
  const { id, index } = runFixture(root);
  const dir = path.join(root, 'export');
  const { manifestSha256 } = exportRun(id, root, dir);
  assert.equal(verifyExportBundle(dir, manifestSha256).files, 3);
  assert.throws(() => verifyExportBundle(dir, '0'.repeat(64)));
  assert.equal(sha(fs.readFileSync(path.join(dir, 'evidence-bundle.json'))), index.bundleSha256);
  assert.throws(() => exportRun(id, root, dir), { code: 'EEXIST' });
  fs.appendFileSync(path.join(dir, 'report.json'), ' ');
  assert.throws(() => verifyExportBundle(dir), { code: 'EXPORT_MISMATCH' });
  const manifest = path.join(dir, 'evidence-manifest.json');
  const changed = JSON.parse(fs.readFileSync(manifest));
  changed.files[0].ref = '../outside.json';
  fs.writeFileSync(manifest, JSON.stringify(changed));
  assert.throws(() => verifyExportBundle(dir), { code: 'EXPORT_MISMATCH' });
});

test('offline reports escape markup and formula cells, and preserve unknowns', t => {
  const profile = offline('profile', { run: { runId: 'demo' },
    sample: { sha256: sha('demo'), bytes: 4, format: 'javascript' },
    evidenceRefs: [{ ref: 'notes/demo.json', kind: 'json', sha256: sha('test'), bytes: 4 }],
    events: [{ source: 'demo', kind: 'example', summary: '<script>1</script>', provenance: 'SIMULATED' }] });
  const outDir = path.join(tmp(t), 'report');
  assert.equal(writeThreatProfileExport({ outDir, profile }).files, 4);
  const page = fs.readFileSync(path.join(outDir, 'report.html'), 'utf8');
  assert.doesNotMatch(page, /<script>/);
  assert.match(page, /&lt;script&gt;/);
  assert.match(page, /UNKNOWN/);
  const iocs = [{ type: 'domain', value: ' =1+1', sourceRefs: [] }];
  assert.match(renderIocsCsv({ network: { iocs } }), /' =1\+1/);
  const file = path.join(outDir, 'report.json');
  fs.writeFileSync(file, JSON.stringify({ ...profile, generatedAt: '2026-01-01T01:00:00.000Z' }));
  const manifestFile = path.join(outDir, 'evidence-manifest.json');
  const manifest = JSON.parse(fs.readFileSync(manifestFile));
  Object.assign(manifest.files[0], { bytes: fs.statSync(file).size, sha256: sha(fs.readFileSync(file)) });
  fs.writeFileSync(manifestFile, JSON.stringify(manifest));
  assert.throws(() => verifyExportBundle(outDir), { code: 'THREAT_DIGEST_MISMATCH' });
  assert.throws(() => offline('unknown', {}), { code: 'OFFLINE_INPUT' });
  const event = { kind: 'android', at: '2026-01-01T00:00:00Z', package: 'app.demo', change: 'added', permissions: [] };
  assert.equal(offline('events', { events: [event, event] }).duplicates, 1);
  assert.throws(() => offline('network', {}));
});

test('workspace cannot overlap the engine and application input cannot escape the root', async t => {
  const root = tmp(t);
  const engine = path.join(root, 'engine');
  fs.mkdirSync(engine);
  const config = { REVERSELAB_ENGINE: engine, REVERSELAB_MANIFEST_SHA256: sha('manifest'), REVERSELAB_WORKSPACE: root };
  assert.throws(() => standaloneConfig(config), { code: 'OVERLAPPING_RUNTIME' });
  const workspace = path.join(root, 'workspace');
  const target = path.join(workspace, 'apps', 'demo');
  fs.mkdirSync(target, { recursive: true });
  const resolved = standaloneConfig({ ...config, REVERSELAB_WORKSPACE: workspace });
  for (const args of [{ app: '../demo' }, { app: 'CON' }, { app: 'demo', root }, { app: 'path/name' }]) {
    await assert.rejects(analyzeApplication(args, resolved), { code: 'INVALID_APPLICATION_NAME' });
  }
  const input = path.join(target, 'index.js');
  fs.writeFileSync(input, 'export const x = 1;');
  assert.match(inventory(target), /^[a-f0-9]{64}$/);
  fs.linkSync(input, path.join(root, 'other'));
  assert.throws(() => inventory(target), { code: 'APP_SCOPE' });
});

test('worker handles split frames, enforces the two-operation boundary and exits on EOF', async t => {
  const root = tmp(t);
  const entry = path.join(root, 'stub.mjs');
  fs.writeFileSync(entry, [
    "import readline from 'node:readline';",
    "for await (const line of readline.createInterface({input:process.stdin})) {",
    " const f=JSON.parse(line); if(!f.id)continue;",
    " const reply={jsonrpc:'2.0',id:f.id,result:{serverInfo:{version:'6.8.0'}, tools:[]}};",
    " const bytes=JSON.stringify(reply);process.stdout.write(bytes.slice(0,5));",
    " await new Promise(r=>setTimeout(r,5)); console.log(bytes.slice(5));",
    "}",
  ].join('\n'));
  let pid;
  const worker = createReaWorker({ assets: { nodePath: process.execPath, entryPath: entry, version: '6.8.0' },
    runRoot: root, signal: AbortSignal.timeout(10000), onProcessStart: row => { pid = row.pid; } });
  try {
    await worker.initialize();
    assert.ok(Number.isInteger(pid));
    assert.deepEqual((await worker.listTools()).tools, []);
    assert.throws(() => worker.callTool('unsupported', {}), { code: 'REA_UNSUPPORTED_OPERATION' });
  } finally { await worker.close(); }
  assert.equal(fs.readFileSync(worker.rawProtocolPath, 'utf8').trim().split('\n').length, 2);
});

test('history pages more than 1000 runs by time and never calls a summary verified', t => {
  const root = tmp(t);
  const results = path.join(root, 'results');
  const { id } = runFixture(root);
  const start = path.join(results, id, 'run-start.json');
  fs.writeFileSync(start, JSON.stringify({ ...JSON.parse(fs.readFileSync(start)), startedAt: '2040-01-02T00:00:00.000Z' }));
  for (let i = 0; i < 1000; i++) fs.mkdirSync(path.join(results, randomUUID()));
  const next = randomUUID();
  fs.mkdirSync(path.join(results, next));
  fs.writeFileSync(path.join(results, next, 'run-state.json'), JSON.stringify({
    taskId: next, operationId: next, runId: randomUUID(), status: 'timed_out', cleanup: 'unconfirmed',
    startedAt: '2040-01-01T00:00:00.000Z', endedAt: '2040-01-01T00:00:05.000Z',
    phase: 'verify', reason: 'REVERSELAB_TIMEOUT',
  }));
  const first = history(root, { limit: 1, verify: false });
  assert.equal(first.length, 1);
  assert.equal(first[0].runId, id);
  assert.equal(first[0].status, 'COMPLETED');
  assert.equal(first[0].verification, 'NOT_CHECKED');
  const [second] = history(root, { limit: 1, offset: 1 });
  assert.equal(second.runId, next);
  assert.equal(second.status, 'TIMED_OUT');
  assert.equal(second.cleanup, 'unconfirmed');
  assert.equal(second.phase, 'verify');
  assert.equal(history(root, { limit: 1, verify: true })[0].status, 'CONSISTENT');
  for (const opts of [{ limit: 0 }, { offset: -1 }, { limit: 501 }, { verify: 'false' }]) {
    assert.throws(() => history(root, opts), { code: 'HISTORY_PAGE' });
  }
});

test('new evidence binds the app, timestamps and source inventory across the run and export', t => {
  const root = tmp(t);
  const { id, index, write } = runFixture(root);
  const dir = path.join(root, 'results', id);
  const read = name => JSON.parse(fs.readFileSync(path.join(dir, name)));
  const source = { app: 'demo', sourceDigest: sha('source'), startedAt: '2026-01-01T00:00:00.000Z' };
  const binding = { ...source, endedAt: '2026-01-01T00:00:01.000Z' };
  write('run-start.json', { ...read('run-start.json'), ...source });
  write('run-state.json', { ...read('run-state.json'), ...binding, protocolSha256: sha('{}\n') });
  fs.writeFileSync(path.join(dir, 'mcp-stdout.jsonl'), '{}\n');
  const bound = { ...index, schemaVersion: 2, ...binding, protocol: { mode: 'full', sha256: sha('{}\n') } };
  write('index.json', bound);
  assert.equal(verifyRun(id, root).sourceDigest, source.sourceDigest);
  const out = path.join(root, 'saved');
  exportRun(id, root, out);
  const report = JSON.parse(fs.readFileSync(path.join(out, 'report.json')));
  for (const [key, value] of Object.entries(binding)) assert.equal(report[key], value);
  fs.appendFileSync(path.join(dir, 'mcp-stdout.jsonl'), ' ');
  assert.throws(() => verifyRun(id, root), { code: 'EVIDENCE_MISMATCH' });
  fs.writeFileSync(path.join(dir, 'mcp-stdout.jsonl'), '{}\n');
  for (const edit of [{ sourceDigest: sha('forged') }, { app: 'other' }, { endedAt: source.startedAt }, { schemaVersion: 1 }]) {
    write('index.json', { ...bound, ...edit });
    assert.throws(() => verifyRun(id, root), { code: 'EVIDENCE_MISMATCH' });
  }
});

test('two workers share only the catalog and can replay the byte-exact transcript', async t => {
  const root = tmp(t);
  const entry = path.join(root, 'catalog.mjs');
  const list = JSON.stringify({ jsonrpc: '2.0', id: 2, result: { tools: [{ name: 'demo', description: '中'.repeat(50000) }] } }) + '\r\n';
  const init = JSON.stringify({ jsonrpc: '2.0', id: 1, result: { serverInfo: { version: '6.8.0' } } }) + '\n';
  fs.writeFileSync(entry, [
    "import readline from 'node:readline';",
    "for await (const line of readline.createInterface({input:process.stdin})) {",
    " const {id}=JSON.parse(line); if(!id)continue;",
    " process.stdout.write(id===1?" + JSON.stringify(init) + ":" + JSON.stringify(list) + ");",
    "}",
  ].join('\n'));
  const runs = [];
  for (const mode of ['shared', 'shared', 'full']) {
    const runRoot = path.join(root, randomUUID());
    fs.mkdirSync(runRoot);
    const worker = createReaWorker({ assets: { nodePath: process.execPath, entryPath: entry, version: '6.8.0' },
      runRoot, signal: AbortSignal.timeout(10000), onProcessStart() {} });
    try { await worker.initialize(); await worker.listTools(); }
    finally { await worker.close(); }
    const protocol = worker.archive(mode);
    assert.equal(protocol.sha256, sha(init + list));
    assert.equal(protocol.mode, mode);
    assert.equal(fs.statSync(worker.rawProtocolPath).size < 2000, mode === 'shared');
    runs.push({ runRoot, protocol });
  }
  const { readProtocol } = await import('../src/standalone/transcript.js');
  for (const { runRoot, protocol } of runs) assert.equal(readProtocol(runRoot, protocol).toString(), init + list);
  const store = path.join(root, '.rea-catalog');
  const names = fs.readdirSync(store);
  assert.equal(names.length, 1);
  fs.writeFileSync(path.join(store, names[0]), 'tamper');
  assert.throws(() => readProtocol(runs[0].runRoot, runs[0].protocol), { code: 'EVIDENCE_MISMATCH' });
  assert.equal(readProtocol(runs[2].runRoot, runs[2].protocol).toString(), init + list);
});

test('separate stdio profiles do not accept cross-profile calls', () => {
  const cli = fileURLToPath(new URL('../bin/reverselab.mjs', import.meta.url));
  for (const [profile, names] of [['mcp-rea', ['analyze_javascript_application','verify_run']],
    ['mcp-android', ['start','screenshot']]]) {
    const input = [
      { id: 1, method: 'tools/list' },
      { id: 2, method: 'tools/call', params: { name: 'analyze_apk_ads', arguments: {} } },
      { id: 3, method: 'tools/call', params: { name: names[0], arguments: { arbitrary: true } } },
    ].map(frame => JSON.stringify({ jsonrpc: '2.0', ...frame })).join('\n');
    const result = spawnSync(process.execPath, [cli, profile], { input, encoding: 'utf8', timeout: 10000,
      env: { ...process.env, REVERSELAB_RECEIPTS: '', REVERSELAB_WORKSPACE: '' } });
    assert.equal(result.status, 0, result.stderr);
    const [list, denied, failed] = result.stdout.trim().split('\n').map(line => JSON.parse(line));
    assert.deepEqual(list.result.tools.map(tool => tool.name), names);
    assert.equal(denied.error.code, -32602);
    assert.equal(failed.result.isError, true);
  }
});

test('an edited evidence list cannot reuse one identifier for two records', t => {
  const root = tmp(t);
  const { id, index, write } = runFixture(root);
  const evidence = { records: [
    { operation: 'analyze_javascript_application', evidence_id: 'ev_one' },
    { operation: 'other', evidence_id: 'ev_one' },
  ] };
  write('evidence-bundle.json', evidence);
  write('index.json', { ...index, bundleSha256: sha(JSON.stringify(evidence)), evidenceIds: ['ev_one', 'ev_one'] });
  assert.throws(() => verifyRun(id, root), { code: 'EVIDENCE_MISMATCH' });
});
