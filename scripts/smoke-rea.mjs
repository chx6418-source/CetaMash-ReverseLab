// SPDX-License-Identifier: AGPL-3.0-only
// Explicit opt-in. Use a new workspace outside this checkout.
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
import { exportRun, verifyExportBundle, history, readTranscript } from '../src/index.js';

const cli = fileURLToPath(new URL('../bin/reverselab.mjs', import.meta.url));
const root = process.argv[2];
if (!root || !path.isAbsolute(root) || fs.existsSync(root)) throw new Error('Choose a new absolute workspace path.');
const env = { REVERSELAB_WORKSPACE: root, REVERSELAB_ENGINE: process.env.REVERSELAB_ENGINE,
  REVERSELAB_MANIFEST_SHA256: process.env.REVERSELAB_MANIFEST_SHA256 };
for (const [name, value] of Object.entries(process.env)) {
  if (/^(systemroot|windir|tmp|temp|tmpdir|systemdrive)$/i.test(name)) env[name] = value;
}
fs.mkdirSync(root, { mode: 0o700 });
fs.mkdirSync(path.join(root, 'apps'));
fs.mkdirSync(path.join(root, 'results'));
for (const app of ['one', 'two']) {
  const dir = path.join(root, 'apps', app);
  fs.mkdirSync(dir);
  fs.writeFileSync(path.join(dir, 'index.js'), 'export const label = ' + JSON.stringify(app) + ';\n');
}

function run(...args) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cli, ...args], {
      cwd: root, windowsHide: true, shell: false, timeout: 210000, env,
      stdio: ['ignore','pipe','inherit'],
    });
    let out = '';
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', chunk => { out += chunk; });
    child.once('error', reject);
    child.once('close', code => {
      try {
        assert.equal(code, 0, 'CLI failed');
        resolve(JSON.parse(out));
      } catch (error) { reject(error); }
    });
  });
}

assert.equal((await run('doctor-rea')).status, 'ENGINE_READY');
const reports = await Promise.all(['one', 'two'].map(app => run('analyze', app)));
assert.notEqual(reports[0].runId, reports[1].runId);
assert.notEqual(reports[0].sourceDigest, reports[1].sourceDigest);
assert.notEqual(reports[0].bundleSha256, reports[1].bundleSha256);
const measurements = [];
for (const report of reports) {
  assert.equal(report.status, 'COMPLETED');
  assert.equal(report.engineVersion, '6.8.0');
  assert.equal(report.summary.parsed_javascript_files, 1);
  assert.equal(report.summary.parse_failures, 0);
  assert.equal(report.summary.skipped_javascript_files, 0);
  const verify = await run('verify', report.runId);
  assert.equal(verify.status, 'CONSISTENT');
  assert.equal(verify.bundleSha256, report.bundleSha256);
  assert.equal(verify.sourceDigest, report.sourceDigest);
  const runRoot = path.join(root, 'results', report.runId);
  const protocol = readTranscript(report.runId, root);
  const compact = fs.statSync(path.join(runRoot, 'mcp-stdout.jsonl')).size;
  assert.ok(compact < protocol.length);
  const frames = protocol.toString('utf8').trim().split('\n').map(line => JSON.parse(line));
  assert.ok(frames.some(frame => frame.result?.tools?.some(tool => tool.name === 'analyze_javascript_application')));
  measurements.push({ originalBytes: protocol.length, compactBytes: compact });
  const dir = path.join(root, 'export-' + report.app);
  const saved = exportRun(report.runId, root, dir);
  assert.equal(verifyExportBundle(dir, saved.manifestSha256).status, 'CONSISTENT');
  assert.equal(JSON.parse(fs.readFileSync(path.join(dir, 'report.json'))).sourceDigest, report.sourceDigest);
}
const shared = path.join(root, 'results', '.rea-catalog');
const objects = fs.readdirSync(shared);
assert.equal(objects.length, 1);
const sharedBytes = fs.statSync(path.join(shared, objects[0])).size;
assert.ok((await run('history', '1')).every(row => row.verification === 'NOT_CHECKED'));
assert.equal((await run('history', '1', '1', '--verify')).length, 1);
assert.equal(history(root).filter(row => row.status === 'CONSISTENT').length, 2);
console.log(JSON.stringify({ status: 'PASS', measurements, sharedBytes,
  runs: reports.map(({ runId, bundleSha256 }) => ({ runId, bundleSha256 })) }));
