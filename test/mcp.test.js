// SPDX-License-Identifier: AGPL-3.0-only
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Readable, PassThrough } from 'node:stream';
import { respond, serve } from '../src/mcp.js';

function request(id, method, params) {
  return JSON.stringify({ jsonrpc: '2.0', id, method, params });
}

test('a real stdio process announces one bounded tool, rejects invalid input and recovers', () => {
  const frames = [
    request(0, 'initialize', { protocolVersion: '2025-06-18' }),
    request(undefined, 'notifications/initialized'),
    request(1, 'tools/list'),
    request(2, 'tools/call', { name: 'another_tool', arguments: {} }),
    request(3, 'tools/call', { name: 'analyze_apk_ads', arguments: { apk: '../outside.apk' } }),
    'x'.repeat(70000),
    '{',
    request('end', 'ping'),
  ];
  const cli = fileURLToPath(new URL('../bin/reverselab.mjs', import.meta.url));
  const proc = spawnSync(process.execPath, [cli, 'mcp'], { input: frames.join('\n') + '\n', encoding: 'utf8', timeout: 10000 });
  assert.equal(proc.status, 0, proc.stderr);
  const replies = proc.stdout.trim().split('\n').map(line => JSON.parse(line));
  assert.equal(replies.length, 7);
  assert.equal(replies[0].result.serverInfo.name, 'reverselab');
  assert.equal(replies[0].result.protocolVersion, '2025-06-18');
  assert.deepEqual(replies[1].result.tools.map(tool => tool.name), ['analyze_apk_ads']);
  assert.equal(replies[1].result.tools[0].annotations.readOnlyHint, true);
  assert.equal(replies[2].error.code, -32602);
  assert.equal(replies[3].result.isError, true);
  assert.equal(replies[4].error.code, -32600);
  assert.equal(replies[5].error.code, -32700);
  assert.deepEqual(replies[6], { jsonrpc: '2.0', id: 'end', result: {} });
});

test('partial evidence stays visible, unexpected errors omit environment details', async () => {
  const line = request(7, 'tools/call', { name: 'analyze_apk_ads', arguments: { apk: 'local.apk' } });
  const response = await respond(line, async () => ({ status: 'PARTIAL' }));
  assert.equal(response.result.isError, false);
  assert.equal(JSON.parse(response.result.content[0].text).status, 'PARTIAL');
  const failed = await respond(line, async () => { throw Error('private-local-path'); });
  assert.equal(failed.result.isError, true);
  assert.doesNotMatch(JSON.stringify(failed), /private-local-path/);
});

test('MCP cancellation interrupts in-flight REA verification, keeps its state and still answers ping', async t => {
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'rl-cancel-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const workspace = path.join(root, 'workspace');
  const engine = path.join(root, 'engine');
  const results = path.join(workspace, 'results');
  fs.mkdirSync(path.join(workspace, 'apps', 'demo'), { recursive: true });
  fs.writeFileSync(path.join(workspace, 'apps', 'demo', 'index.js'), 'export const x = 1;');
  fs.mkdirSync(results);
  fs.mkdirSync(engine);
  fs.writeFileSync(path.join(engine, 'engine-manifest.json'), '{}');
  const vars = { REVERSELAB_ENGINE: engine, REVERSELAB_WORKSPACE: workspace,
    REVERSELAB_MANIFEST_SHA256: '0'.repeat(64), REVERSELAB_PROTOCOL_MODE: 'full', REVERSELAB_RECEIPTS: '' };
  const old = Object.fromEntries(Object.keys(vars).map(key => [key, process.env[key]]));
  t.after(() => {
    for (const [key, value] of Object.entries(old)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  });
  Object.assign(process.env, vars);
  const frames = [
    request(1, 'tools/call', { name: 'analyze_javascript_application', arguments: { app: 'demo' } }),
    request(undefined, 'notifications/cancelled', { requestId: 1 }),
    request(2, 'ping'),
  ];
  let text = '';
  const output = new PassThrough();
  output.on('data', chunk => { text += chunk; });
  await serve(Readable.from([frames.join('\n') + '\n']), output, 'mcp-rea');
  const [id] = fs.readdirSync(results);
  const state = JSON.parse(fs.readFileSync(path.join(results, id, 'run-state.json')));
  assert.equal(state.status, 'cancelled');
  assert.equal(state.cleanup, 'not_started');
  assert.deepEqual(JSON.parse(text), { jsonrpc: '2.0', id: 2, result: {} });
});
