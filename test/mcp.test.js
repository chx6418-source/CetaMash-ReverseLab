// SPDX-License-Identifier: AGPL-3.0-only
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { respond } from '../src/mcp.js';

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
