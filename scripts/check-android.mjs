// SPDX-License-Identifier: AGPL-3.0-only
import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const empty = JSON.parse(readFileSync('result.json', 'utf8'));
assert.equal(empty.status, 'COMPLETE', JSON.stringify(empty));
assert.equal(empty.aapt2.packageName, 'org.example.reverselab');
assert.equal(empty.aapt2.componentCount, 1);
assert.equal(empty.aapt2.componentCounts.activity, 1);
assert.equal(empty.aapt2.adComponentCount, 0);
assert.equal(empty.jadx.dexFiles, 0);
assert.deepEqual(empty.jadx.matches, []);
const input = [
  { id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } } },
  { method: 'notifications/initialized' },
  { id: 2, method: 'tools/call', params: { name: 'analyze_apk_ads', arguments: { apk: 'marker.apk' } } },
].map(frame => JSON.stringify({ jsonrpc: '2.0', ...frame })).join('\n') + '\n';
const cli = fileURLToPath(new URL('../bin/reverselab.mjs', import.meta.url));
const proc = spawnSync(process.execPath, [cli, 'mcp'], { encoding: 'utf8', input, timeout: 105000 });
assert.equal(proc.status, 0, proc.stderr);
const lines = proc.stdout.trim().split('\n').map(line => JSON.parse(line));
assert.deepEqual(lines.map(frame => frame.id), [1, 2]);
const marker = JSON.parse(lines[1].result.content[0].text);
assert.equal(marker.status, 'COMPLETE', JSON.stringify(marker));
assert.equal(marker.jadx.dexFiles, 1);
assert.equal(marker.findings[0].confidence, 'LOW');
assert.equal(marker.behavior, 'NOT_ASSESSED');
assert.ok(marker.aapt2.relatedPermissions.includes('android.permission.INTERNET'));
assert.deepEqual(marker.jadx.matches.map(item => item.example), ['com.google.android.gms.ads.ReverseLabFixture']);
console.log(JSON.stringify({ noDex: empty.jadx, syntheticMarker: marker.jadx, permissions: marker.aapt2.relatedPermissions }));
