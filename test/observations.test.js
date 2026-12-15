// SPDX-License-Identifier: AGPL-3.0-only
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  attributePopup, buildThreatProfile, compareAlternatives, correlateNetworkEvents, normalizeWatchEvent,
  validateNetworkObservation, validateThreatProfile, watchEventId, offline,
} from '../src/index.js';
import { parseUtcNanoseconds, millisecondBounds } from '../src/reverselab/observations/network-time.js';

test('an incomplete event or a different attempt cannot establish a popup trigger', () => {
  const scope = { workspaceId: 'ws-test', taskId: 'task-example', attemptId: 'a' };
  const startedAt = '2026-01-01T00:00:00Z';
  const row = {
    scope, ref: 'example', source: 'windows-window', window: { pid: 20, startedAt, handle: '12' },
    process: { pid: 20, startedAt, image: {
      path: 'C:\\Example\\local.exe', sha256: 'a'.repeat(64), bytes: 1, identity: 'test', links: 1,
    } },
  };
  const review = data => attributePopup({ observationRefs: ['example'] }, { scope, readObservation: () => data });
  const result = review(row);
  assert.equal(result.status, 'ATTRIBUTED');
  assert.equal(result.candidates[0].trigger, null);
  assert.equal(review({ ...row, process: null }).unresolved[0].reason, 'TRIGGER_UNPROVEN');
  assert.equal(review({ ...row, scope: { ...scope, attemptId: 'b' } }).status, 'UNATTRIBUTED');
});

test('event normalization keeps only known fields and deduplicates Android permissions', () => {
  const raw = { at: '2026-01-01T00:00:00Z', kind: 'android', package: 'example.app', change: 'added',
    permissions: ['X', 'X'], other: 'discard' };
  const event = normalizeWatchEvent(raw);
  assert.deepEqual(event.permissions, ['X']);
  assert.equal(event.other, undefined);
  assert.equal(watchEventId(event), watchEventId(normalizeWatchEvent(raw)));
  assert.throws(() => normalizeWatchEvent({ kind: 'other' }));
  assert.equal(compareAlternatives({ requiredFeatures: ['app-notifications'], platform: 'android', version: '14' }).matches[0].status, 'DOCUMENTED');
});

test('observations with missing clocks or bad receipt bindings cannot claim a process', () => {
  assert.throws(() => validateNetworkObservation({}, {}), { code: 'CAPTURE_OBSERVATION_INVALID' });
  assert.equal(parseUtcNanoseconds('2026-02-30T00:00:00Z'), null);
  assert.deepEqual(millisecondBounds(parseUtcNanoseconds('1970-01-01T00:00:00.000000001Z')), { floorMs: 0, ceilMs: 1 });
  const scope = { leaseRef: 'lease', runRef: 'run' };
  const flow = { ...scope, id: 'id', sourceRef: 'row', captureRef: 'sample', startMs: 1, endMs: 2,
    sourceAddress: '127.0.0.1', sourcePort: 10001, destinationAddress: '127.0.0.1',
    destinationPort: 10002, protocol: 'tcp', natObserved: false, provenance: 'synthetic-fixture' };
  const [result] = correlateNetworkEvents({ flows: [flow], events: [], scope });
  assert.equal(result.status, 'UNKNOWN_PROCESS');
  assert.equal(result.reason, 'CLOCK_UNVERIFIED');
});

test('profiles keep missing facts explicit and reject references outside the workspace', () => {
  const input = { run: { runId: 'synthetic' }, sample: { sha256: 'a'.repeat(64), bytes: 4, format: 'apk' },
    evidenceRefs: [{ ref: 'results/manifest.json', kind: 'manifest', sha256: 'b'.repeat(64), bytes: 2 }] };
  const profile = validateThreatProfile(buildThreatProfile(input));
  assert.throws(() => validateThreatProfile({ ...profile, selfDigest: undefined }), { code: 'THREAT_DIGEST_MISMATCH' });
  assert.throws(() => validateThreatProfile({ ...profile, sample: { ...profile.sample, bytes: 99 } }),
    { code: 'THREAT_DIGEST_MISMATCH' });
  assert.equal(profile.network.c2.status, 'NOT_ASSESSED');
  assert.equal(profile.evidenceRefs[0].provenance, 'UNKNOWN');
  assert.equal(profile.observability.processAttribution, 'UNKNOWN_PROCESS');
  assert.throws(() => buildThreatProfile({ ...input, evidenceRefs: [] }));
  for (const ref of ['../test', 'output\\..\\test', '/tmp/other']) {
    assert.throws(() => buildThreatProfile({ ...input, evidenceRefs: [{ ...input.evidenceRefs[0], ref }] }));
  }
});

test('offline correlation preserves packet direction and exact times without assuming ownership or loss coverage', async () => {
  const { correlationInput } = await import('../src/standalone/offline.js');
  const capture = { runId: 'demo', observationScopeId: 'lease', sha256: 'a'.repeat(64) };
  const tuple = { protocol: 'tcp', sourceAddress: '127.0.0.1', sourcePort: 9030,
    destinationAddress: '127.0.0.1', destinationPort: 12000 };
  const seed = correlationInput({ capture, packetRows: [
    { packetNumber: 1, observedNs: '1000001', tuple },
    { packetNumber: 2, observedNs: '2000000', tuple: { ...tuple, sourcePort: 12000, destinationPort: 9030 } },
  ] });
  assert.deepEqual(seed.scope, { runRef: 'demo', leaseRef: 'lease' });
  assert.deepEqual(seed.flows.map(f => [f.sourcePort, f.destinationPort, f.startMs, f.endMs]),
    [[9030, 12000, 1, 2], [12000, 9030, 2, 2]]);
  assert.equal(seed.flows[0].startNs, '1000001');
  assert.equal(seed.flows[0].natObserved, null);
  assert.ok(offline('correlate', seed).every(row => row.status === 'UNKNOWN_PROCESS'));
  assert.throws(() => offline('correlate', { ...seed, events: Array(4097).fill({}) }), { code: 'OFFLINE_INPUT' });
});
