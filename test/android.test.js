// SPDX-License-Identifier: AGPL-3.0-only
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { android, checkGuest, guestPolicy, ensureAdb, openAgentOS } from '../src/standalone/android.js';

const id = 'demo-android';
const env = { REVERSELAB_ANDROID_ID: id };
const avd = path.resolve('lab', 'android', 'device.avd');
const guest = { id, kind: 'emulator', backend: 'android', avdName: 'agentos-' + id, avdPath: avd,
  avdHome: path.resolve('lab', 'android', 'avd'), storageDir: path.resolve('lab') };

test('the pinned Android device must match the full AgentOS storage and name binding', () => {
  assert.equal(checkGuest(guest, id, avd), guest);
  for (const field of Object.keys(guest)) {
    assert.throws(() => checkGuest({ ...guest, [field]: 'other' }, id, avd), { code: 'GUEST_MISMATCH' });
  }
  const policy = guestPolicy(id);
  assert.equal(policy.allowRoot, false);
  assert.equal(policy.allowsEnv('other'), false);
  policy.check('agentos_env_start', { id, waitMs: 180000 });
  policy.check('agentos_device_screenshot', { id });
  for (const [name, args] of [['agentos_env_start',{ id }], ['agentos_device_screenshot',{ id:'other' }],
    ['agentos_env_stop',{ id }], ['agentos_exec',{ id }], ['agentos_device_screenshot',{ id, extra: true }]]) {
    assert.throws(() => policy.check(name, args), { code: 'GUEST_OPERATION_DENIED' });
  }
});

test('no caller-selected device, parameters, or operations reach AgentOS', async () => {
  for (const access of [undefined, 'managed', 'other']) {
    await assert.rejects(openAgentOS({ REVERSELAB_ANDROID_ACCESS: access }), { code: 'MANAGED_CONTROL_REQUIRED' });
  }
  assert.throws(() => checkGuest({ ...guest, managedOwner: {} }, id, avd), { code: 'MANAGED_CONTROL_REQUIRED' });
  for (const args of [null, [], 1, { id }, { waitMs: 1 }]) {
    await assert.rejects(android('start', args, env, () => assert.fail()), { code: 'EMPTY_ARGUMENTS_REQUIRED' });
  }
  await assert.rejects(android('stop', {}, env, () => assert.fail()), { code: 'EMPTY_ARGUMENTS_REQUIRED' });
  for (const ready of [true, false]) {
    const { report } = await android('start', {}, env, () => (name, args) => {
      assert.equal(name, 'agentos_env_start');
      assert.deepEqual(args, { id, waitMs: 180000 });
      return { result: { status: 'running', adbReady: ready }, env: { storageDir: 'private' } };
    });
    assert.equal(report.status, ready ? 'READY' : 'NOT_READY');
    assert.doesNotMatch(JSON.stringify(report), /private/);
  }
});

test('the screenshot response is a bounded PNG for the selected guest', async () => {
  const data = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+ip1sAAAAASUVORK5CYII=';
  const frame = { data, mimeType: 'image/png', bytes: Buffer.from(data, 'base64').length };
  const { report, png } = await android('screenshot', {}, env, () => (name, args) => {
    assert.equal(name, 'agentos_device_screenshot');
    assert.deepEqual(args, { id });
    return frame;
  });
  assert.equal(png.toString('base64'), data);
  assert.equal(report.width, 1);
  assert.equal(report.height, 1);
  for (const edit of [{ bytes: 7 }, { data: '' }, { data: data.slice(0, -4) }, { data: data.replace('mP8', 'mA8') }, { mimeType: 'image/jpeg' }]) {
    await assert.rejects(android('screenshot', {}, env, () => () => ({ ...frame, ...edit })), { code: 'INVALID_PNG' });
  }
});

test('ADB readiness reuses an existing listener and isolates server configuration on a cold start', async t => {
  await ensureAdb({}, () => true, () => assert.fail());
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'rl-adb-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const exe = path.join(root, 'platform-tools', process.platform === 'win32' ? 'adb.exe' : 'adb');
  fs.mkdirSync(path.dirname(exe));
  fs.writeFileSync(exe, '');
  let running = false;
  const input = { ANDROID_HOME: root, ADB_SERVER_SOCKET: 'ignored', ANDROID_SERIAL: 'ignored' };
  await ensureAdb(input, () => running, (file, args, options) => {
    assert.equal(file, exe);
    assert.deepEqual(args, ['start-server']);
    assert.equal(options.shell, false);
    assert.deepEqual(options.env, {});
    running = true;
  });
  await assert.rejects(ensureAdb(input, () => false, () => {}), { code: 'ADB_SERVER_UNAVAILABLE' });
});
