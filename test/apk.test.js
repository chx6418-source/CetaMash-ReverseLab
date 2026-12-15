// SPDX-License-Identifier: AGPL-3.0-only
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, realpath, link, writeFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { analyzeApk, configFromEnv, doctor } from '../src/index.js';
import { sampleName } from '../src/apk/analysis.js';
import { parseClasses, parseManifest } from '../src/apk/parse.js';
import { signatureStatus } from '../src/apk/signature.js';

test('optional signing provider exposes public integrity facts only and cannot assert trust', async () => {
  const signed = await signatureStatus('demo.apk', 'provider', () => file => {
    assert.equal(file, 'demo.apk');
    return { integrity: 'VALID', signerSha256: ['f'.repeat(64)], aligned: true, trust: 'TRUSTED',
      evidence: { stdout: 'private', stderr: 'private' } };
  });
  assert.deepEqual(signed, { status: 'COMPLETE', integrity: 'VALID', trust: 'NOT_ASSESSED',
    signerSha256: ['f'.repeat(64)], aligned: true });
  assert.equal((await signatureStatus('demo.apk', 'provider', () => () =>
    ({ integrity: 'VALID', signerSha256: [] }))).status, 'FAILED');
  const unavailable = await signatureStatus('demo.apk', 'provider', () => { throw Error('private'); });
  assert.deepEqual(unavailable, { status: 'FAILED', reason: 'VERIFIER_UNAVAILABLE' });
});

const header = Buffer.from([80, 75, 3, 4, 0]);
const manifestText = [
  'E: manifest (line=1)',
  '  A: package="org.example.local"',
  '  E: uses-permission',
  '    A: android:name(0x01010003)="android.permission.INTERNET"',
  '  E: activity',
  '    A: android:name="com.google.android.gms.ads.Example"',
].join('\n');
const dexText = 'CLASSES\t1\t4\t0\nMATCH\tcom.google.android.gms.ads.\t1\tcom.google.android.gms.ads.Example\n';

async function fixture(t) {
  const dir = await realpath(await mkdtemp(path.join(os.tmpdir(), 'reverselab-apk-')));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const input = { apk: '示例 (1).apk' };
  const file = path.join(dir, input.apk);
  const jar = path.join(dir, 'stub.jar');
  await writeFile(file, header);
  await writeFile(jar, '');
  return { config: { samples: dir, java: process.execPath, aapt2: process.execPath, jadx: jar }, input, file };
}

test('accept only an APK basename and no per-request tool path', () => {
  assert.equal(sampleName({ apk: '示例 1.apk' }), '示例 1.apk');
  assert.equal(sampleName({ apk: 'sample-with-dex.apk' }), 'sample-with-dex.apk');
  for (const apk of ['demo', '.local.apk', 'NUL.apk', 'x.apk:stream', 'a/b.apk', '..\\x.apk', '-opt.apk', 'file.zip', null]) {
    assert.throws(() => sampleName({ apk }), undefined, 'Unexpectedly accepted ' + JSON.stringify(apk));
  }
  assert.throws(() => sampleName({ apk: 'ok.apk', java: 'unexpected' }));
});

test('no implicit paths or secret values in diagnostics', async () => {
  const report = await doctor(configFromEnv({ REVERSELAB_AAPT2: 'relative/aapt2' }));
  assert.deepEqual(report, {
    configured: false, checks: { samples: 'UNSET', aapt2: 'INVALID', java: 'UNSET', jadx: 'UNSET' },
  });
});

test('manifest and DEX matches preserve the evidence source', () => {
  const parsed = parseManifest(manifestText);
  assert.equal(parsed.packageName, 'org.example.local');
  assert.deepEqual(parsed.relatedPermissions, ['android.permission.INTERNET']);
  assert.equal(parsed.adComponents[0].family, 'Google Mobile Ads');
  assert.equal(parsed.componentCount, 1);
  assert.equal(parseClasses(dexText).matches[0].classCount, 1);
  assert.equal(parseClasses('CLASSES\t0\t0\t0\n').matches.length, 0);
  assert.throws(() => parseManifest('no manifest'));
  assert.throws(() => parseClasses('no index'));
  assert.throws(() => parseClasses(dexText.replace('1\tcom.', '6\tcom.')));
});

test('component truncation is explicit', () => {
  const parsed = parseManifest(manifestText + '\n' + 'E: service\n A: android:name="com.qq.e.ads.Example"\n'.repeat(24));
  assert.equal(parsed.componentCount, 25);
  assert.equal(parsed.adComponents.length, 24);
  assert.equal(parsed.truncated, true);
});

test('manifest counts include ordinary components and exclude advertising metadata', () => {
  const xml = manifestText.replace('com.google.android.gms.ads.Example', '.MainActivity') + [
    '', '  E: activity-alias', '    A: android:name=".Alias"',
    '  E: service', '    A: android:name="com.qq.e.ads.Test"',
    '  E: meta-data', '    A: android:name="com.google.android.gms.ads.APPLICATION_ID"',
  ].join('\n');
  const result = parseManifest(xml);
  assert.equal(result.componentCount, 3);
  assert.deepEqual(result.componentCounts, { activity: 1, 'activity-alias': 1, service: 1, receiver: 0, provider: 0 });
  assert.equal(result.adComponentCount, 1);
  assert.deepEqual(result.adComponents.map(row => row.type), ['service']);
  assert.equal(result.adMetadataCount, 1);
  assert.equal(result.adMetadata[0].name, 'com.google.android.gms.ads.APPLICATION_ID');
});

test('a class prefix is a low-confidence static clue and a configured broken verifier is reported', async t => {
  const { config, input } = await fixture(t);
  const broken = { ...config, signing: path.join(config.samples, 'missing-provider') };
  const check = await doctor(broken);
  assert.equal(check.configured, false);
  assert.equal(check.checks.signing, 'UNAVAILABLE');
  const report = await analyzeApk(input, broken, async (_, args) =>
    ({ stdout: args[0] === 'dump' ? manifestText.replace('com.google.android.gms.ads.Example', '.MainActivity') : dexText }));
  assert.equal(report.aapt2.componentCount, 1);
  assert.equal(report.aapt2.adComponentCount, 0);
  assert.equal(report.status, 'PARTIAL');
  assert.equal(report.signature.reason, 'VERIFIER_UNAVAILABLE');
  assert.equal(report.findings[0].confidence, 'LOW');
  assert.deepEqual(report.findings[0].sources, ['DEX_PREFIX']);
  assert.equal(report.behavior, 'NOT_ASSESSED');
  assert.match(report.ruleVersion, /^\d+\.\d+\.\d+$/);
});

test('two successful parsers report a digest and no machine path', async t => {
  const { config, input } = await fixture(t);
  const calls = [];
  const report = await analyzeApk(input, config, async (executable, args, opts) => {
    calls.push(args[0]);
    assert.equal(opts.shell, false);
    assert.ok(opts.timeout > 0 && opts.maxBuffer > 0);
    assert.equal(opts.env.JAVA_TOOL_OPTIONS, undefined);
    return { stdout: args[0] === 'dump' ? manifestText : dexText };
  });
  assert.deepEqual(calls, ['dump', '-Xms16m']);
  assert.equal(report.status, 'COMPLETE');
  assert.match(report.sample.sha256, /^[a-f0-9]{64}$/);
  assert.equal(JSON.stringify(report).includes(JSON.stringify(config.samples).slice(1, -1)), false);
});

test('failures, partial results and missing tools stay distinguishable', async t => {
  const { config, input } = await fixture(t);
  const partial = await analyzeApk(input, { ...config, jadx: null }, async () => ({ stdout: manifestText }));
  assert.equal(partial.status, 'PARTIAL');
  assert.equal(partial.jadx.reason, 'TOOL_UNAVAILABLE');
  const failed = await analyzeApk(input, config, async () => { throw new Error('private-error-detail'); });
  assert.equal(failed.status, 'FAILED');
  assert.doesNotMatch(JSON.stringify(failed), /private-error-detail/);
  const errors = await analyzeApk(input, config, async (_, args) =>
    ({ stdout: args[0] === 'dump' ? manifestText : 'CLASSES\t1\t0\t2\n' }));
  assert.equal(errors.status, 'PARTIAL');
  assert.equal(errors.jadx.errors, 2);
});

test('hard links and invalid ZIP headers are refused before tool dispatch', async t => {
  const { config, input, file } = await fixture(t);
  let calls = 0;
  const run = async () => { calls++; };
  await writeFile(file, 'plain text');
  await assert.rejects(analyzeApk(input, config, run));
  await writeFile(file, header);
  await link(file, path.join(config.samples, 'second.apk'));
  await assert.rejects(analyzeApk(input, config, run));
  assert.equal(calls, 0);
});

test('a changed file invalidates otherwise successful parser output', async t => {
  const { config, input, file } = await fixture(t);
  await assert.rejects(analyzeApk(input, config, async (_, args) => {
    await writeFile(file, Buffer.from([80, 75, 3, 4, 1]));
    return { stdout: args[0] === 'dump' ? manifestText : dexText };
  }), /变化/);
});
