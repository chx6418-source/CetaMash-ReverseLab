#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
import { analyzeApk } from '../src/apk/analysis.js';
import { doctor } from '../src/apk/config.js';
import { serve, publicError } from '../src/mcp.js';
import { prepareStaticPlugin } from '../src/reverselab/plugin-package.js';
import { analyzeApplication, standaloneConfig, verifyRun, history, readTranscript } from '../src/standalone/analysis.js';
import { offlineFile } from '../src/standalone/offline.js';
import { diagnoseAndroid } from '../src/standalone/android.js';
import { exportRun, verifyExportBundle } from '../src/reverselab/threat-profile/export.js';
import { loadEngineAssets } from '../src/reverselab/engine-assets.js';

const usage = [
  'ReverseLab · 代号 棱镜 (Prism)',
  '  node bin/reverselab.mjs doctor',
  '  node bin/reverselab.mjs doctor-rea',
  '  node bin/reverselab.mjs doctor-android',
  '  node bin/reverselab.mjs analyze <app>',
  '  node bin/reverselab.mjs verify <run-id>',
  '  node bin/reverselab.mjs history [limit] [offset] [--verify]',
  '  node bin/reverselab.mjs transcript <run-id>',
  '  node bin/reverselab.mjs export <run-id> <new-directory>',
  '  node bin/reverselab.mjs verify-export <directory> [manifest-sha256]',
  '  node bin/reverselab.mjs offline events|popup|alternatives|network|correlate|profile <input.json> [new-profile-directory]',
  '  node bin/reverselab.mjs mcp',
  '  node bin/reverselab.mjs mcp-rea',
  '  node bin/reverselab.mjs mcp-android',
  '  node bin/reverselab.mjs apk <file.apk>',
  '  node bin/reverselab.mjs prepare <ws-id> <workspace-root> <new-package-directory>',
].join('\n');

const [command, ...args] = process.argv.slice(2);
const shutdown = new AbortController();
function stop() {
  shutdown.abort();
  if (command === 'mcp-rea') process.stdin.push(null);
  process.exitCode = 130;
}
if (command === 'mcp-rea' || command === 'analyze') {
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
}
try {
  if (['mcp', 'mcp-rea', 'mcp-android'].includes(command) && !args.length) {
    await serve(process.stdin, process.stdout, command, { signal: shutdown.signal });
  } else if (command === 'doctor-android' && !args.length) {
    const report = diagnoseAndroid();
    console.log(JSON.stringify(report, null, 2));
    if (report.status === 'BLOCKED_ENV') process.exitCode = 2;
  } else if (command === 'doctor-rea' && !args.length) {
    const { version, assetDigest, nodeVersion } = await loadEngineAssets(standaloneConfig().engine);
    console.log(JSON.stringify({ status: 'ENGINE_READY', version, nodeVersion, assetDigest }));
  } else if (command === 'analyze' && args.length === 1) {
    console.log(JSON.stringify(await analyzeApplication({ app: args[0] }, undefined, { signal: shutdown.signal }), null, 2));
  } else if (command === 'verify' && args.length === 1) {
    console.log(JSON.stringify(verifyRun(args[0], process.env.REVERSELAB_WORKSPACE), null, 2));
  } else if (command === 'history') {
    const verify = args.at(-1) === '--verify';
    if (verify) args.pop();
    if (args.length > 2 || args.some(value => !/^\d+$/.test(value))) throw Object.assign(new Error(), { code: 'HISTORY_PAGE' });
    const [limit, offset] = args.map(Number);
    console.log(JSON.stringify(history(process.env.REVERSELAB_WORKSPACE, { limit, offset, verify }), null, 2));
  } else if (command === 'transcript' && args.length === 1) {
    process.stdout.write(readTranscript(args[0], process.env.REVERSELAB_WORKSPACE));
  } else if (command === 'export' && args.length === 2) {
    console.log(JSON.stringify(exportRun(args[0], process.env.REVERSELAB_WORKSPACE, args[1]), null, 2));
  } else if (command === 'verify-export' && [1, 2].includes(args.length)) {
    console.log(JSON.stringify(verifyExportBundle(...args), null, 2));
  } else if (command === 'offline' && [2, 3].includes(args.length)) {
    console.log(JSON.stringify(offlineFile(...args), null, 2));
  } else if (command === 'doctor' && !args.length) {
    const report = await doctor();
    console.log(JSON.stringify(report, null, 2));
    if (!report.configured) process.exitCode = 1;
  } else if (command === 'apk' && args.length === 1) {
    const report = await analyzeApk({ apk: args[0] });
    console.log(JSON.stringify(report, null, 2));
    if (report.status !== 'COMPLETE') process.exitCode = report.status === 'PARTIAL' ? 2 : 1;
  } else if (command === 'prepare' && args.length === 3) {
    console.log(JSON.stringify(await prepareStaticPlugin(...args), null, 2));
  } else {
    console.log(usage);
    if (command && command !== '--help' && command !== '-h') process.exitCode = 1;
  }
} catch (error) {
  const failure = !['apk', 'doctor', 'mcp'].includes(command) ?
    { status: 'FAILED', reason: error.code || 'LOCAL_OPERATION_FAILED' } : publicError(error);
  console.error(JSON.stringify(failure));
  process.exitCode = shutdown.signal.aborted ? 130 : 1;
}
