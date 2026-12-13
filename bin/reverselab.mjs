#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
import { analyzeApk } from '../src/apk/analysis.js';
import { doctor } from '../src/apk/config.js';
import { serve, publicError } from '../src/mcp.js';
import { prepareStaticPlugin } from '../src/reverselab/plugin-package.js';

const usage = [
  'ReverseLab · 代号 棱镜 (Prism)',
  '  node bin/reverselab.mjs doctor',
  '  node bin/reverselab.mjs mcp',
  '  node bin/reverselab.mjs apk <file.apk>',
  '  node bin/reverselab.mjs prepare <ws-id> <workspace-root> <new-package-directory>',
].join('\n');

const [command, ...args] = process.argv.slice(2);
try {
  if (command === 'mcp' && !args.length) {
    await serve();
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
  const failure = command === 'prepare' ? { status: 'FAILED', reason: error.code || error.message } : publicError(error);
  console.error(JSON.stringify(failure));
  process.exitCode = 1;
}
