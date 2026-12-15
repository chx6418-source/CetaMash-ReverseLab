// SPDX-License-Identifier: AGPL-3.0-only
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { lstat, open, realpath } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { configFromEnv, checkTools, InputError, samePath } from './config.js';
import { parseClasses, parseManifest, prefixes, ruleVersion, staticFindings } from './parse.js';
import { signatureStatus } from './signature.js';

const exec = promisify(execFile);
const scanner = fileURLToPath(new URL('AdClassScan.java', import.meta.url));
const limit = 256 * 1024 * 1024;

export function sampleName(input) {
  const name = input?.apk;
  if (typeof name !== 'string' || Object.keys(input).length !== 1 || name.length > 150 ||
      !/^[\p{L}\p{N}_][\p{L}\p{N}_. ()-]*\.apk$/iu.test(name) ||
      /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])\s*\./i.test(name)) {
    throw new InputError('仅接受样本目录中的单个 APK 文件名。');
  }
  return name;
}

async function inspect(file) {
  const invalid = () => new InputError('样本须是目录内独立的普通 APK 文件，大小不超过 256 MiB。');
  const stat = await lstat(file).catch(() => null);
  if (!stat?.isFile() || stat.nlink !== 1 || stat.size < 4 || stat.size > limit ||
      !samePath(await realpath(file), file)) throw invalid();
  const handle = await open(file, 'r');
  try {
    const current = await handle.stat();
    if (current.dev !== stat.dev || current.ino !== stat.ino || current.size !== stat.size ||
        current.nlink !== 1 || !current.isFile()) throw invalid();
    const hash = createHash('sha256');
    const buffer = Buffer.alloc(64 * 1024);
    let offset = 0;
    while (offset < stat.size) {
      const { bytesRead } = await handle.read(buffer, 0, Math.min(buffer.length, stat.size - offset), offset);
      if (!bytesRead || (offset === 0 && (bytesRead < 4 || buffer.readUInt32LE() !== 0x04034b50))) throw invalid();
      hash.update(buffer.subarray(0, bytesRead));
      offset += bytesRead;
    }
    if ((await handle.stat()).size !== stat.size) throw invalid();
    return { bytes: offset, sha256: hash.digest('hex'), dev: stat.dev, ino: stat.ino };
  } finally {
    await handle.close();
  }
}

function toolEnvironment() {
  const allowed = /^(?:SystemRoot|WinDir|TEMP|TMP|TMPDIR|HOME|USERPROFILE|LANG|LC_ALL|SystemDrive)$/i;
  return Object.fromEntries(Object.entries(process.env).filter(([key]) => allowed.test(key)));
}

async function runStage(ready, command, args, timeout, maxBuffer, parse, run) {
  if (!ready) return { status: 'FAILED', reason: 'TOOL_UNAVAILABLE' };
  try {
    const { stdout } = await run(command, args, {
      windowsHide: true, shell: false, cwd: path.dirname(scanner), encoding: 'utf8',
      timeout, maxBuffer, env: toolEnvironment(),
    });
    const result = parse(stdout);
    return { status: result.errors || result.truncated ? 'PARTIAL' : 'COMPLETE', ...result };
  } catch (error) {
    const reason = error.killed ? 'TIMEOUT' : error.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER' ? 'OUTPUT_LIMIT' : 'ANALYSIS_FAILED';
    return { status: 'FAILED', reason };
  }
}

// Config and the test runner are process-level dependencies. MCP input can supply only a filename.
export async function analyzeApk(input, config = configFromEnv(), run = exec) {
  const name = sampleName(input);
  const checks = await checkTools(config);
  if (checks.samples !== 'FOUND') throw new InputError('请先配置可读取的 REVERSELAB_SAMPLES 绝对目录。');
  const file = path.resolve(config.samples, name);
  const before = await inspect(file);
  const aapt2 = await runStage(checks.aapt2 === 'FOUND', config.aapt2,
    ['dump', 'xmltree', file, '--file', 'AndroidManifest.xml'], 15000, 2 * 1024 * 1024, parseManifest, run);
  const jadx = await runStage(checks.java === 'FOUND' && checks.jadx === 'FOUND', config.java,
    ['-Xms16m', '-Xmx512m', '-XX:ActiveProcessorCount=2', '-Dfile.encoding=UTF-8',
      '-cp', config.jadx, scanner, file, ...prefixes], 75000, 128 * 1024, parseClasses, run);
  const signature = config.signing ? await signatureStatus(file, config.signing) : null;
  const after = await inspect(file);
  if (Object.keys(before).some(key => before[key] !== after[key])) {
    throw new InputError('分析期间 APK 已变化，结果已丢弃。');
  }
  const states = [aapt2.status, jadx.status];
  const status = states.every(s => s === 'FAILED') ? 'FAILED' :
    states.every(s => s === 'COMPLETE') && signature?.status !== 'FAILED' ? 'COMPLETE' : 'PARTIAL';
  return {
    status, sample: { name, bytes: before.bytes, sha256: before.sha256 }, aapt2, jadx,
    ...(signature ? { signature } : {}),
    ruleVersion, findings: staticFindings(aapt2, jadx), behavior: 'NOT_ASSESSED',
    interpretation: '置信度只描述 SDK 命名线索。单一前缀可能来自空类或未启用的依赖。混淆或动态加载会影响覆盖，广告行为未经验证。',
  };
}
