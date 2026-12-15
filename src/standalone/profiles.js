// SPDX-License-Identifier: AGPL-3.0-only
import fs from 'node:fs';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { samePath } from '../apk/config.js';
import { analyzeApplication, verifyRun } from './analysis.js';
import { android } from './android.js';

function tool(name, description, properties = {}, readOnlyHint = true) {
  return {
    name, description,
    inputSchema: { type: 'object', properties, required: Object.keys(properties), additionalProperties: false },
    annotations: { readOnlyHint, destructiveHint: false, openWorldHint: false },
  };
}

const profiles = {
  'mcp-rea': [
    tool('analyze_javascript_application', '使用本地 REA 只读分析已授权的 JavaScript 应用，返回证据摘要。仅填写应用文件夹名。', {
      app: { type: 'string', pattern: '^[a-zA-Z0-9][a-zA-Z0-9_-]{0,79}$' },
    }),
    tool('verify_run', '核对本地 ReverseLab 运行状态、证据编号和证据包 SHA-256。', {
      runId: { type: 'string', format: 'uuid' },
    }),
  ],
  'mcp-android': [
    tool('start', '仅启动已绑定的 AgentOS Android 模拟器并等待 ADB 就绪，无参数。', {}, false),
    tool('screenshot', '仅截取已绑定的 AgentOS Android 模拟器当前画面，保存为本地 PNG，无参数。'),
  ],
};

export function listTools(profile, apkTool) {
  if (profile === 'mcp') return [apkTool];
  if (!Object.hasOwn(profiles, profile)) throw new TypeError('Unknown profile');
  return profiles[profile];
}

function receiptDirectory(profile) {
  const dir = process.env.REVERSELAB_RECEIPTS;
  if (!dir && profile !== 'mcp-android') return;
  if (!dir || !path.isAbsolute(dir) || !fs.statSync(dir).isDirectory() ||
      !samePath(path.resolve(dir), fs.realpathSync.native(dir))) throw new Error('Invalid receipts directory');
  return path.resolve(dir);
}

async function invoke(name, args, analyze, signal) {
  switch (name) {
    case 'analyze_apk_ads': return { report: await analyze(args) };
    case 'analyze_javascript_application': return { report: await analyzeApplication(args, undefined, { signal }) };
    case 'verify_run': {
      if (!args || typeof args.runId !== 'string' || Object.keys(args).length !== 1) throw new Error('Invalid run');
      return { report: verifyRun(args.runId, process.env.REVERSELAB_WORKSPACE) };
    }
    case 'start': case 'screenshot': return android(name, args, process.env);
    default: throw new Error('Unknown operation');
  }
}

export async function callTool(profile, name, args, analyze, publicError, signal) {
  const dir = receiptDirectory(profile);
  const id = randomUUID();
  const options = { flag: 'wx', mode: 0o600, flush: true };
  const started = new Date().toISOString();
  let report, png;
  try {
    ({ report, png } = await invoke(name, args, analyze, signal));
    if (png) {
      report.image = id + '.png';
      fs.writeFileSync(path.join(dir, report.image), png, options);
    }
  } catch (error) {
    const status = profile === 'mcp-android' && error.code === 'MANAGED_CONTROL_REQUIRED' ? 'BLOCKED_ENV' :
      error.code === 'REVERSELAB_CANCELLED' ? 'CANCELLED' : error.code === 'REVERSELAB_TIMEOUT' ? 'TIMED_OUT' : 'FAILED';
    report = profile === 'mcp' ? publicError(error) :
      { status, reason: /^[A-Z][A-Z0-9_]{1,70}$/.test(error.code ?? '') ? error.code : 'LOCAL_OPERATION_FAILED' };
    png = undefined;
  }
  if (dir) {
    report.receiptId = id;
    const record = { version: 1, profile, name, started, finished: new Date().toISOString(),
      pid: process.pid, parentPid: process.ppid, report };
    fs.writeFileSync(path.join(dir, id + '.json'), JSON.stringify(record, null, 2), options);
  }
  const content = [{ type: 'text', text: JSON.stringify(report) }];
  if (png && process.env.REVERSELAB_RETURN_IMAGE === '1') {
    content.push({ type: 'image', mimeType: 'image/png', data: png.toString('base64') });
  }
  return { content, isError: ['FAILED', 'NOT_READY', 'BLOCKED_ENV', 'CANCELLED', 'TIMED_OUT'].includes(report.status) };
}
