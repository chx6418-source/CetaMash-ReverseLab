// SPDX-License-Identifier: AGPL-3.0-only
import { analyzeApk } from './apk/analysis.js';
import { InputError } from './apk/config.js';
import metadata from '../package.json' with { type: 'json' };
import { listTools, callTool } from './standalone/profiles.js';

const tool = {
  name: 'analyze_apk_ads',
  title: 'APK 广告静态分析（只读）',
  description: '检查本地 APK 的广告 SDK 包名前缀、清单组件和相关权限。若配置验签插件，还会返回验签结果。只接受样本目录内的文件名，不安装 APK。',
  inputSchema: {
    type: 'object',
    properties: { apk: { type: 'string', minLength: 5, maxLength: 150, description: '样本目录中的 APK 文件名' } },
    required: ['apk'], additionalProperties: false,
  },
  annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
};
const protocols = ['2024-11-05', '2025-03-26', '2025-06-18'];
const error = (id, code, message) => ({ jsonrpc: '2.0', id, error: { code, message } });
const result = (id, value) => ({ jsonrpc: '2.0', id, result: value });

export function publicError(failure) {
  return { status: 'FAILED', reason: failure instanceof InputError ? failure.message : '本地分析失败，请检查样本和工具配置。' };
}

export async function respond(line, analyze = analyzeApk, profile = 'mcp') {
  let frame;
  try {
    frame = JSON.parse(line);
  } catch {
    return error(null, -32700, 'Invalid JSON');
  }
  return dispatch(frame, analyze, profile);
}

async function dispatch(frame, analyze, profile, signal) {
  if (!frame || frame.jsonrpc !== '2.0' || typeof frame.method !== 'string') {
    return error(null, -32600, 'Invalid request');
  }
  if (!Object.hasOwn(frame, 'id')) return;
  const { id, method, params } = frame;
  if (typeof id !== 'string' && !Number.isSafeInteger(id)) return error(null, -32600, 'Invalid request id');
  switch (method) {
    case 'initialize': {
      const version = params?.protocolVersion;
      return result(id, {
        protocolVersion: protocols.includes(version) ? version : protocols.at(-1),
        capabilities: { tools: {} }, serverInfo: { name: 'reverselab', version: metadata.version },
      });
    }
    case 'ping': return result(id, {});
    case 'tools/list': return result(id, { tools: listTools(profile, tool) });
    case 'tools/call': {
      if (!listTools(profile, tool).some(t => t.name === params?.name)) return error(id, -32602, 'Unknown tool');
      try {
        const args = Object.hasOwn(params, 'arguments') ? params.arguments : {};
        return result(id, await callTool(profile, params.name, args, analyze, publicError, signal));
      } catch {
        return result(id, { content: [{ type: 'text', text: '{"status":"FAILED","reason":"RECEIPT_ERROR"}' }], isError: true });
      }
    }
    default: return error(id, -32601, 'Method not found');
  }
}

// Bound incomplete frames too. Discard an oversized line up to the next newline.
export async function serve(input = process.stdin, output = process.stdout, profile = 'mcp', { signal } = {}) {
  const buffer = Buffer.alloc(64 * 1024);
  let length = 0;
  let overflow = false;
  let active, outputError;
  const write = async response => {
    if (!response) return;
    await new Promise((resolve, reject) => output.write(JSON.stringify(response) + '\n',
      err => err ? reject(err) : resolve()));
  };
  const flush = async () => {
    if (outputError) throw outputError;
    const oversized = overflow;
    const line = buffer.toString('utf8', 0, length);
    length = 0;
    overflow = false;
    if (oversized) return write(error(null, -32600, 'Request too large'));
    if (!line) return;
    let frame;
    try { frame = JSON.parse(line); }
    catch { return write(error(null, -32700, 'Invalid JSON')); }
    // Read cancellation and ping while one REA operation is active. Do not queue arbitrary work.
    if (profile === 'mcp-rea' && frame?.jsonrpc === '2.0') {
      if (!Object.hasOwn(frame, 'id') && frame.method === 'notifications/cancelled') {
        if (active && frame.params?.requestId === active.id) active.controller.abort();
        return;
      }
      if (frame.method === 'tools/call' && frame.params?.name === 'analyze_javascript_application' &&
          (typeof frame.id === 'string' || Number.isSafeInteger(frame.id))) {
        if (active) return write(error(frame.id, -32000, 'REA worker busy'));
        const controller = new AbortController();
        const combined = signal ? AbortSignal.any([signal, controller.signal]) : controller.signal;
        active = { id: frame.id, controller };
        active.done = dispatch(frame, analyzeApk, profile, combined)
          .then(reply => { if (!controller.signal.aborted) return write(reply); })
          .catch(error => { outputError = error; })
          .finally(() => { active = null; });
        return;
      }
    }
    return write(await dispatch(frame, analyzeApk, profile));
  };
  try {
    for await (const chunk of input) {
      const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      let start = 0;
      while (start < bytes.length) {
        const newline = bytes.indexOf(10, start);
        const end = newline === -1 ? bytes.length : newline;
        if (length + end - start > buffer.length) overflow = true;
        if (!overflow) length += bytes.copy(buffer, length, start, end);
        if (newline === -1) break;
        await flush();
        start = newline + 1;
      }
    }
    if (length || overflow) await flush();
  } catch (error) {
    active?.controller.abort();
    throw error;
  } finally {
    await active?.done;
  }
  if (outputError) throw outputError;
}
