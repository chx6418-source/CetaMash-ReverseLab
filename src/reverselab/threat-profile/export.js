// SPDX-License-Identifier: GPL-3.0-only
// Adapted from ReverseLab's evidence export. Uses fixed local filenames only.
import fs from 'node:fs';
import path from 'node:path';
import { sha256, reverseLabError } from '../engine-assets.js';
import { validateThreatProfile } from './profile.js';
import { directory, readData, readRun } from '../../standalone/analysis.js';

const invalid = () => { throw reverseLabError('EXPORT_MISMATCH', 'Check the local evidence manifest and its members.'); };
const json = value => JSON.stringify(value, null, 2) + '\n';
const header = '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">' +
  '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">' +
  '<meta name="viewport" content="width=device-width,initial-scale=1"><title>ReverseLab · 本地证据报告</title>' +
  '<style>body{max-width:54rem;margin:auto;padding:2rem;color:#20343a;font:16px/1.7 system-ui;overflow-wrap:anywhere}' +
  'h1,h2{line-height:1.3}h2{font-size:1.15rem;margin-top:2rem;color:#116058}th,td{padding:.5rem;text-align:left;' +
  'border-bottom:1px solid #aac9c2}table{border-collapse:collapse;width:100%}code{font-size:.9rem}' +
  'aside{background:#eef5f3;padding:1rem}small{color:#45615d}</style></head><body><small>ReverseLab · 棱镜</small>';
const escapeHtml = value => String(value ?? '').replace(/[&<>"']/g, ch =>
  ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch]);
const row = values => '<tr>' + values.map(value => '<td>' + escapeHtml(value) + '</td>').join('') + '</tr>';
function csvCell(value) {
  const text = String(value ?? '');
  const safe = /^(?:\s*[=+\-@]|[\t\n\r])/.test(text) ? "'" + text : text;
  return /[",\n\r]/.test(safe) ? '"' + safe.replaceAll('"', '""') + '"' : safe;
}

export function renderIocsCsv(profile) {
  const rows = profile.network.iocs.map(ioc =>
    [ioc.type, ioc.value, ioc.role, ioc.provenance, ioc.sourceRefs.join(' ')].map(csvCell).join(','));
  return ['type,value,role,provenance,sourceRefs', ...rows].join('\n') + '\n';
}

export function renderReportHtml(profile) {
  validateThreatProfile(profile);
  const iocs = profile.network.iocs.map(ioc => row([ioc.type, ioc.value, ioc.role, ioc.provenance]));
  const events = profile.timeline.map(event => row([event.at ?? '时间未知', event.source, event.summary, event.provenance]));
  return header + '<h1>离线证据报告</h1><p>运行 <code>' + escapeHtml(profile.run.runId) + '</code></p>' +
    '<p>样本 SHA-256 <code>' + escapeHtml(profile.sample.sha256) + '</code></p>' +
    '<h2>网络指标</h2>' + (iocs.length ? '<table><tr><th>类型</th><th>值</th><th>角色</th><th>来源</th></tr>' + iocs.join('') + '</table>' : '<p>无已记录的网络指标。</p>') +
    '<h2>时间线</h2>' + (events.length ? '<table><tr><th>时间</th><th>来源</th><th>内容</th><th>依据</th></tr>' + events.join('') + '</table>' : '<p>没有可排序的事件。</p>') +
    '<h2>证据限制</h2><aside>' + profile.limitations.map(escapeHtml).join('<br>') + '</aside></body></html>\n';
}

function staticPage(report) {
  const titles = { parsed_javascript_files: '已解析 JavaScript 文件', relevant_files: '相关文件',
    parse_failures: '解析失败', skipped_javascript_files: '跳过的 JavaScript 文件', text_bytes_read: '读取文本字节数' };
  return header + '<h1>JavaScript 静态分析</h1><p>REA ' + escapeHtml(report.engineVersion) +
    ' · ' + escapeHtml(report.status) + '</p><p>运行 <code>' + escapeHtml(report.runId) + '</code></p>' +
    (report.app ? '<p>应用 ' + escapeHtml(report.app) + ' · ' + escapeHtml(report.startedAt) + ' 至 ' + escapeHtml(report.endedAt) +
      '</p><p>源目录摘要 <code>' + escapeHtml(report.sourceDigest) + '</code></p>' : '') + '<table>' +
    Object.entries(titles).map(([key, title]) => row([title, report.summary[key] ?? '未知'])).join('') +
    '</table><h2>证据编号</h2><ol>' + report.evidenceIds.map(id => '<li><code>' + escapeHtml(id) + '</code></li>').join('') +
    '</ol><h2>原始证据包 SHA-256</h2><code>' + escapeHtml(report.bundleSha256) +
    '</code><h2>范围</h2><aside>分析只读取目录中的文件，没有执行应用。原始证据包可能包含本机路径和源码，请在本地保存。</aside></body></html>\n';
}

const members = {
  static: ['report.json', 'report.html', 'evidence-bundle.json'],
  observations: ['report.json', 'report.html', 'iocs.csv', 'timeline.json'],
};
const manifestName = 'evidence-manifest.json';

function writeExport(outDir, kind, documents) {
  const root = path.resolve(outDir);
  directory(path.dirname(root));
  fs.mkdirSync(root, { mode: 0o700 });
  const write = (ref, bytes) => {
    if (bytes.length > 32 * 1024 * 1024) invalid();
    fs.writeFileSync(path.join(root, ref), bytes, { flag: 'wx', mode: 0o600, flush: true });
    return { ref, bytes: bytes.length, sha256: sha256(bytes) };
  };
  const files = members[kind].map(ref => write(ref, Buffer.from(documents[ref])));
  const anchor = write(manifestName, Buffer.from(json({ schemaVersion: 1, kind, files })));
  return verifyExportBundle(root, anchor.sha256);
}

export function writeThreatProfileExport({ outDir, profile }) {
  validateThreatProfile(profile);
  return writeExport(outDir, 'observations', {
    'report.json': json(profile), 'report.html': renderReportHtml(profile),
    'iocs.csv': renderIocsCsv(profile), 'timeline.json': json(profile.timeline),
  });
}

export function exportRun(id, workspace, outDir) {
  const { index, bytes, summary, binding } = readRun(id, workspace);
  const { engineVersion, assetDigest, status, evidenceIds, bundleSha256, targetSha256 } = index;
  const report = { runId: id, ...binding, engineVersion, assetDigest, status, targetSha256, summary, evidenceIds, bundleSha256 };
  return writeExport(outDir, 'static', {
    'report.json': json(report), 'report.html': staticPage(report), 'evidence-bundle.json': bytes,
  });
}

export function verifyExportBundle(dir, expectedSha256) {
  const root = directory(path.resolve(dir));
  const bytes = readData(path.join(root, manifestName));
  const digest = sha256(bytes);
  if (expectedSha256 !== undefined && digest !== expectedSha256) invalid();
  const manifest = JSON.parse(bytes.toString('utf8'));
  if (manifest.schemaVersion !== 1 || !Object.hasOwn(members, manifest.kind) || !Array.isArray(manifest.files)) invalid();
  const names = members[manifest.kind];
  if (manifest.files.length !== names.length || fs.readdirSync(root).length !== names.length + 1) invalid();
  for (const [i, ref] of names.entries()) {
    const file = manifest.files[i];
    if (file?.ref !== ref) invalid();
    const data = readData(path.join(root, ref));
    if (data.length !== file.bytes || sha256(data) !== file.sha256) invalid();
    if (manifest.kind === 'observations' && ref === 'report.json') validateThreatProfile(JSON.parse(data.toString('utf8')));
  }
  return { status: 'CONSISTENT', kind: manifest.kind, files: names.length, manifestSha256: digest };
}
