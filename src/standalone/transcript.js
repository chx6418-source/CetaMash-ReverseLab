// SPDX-License-Identifier: AGPL-3.0-only
import fs from 'node:fs';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { gzipSync, gunzipSync } from 'node:zlib';
import { reverseLabError, sha256 } from '../reverselab/engine-assets.js';

const limit = 64 * 1024 * 1024;
const mismatch = () => { throw reverseLabError('EVIDENCE_MISMATCH', 'Invalid REA transcript.'); };
const marker = hash => Buffer.from(JSON.stringify({ reverseLabCatalogSha256: hash }) + '\n');
const write = (file, bytes) => fs.writeFileSync(file, bytes, { mode: 0o600, flag: 'wx', flush: true });

function read(file) {
  const stat = fs.lstatSync(file);
  if (!stat.isFile() || stat.nlink !== 1 || stat.size > limit ||
      path.relative(file, fs.realpathSync.native(file))) mismatch();
  const bytes = fs.readFileSync(file);
  if (bytes.length !== stat.size) mismatch();
  return bytes;
}

function catalogPath(root, hash, create = false) {
  if (typeof hash !== 'string' || !/^[a-f0-9]{64}$/.test(hash)) mismatch();
  const dir = path.join(path.dirname(root), '.rea-catalog');
  if (create) {
    try { fs.mkdirSync(dir, { mode: 0o700 }); }
    catch (error) { if (error.code !== 'EEXIST') throw error; }
  }
  if (!fs.lstatSync(dir).isDirectory() || path.relative(dir, fs.realpathSync.native(dir))) mismatch();
  return path.join(dir, hash + '.jsonl.gz');
}

// The transport records the exact byte range of the matched tools/list reply, including its line ending.
// Publish a complete object before replacing a run's log. Concurrent writers have identical input bytes.
export function archiveProtocol(root, range, mode) {
  const file = path.join(root, 'mcp-stdout.jsonl');
  const bytes = read(file);
  const full = { mode: 'full', sha256: sha256(bytes) };
  if (mode !== 'shared' || !range || range.length < 65536) return full;
  const { offset, length } = range;
  const frame = bytes.subarray(offset, offset + length);
  const hash = sha256(frame);
  const catalog = catalogPath(root, hash, true);
  const tmp = path.join(root, '.' + randomUUID() + '.tmp');
  if (!fs.existsSync(catalog)) {
    const compressed = gzipSync(frame);
    if (compressed.length >= frame.length) return full;
    write(tmp, compressed);
    try {
      // A rename replaces only a byte-equivalent object produced by another concurrent run.
      fs.renameSync(tmp, catalog);
    } catch (error) {
      if (!fs.existsSync(catalog)) throw error;
      fs.unlinkSync(tmp);
    }
  }
  if (sha256(gunzipSync(read(catalog), { maxOutputLength: length })) !== hash) mismatch();
  const packed = Buffer.concat([bytes.subarray(0, offset), marker(hash), bytes.subarray(offset + length)]);
  write(tmp, packed);
  fs.renameSync(tmp, file);
  return { mode: 'shared', sha256: full.sha256, catalogSha256: hash, offset, length };
}

export function readProtocol(root, protocol) {
  try {
    let bytes = read(path.join(root, 'mcp-stdout.jsonl'));
    if (protocol?.mode === 'shared') {
      const { catalogSha256: hash, offset, length } = protocol;
      if (!Number.isSafeInteger(offset) || offset < 0 || offset >= bytes.length ||
          !Number.isSafeInteger(length) || length < 1 || length > limit) mismatch();
      const catalog = catalogPath(root, hash);
      const ref = marker(hash);
      if (!bytes.subarray(offset, offset + ref.length).equals(ref) || bytes.length - ref.length + length > limit) mismatch();
      const frame = gunzipSync(read(catalog), { maxOutputLength: length });
      if (frame.length !== length || sha256(frame) !== hash) mismatch();
      bytes = Buffer.concat([bytes.subarray(0, offset), frame, bytes.subarray(offset + ref.length)]);
    } else if (protocol?.mode !== 'full') mismatch();
    if (sha256(bytes) !== protocol.sha256) mismatch();
    return bytes;
  } catch { mismatch(); }
}
