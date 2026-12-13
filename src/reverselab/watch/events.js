// SPDX-License-Identifier: GPL-3.0-only
import crypto from 'node:crypto';

// P5 endpoint watch events: bounded metadata only. Never capture keystrokes,
// chat, camera/microphone, browser content or passwords.

export const WATCH_EVENT_KINDS = Object.freeze(['process', 'network', 'persistence', 'system', 'android']);
export const WATCH_HASH_STATUSES = Object.freeze(['HASHED', 'TOO_LARGE', 'UNREADABLE', 'NOT_APPLICABLE']);
export const WATCH_SYSTEM_CODES = Object.freeze(['WATCH_STARTED', 'WATCH_STOPPED', 'BASELINE', 'PERMISSION_DENIED',
  'NETWORK_UNAVAILABLE', 'RESOURCE_LIMIT', 'COLLECTOR_ERROR']);

const fail = (code, message) => { throw Object.assign(new Error(message), {code}); };
const text = (value, max) => typeof value === 'string' && value.length <= max ? value : null;
const iso = value => {
  if (typeof value !== 'string' || !Number.isFinite(Date.parse(value))) return null;
  return new Date(value).toISOString();
};
const int = (value, min, max) => Number.isSafeInteger(value) && value >= min && value <= max ? value : null;
const digest = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value) ? value : null;

export function normalizeProcessEvent(raw = {}) {
  const pid = int(raw.pid, 1, 0x7fffffff), ppid = int(raw.ppid, 0, 0x7fffffff);
  const name = text(raw.name, 260), at = iso(raw.at);
  if (!pid || !name || !at) fail('WATCH_EVENT_INVALID', 'Process event needs pid, name and ISO time.');
  const sha256 = digest(raw.sha256);
  return Object.freeze({
    kind: 'process', at, pid, ppid,
    name,
    ...(text(raw.path, 1024) ? {path: text(raw.path, 1024)} : {}),
    ...(sha256 ? {sha256} : {}),
    ...(int(raw.bytes, 0, Number.MAX_SAFE_INTEGER) !== null ? {bytes: int(raw.bytes, 0, Number.MAX_SAFE_INTEGER)} : {}),
    hashStatus: WATCH_HASH_STATUSES.includes(raw.hashStatus) ? raw.hashStatus : 'NOT_APPLICABLE',
    provenance: 'OBSERVED'
  });
}

export function normalizeNetworkEvent(raw = {}) {
  const at = iso(raw.at), protocol = String(raw.protocol ?? '').toLowerCase();
  const localAddress = text(raw.localAddress, 80), remoteAddress = text(raw.remoteAddress, 80);
  const localPort = int(raw.localPort, 0, 65535), remotePort = int(raw.remotePort, 0, 65535);
  if (!at || !['tcp', 'udp'].includes(protocol) || !localAddress || !remoteAddress || localPort === null || remotePort === null)
    fail('WATCH_EVENT_INVALID', 'Network event needs protocol, addresses, ports and ISO time.');
  return Object.freeze({
    kind: 'network', at, protocol, localAddress, localPort, remoteAddress, remotePort,
    state: text(raw.state, 40) ?? 'UNKNOWN',
    ...(int(raw.pid, 1, 0x7fffffff) ? {pid: int(raw.pid, 1, 0x7fffffff)} : {}),
    ...(text(raw.processName, 260) ? {processName: text(raw.processName, 260)} : {}),
    provenance: 'OBSERVED'
  });
}

export function normalizePersistenceEvent(raw = {}) {
  const at = iso(raw.at), hive = String(raw.hive ?? '').toUpperCase();
  const key = text(raw.key, 400), name = text(raw.name, 240), change = String(raw.change ?? '');
  if (!at || !['HKCU', 'HKLM'].includes(hive) || !key || !name || !['added', 'removed', 'changed'].includes(change))
    fail('WATCH_EVENT_INVALID', 'Persistence event needs hive, key, name, change and ISO time.');
  return Object.freeze({
    kind: 'persistence', at, hive, key, name, change,
    ...(digest(raw.valueSha256) ? {valueSha256: digest(raw.valueSha256)} : {}),
    provenance: 'OBSERVED'
  });
}

export function normalizeSystemEvent(raw = {}) {
  const at = iso(raw.at), code = String(raw.code ?? '');
  if (!at || !WATCH_SYSTEM_CODES.includes(code)) fail('WATCH_EVENT_INVALID', 'System event needs a supported code and ISO time.');
  return Object.freeze({
    kind: 'system', at, code,
    detail: text(raw.detail, 500) ?? null,
    provenance: 'OBSERVED'
  });
}

export function normalizeAndroidEvent(raw = {}) {
  const at = iso(raw.at), packageName = text(raw.package, 260), change = String(raw.change ?? '');
  if (!at || !packageName || !['added', 'removed', 'permissions'].includes(change))
    fail('WATCH_EVENT_INVALID', 'Android event needs package, change and ISO time.');
  const list = (value, max) => Array.isArray(value) ? [...new Set(value.map(item => text(item, 200)).filter(Boolean))].slice(0, max) : [];
  const permissions = list(raw.permissions, 200);
  const permissionsAdded = list(raw.permissionsAdded, 200);
  const permissionsRemoved = list(raw.permissionsRemoved, 200);
  return Object.freeze({
    kind: 'android', at, package: packageName, change,
    ...(text(raw.versionName, 80) ? {versionName: text(raw.versionName, 80)} : {}),
    permissions: Object.freeze(permissions),
    ...(permissionsAdded.length ? {permissionsAdded: Object.freeze(permissionsAdded)} : {}),
    ...(permissionsRemoved.length ? {permissionsRemoved: Object.freeze(permissionsRemoved)} : {}),
    ...(raw.device && typeof raw.device === 'object' ? {device: Object.freeze({
      serial: text(raw.device.serial, 120),
      emulator: raw.device.emulator === true,
      ...(text(raw.device.release, 40) ? {release: text(raw.device.release, 40)} : {})
    })} : {}),
    provenance: 'OBSERVED'
  });
}

export function normalizeWatchEvent(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) fail('WATCH_EVENT_INVALID', 'Event must be an object.');
  if (raw.kind === 'process') return normalizeProcessEvent(raw);
  if (raw.kind === 'network') return normalizeNetworkEvent(raw);
  if (raw.kind === 'persistence') return normalizePersistenceEvent(raw);
  if (raw.kind === 'system') return normalizeSystemEvent(raw);
  if (raw.kind === 'android') return normalizeAndroidEvent(raw);
  fail('WATCH_EVENT_INVALID', 'Unsupported event kind: ' + String(raw.kind));
}

export function watchEventId(event) {
  return crypto.createHash('sha256').update(JSON.stringify(event)).digest('hex').slice(0, 32);
}
