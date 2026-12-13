// SPDX-License-Identifier: GPL-3.0-only
import path from 'node:path';
import {catalogError, digestBytes, canonicalJson, isDigest} from '../run-contracts.js';

const sourceTypes = new Set([
  'windows-window', 'windows-site-notification', 'windows-extension',
  'windows-scheduled-task', 'windows-service', 'windows-startup-entry',
  'android-app-notification', 'android-overlay', 'android-site-notification',
]);
const scopeKeys = ['workspaceId', 'taskId', 'attemptId'];
export function repairScope(value) {
  return Object.fromEntries(scopeKeys.map(key => [key, value?.[key] ?? null]));
}
export function sameRepairScope(first, second) {
  return scopeKeys.every(key => (first?.[key] ?? null) === (second?.[key] ?? null));
}

export function completeFileIdentity(file) {
  return typeof file?.path === 'string' && path.win32.isAbsolute(file.path)
    && isDigest(file.sha256) && Number.isSafeInteger(file.bytes) && file.bytes > 0
    && typeof file.identity === 'string' && Boolean(file.identity)
    && Number.isInteger(file.links) && file.links > 0;
}

export function sameWindowsPath(first, second) {
  return typeof first === 'string' && typeof second === 'string'
    && path.win32.normalize(first).toLowerCase() === path.win32.normalize(second).toLowerCase();
}

export function attributePopup({observationRefs}, {scope, readObservation}) {
  if (!scope?.workspaceId || !scope.taskId || !Array.isArray(observationRefs)
      || !observationRefs.length || observationRefs.length > 20
      || observationRefs.some(ref => typeof ref !== 'string' || ref.length > 160)) {
    throw catalogError('ADWARE_INPUT', 'Choose recorded observations for this Task.');
  }

  const candidates = [], unresolved = [];
  for (const ref of new Set(observationRefs)) {
    const row = readObservation(ref);
    if (!row || row.ref !== ref || !sameRepairScope(scope, row.scope)) {
      unresolved.push({ref, source: 'unknown', reason: 'OBSERVATION_UNAVAILABLE'});
      continue;
    }

    const source = sourceTypes.has(row.source) ? row.source : 'unknown';
    const {window, process, startup, confirmation} = row;
    if (source !== 'windows-window' || !Number.isInteger(window?.pid) || window.pid < 1
        || !/^[1-9]\d*$/.test(window.handle ?? '') || !Number.isFinite(Date.parse(window.startedAt))
        || window.pid !== process?.pid || window.startedAt !== process.startedAt
        || !completeFileIdentity(process.image)) {
      unresolved.push({ref, source, reason: 'TRIGGER_UNPROVEN'});
      continue;
    }

    const trigger = completeFileIdentity(startup?.entry)
      && path.win32.extname(startup.entry.path).toLowerCase() === '.lnk'
      && startup.arguments === '' && sameWindowsPath(startup.targetPath, process.image.path)
      ? {source: 'windows-startup-entry', relation: 'REFERENCES_OBSERVED_EXECUTABLE', entry: startup.entry}
      : null;
    const reviewed = confirmation?.status === 'CONFIRMED' && process.image.sha256 === confirmation.sha256
      && typeof confirmation.eventRef === 'string' && confirmation.eventRef
      ? confirmation : null;
    const evidenceRefs = reviewed ? [ref, reviewed.eventRef] : [ref];
    const identity = repairScope(scope);
    candidates.push({
      candidateRef: digestBytes(canonicalJson({identity, ref})), scope: identity, source, observedAt: row.observedAt,
      confidence: 'DIRECT_WINDOW_PROCESS', process, trigger, confirmation: reviewed,
      protectedObject: row.protectedObject !== false, evidenceRefs,
    });
  }
  return {status: candidates.length ? 'ATTRIBUTED' : 'UNATTRIBUTED', candidates, unresolved};
}
