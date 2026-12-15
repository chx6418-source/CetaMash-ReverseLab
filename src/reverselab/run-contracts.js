// SPDX-License-Identifier: GPL-3.0-only
import crypto from 'node:crypto';
import {reverseLabError} from './engine-assets.js';

export const REA_COMPAT_VERSION='6.8.0';
export const REA_COUNTS=Object.freeze({tools:229,prompts:6,cliCommands:175});
export const CATALOG_PROFILE='reverselab-compat-v1';
export const EFFECT_KEYS=Object.freeze(['mutatesTarget','mutatesSession','writesFilesystem','launchesProcess',
  'accessesNetwork','changesUiState','mayDiscardData','executesForeignCode','mutatesDevice','idempotent']);
export const digestBytes=bytes=>crypto.createHash('sha256').update(bytes).digest('hex');
export const isDigest=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
export const catalogError=(code,message)=>reverseLabError(code,message);

export function hasUniqueEvidenceIds(records) {
  if (!Array.isArray(records) || !records.length) return false;
  const seen = new Set();
  for (const record of records) {
    const id = record?.evidence_id;
    if (typeof id !== 'string' || !id.trim() || seen.has(id)) return false;
    seen.add(id);
  }
  return true;
}

/** Canonical JSON for identities only. Never transforms an engine input. */
export function canonicalJson(value){
  if(value===null||typeof value!=='object')return JSON.stringify(value);
  if(Array.isArray(value))return '['+value.map(canonicalJson).join(',')+']';
  return '{'+Object.keys(value).sort().map(key=>JSON.stringify(key)+':'+canonicalJson(value[key])).join(',')+'}';
}
export function freezeJson(value){
  if(value&&typeof value==='object'&&!Object.isFrozen(value)){
    for(const child of Object.values(value))freezeJson(child);
    Object.freeze(value);
  }
  return value;
}

/**
 * @typedef {object} TrustedContext
 * @property {object} actor Core-owned actor; never obtained from tool arguments.
 * @property {string|null} taskId Null only for Owner metadata, not analysis.
 * @property {string|null} attemptId
 * @property {string|null} workspaceId
 * @property {string} requestId
 * @property {string|null} operationId
 * @property {string|null} approvalRef
 * @property {AbortSignal} [signal]
 * @typedef {object} RunReceipt
 * @property {string} runId
 * @property {string|null} sessionRef
 * @property {'succeeded'|'failed'|'cancelled'|'unknown'} status
 * @property {string} engineDigest
 * @property {Array<object>} artifactRefs Existing Task artifact references.
 * @property {object|null} originalResultRef
 * @property {'confirmed'|'pending'} cleanup
 */
