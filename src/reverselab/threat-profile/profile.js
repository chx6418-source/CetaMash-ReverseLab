// SPDX-License-Identifier: GPL-3.0-only
import crypto from 'node:crypto';

// Versioned threat profile (P4/T4.1). Pure builder: callers pass already-read facts,
// so hashing, provenance and validation stay deterministic and testable.
export const THREAT_PROFILE_VERSION = 1;
export const PROVENANCE = Object.freeze(['STATIC_EXTRACTED', 'OBSERVED', 'SIMULATED', 'INFERRED', 'UNKNOWN']);
export const IOC_TYPES = Object.freeze(['ipv4', 'ipv6', 'domain', 'url', 'tcp-tuple', 'udp-tuple']);
export const IOC_ROLES = Object.freeze(['LOOPBACK_LOCAL', 'PRIVATE_LAB', 'EXTERNAL', 'UNKNOWN']);
const SHA256 = /^[a-f0-9]{64}$/;
const TECHNIQUE = /^T\d{4}(?:\.\d{3})?$/;
const ABSOLUTE = /^(?:[A-Za-z]:[\\/]|\\\\|\/)/;
const CONFIDENCE = new Set(['LOW', 'MEDIUM', 'HIGH']);

function fail(code, message) {
  return Object.assign(new Error(message), {code});
}
const text = (value, max = 2000) => (typeof value === 'string' && value.trim() ? value.trim().slice(0, max) : null);
const digest = value => crypto.createHash('sha256').update(value).digest('hex');

function requireText(value, code, label, max = 200) {
  const result = text(value, max);
  if (!result) throw fail(code, `${label} must be a non-empty string.`);
  return result;
}
function requireRef(value, label) {
  const ref = requireText(value, 'THREAT_REF_INVALID', label, 400);
  if (ABSOLUTE.test(ref) || ref.includes('\\') || ref.includes(':') || ref.split('/').some(part => !part || part === '.' || part === '..')) throw fail('THREAT_REF_ABSOLUTE', `${label} must stay workspace-relative.`);
  return ref;
}
function requireDigest(value, code, label) {
  if (typeof value !== 'string' || !SHA256.test(value)) throw fail(code, `${label} must be a lowercase SHA-256 digest.`);
  return value;
}
function isoTime(value) {
  const time = Date.parse(value);
  return Number.isFinite(time) ? new Date(time).toISOString() : null;
}

export function buildThreatProfile(input = {}) {
  const run = input.run || {};
  const runId = requireText(run.runId, 'THREAT_RUN_REQUIRED', 'run.runId');
  const sample = input.sample || {};
  const sampleHash = requireDigest(sample.sha256, 'THREAT_SAMPLE_INVALID', 'sample.sha256');
  const sampleBytes = Number.isSafeInteger(sample.bytes) && sample.bytes >= 0 ? sample.bytes : null;
  if (sampleBytes === null) throw fail('THREAT_SAMPLE_INVALID', 'sample.bytes must be a non-negative integer.');
  const sampleFormat = ['pe', 'elf', 'apk', 'javascript'].includes(sample.format) ? sample.format : 'unknown';
  const formatStatus = sampleFormat === 'unknown' ? 'UNKNOWN' : 'STATIC_EXTRACTED';
  const sampleRef = sample.ref ? requireRef(sample.ref, 'sample.ref') : null;

  const evidenceRefs = (Array.isArray(input.evidenceRefs) ? input.evidenceRefs : []).map(row => ({
    ref: requireRef(row?.ref, 'evidenceRefs[].ref'),
    sha256: requireDigest(row?.sha256, 'THREAT_EVIDENCE_INVALID', 'evidenceRefs[].sha256'),
    bytes: Number.isSafeInteger(row?.bytes) && row.bytes >= 0 ? row.bytes : 0,
    kind: requireText(row?.kind, 'THREAT_EVIDENCE_INVALID', 'evidenceRefs[].kind', 80),
    provenance: PROVENANCE.includes(row?.provenance) ? row.provenance : 'UNKNOWN',
  }));
  if (!evidenceRefs.length) throw fail('THREAT_EVIDENCE_REQUIRED', 'At least one evidence reference is required.');

  const events = (Array.isArray(input.events) ? input.events : []).map((row, index) => ({
    index,
    source: requireText(row?.source, 'THREAT_EVENT_INVALID', 'events[].source', 80),
    kind: requireText(row?.kind, 'THREAT_EVENT_INVALID', 'events[].kind', 80),
    at: isoTime(row?.at),
    atStatus: isoTime(row?.at) ? 'OBSERVED_TIME' : 'UNKNOWN_TIME',
    summary: text(row?.summary, 500),
    provenance: PROVENANCE.includes(row?.provenance) ? row.provenance : 'UNKNOWN',
  }));

  const iocs = (Array.isArray(input.iocs) ? input.iocs : []).map(row => {
    const type = IOC_TYPES.includes(row?.type) ? row.type : 'UNKNOWN';
    const role = IOC_ROLES.includes(row?.role) ? row.role : 'UNKNOWN';
    const provenance = PROVENANCE.includes(row?.provenance) ? row.provenance : 'UNKNOWN';
    const sourceRefs = (Array.isArray(row?.sourceRefs) ? row.sourceRefs : []).map(ref => requireRef(ref, 'iocs[].sourceRefs[]'));
    if (type === 'UNKNOWN') throw fail('THREAT_IOC_INVALID', 'iocs[].type is not supported.');
    if (role === 'EXTERNAL' && (!sourceRefs.length || provenance === 'UNKNOWN')) throw fail('THREAT_IOC_EXTERNAL_UNSOURCED', 'External IOCs require an observed source reference.');
    return {type, value: requireText(row?.value, 'THREAT_IOC_INVALID', 'iocs[].value', 300), role, provenance, sourceRefs};
  });
  const c2Status = input.c2?.status === 'SUSPECTED' ? 'SUSPECTED' : 'NOT_ASSESSED';
  if (c2Status === 'SUSPECTED' && !iocs.some(ioc => ioc.role === 'EXTERNAL' && ioc.provenance === 'OBSERVED')) {
    throw fail('THREAT_C2_UNSOURCED', 'A suspected C2 needs an observed external IOC; loopback and lab addresses are not C2.');
  }

  const attack = (Array.isArray(input.attack) ? input.attack : []).map(row => {
    if (!TECHNIQUE.test(row?.technique ?? '')) throw fail('THREAT_ATTACK_INVALID', 'attack[].technique must be an ATT&CK technique id.');
    if (row?.source !== 'OBSERVED_BEHAVIOR') throw fail('THREAT_ATTACK_UNSOURCED', 'ATT&CK mappings must come from observed behavior, not guesses.');
    return {
      technique: row.technique,
      name: requireText(row?.name, 'THREAT_ATTACK_INVALID', 'attack[].name', 120),
      source: 'OBSERVED_BEHAVIOR',
      confidence: CONFIDENCE.has(row?.confidence) ? row.confidence : 'LOW',
      sourceRefs: (Array.isArray(row?.sourceRefs) ? row.sourceRefs : []).map(ref => requireRef(ref, 'attack[].sourceRefs[]')),
    };
  });

  const timeline = [
    ...events.map(event => ({at: event.at, atStatus: event.atStatus, kind: 'EVENT', source: event.source, summary: event.summary ?? event.kind, provenance: event.provenance})),
    ...(Array.isArray(input.timeline) ? input.timeline : []).map(row => ({
      at: isoTime(row?.at), atStatus: isoTime(row?.at) ? 'OBSERVED_TIME' : 'UNKNOWN_TIME',
      kind: row?.kind === 'PACKET' ? 'PACKET' : 'EVENT', source: text(row?.source, 80) ?? 'capture',
      summary: text(row?.summary, 500) ?? 'packet', provenance: PROVENANCE.includes(row?.provenance) ? row.provenance : 'UNKNOWN',
    })),
  ].sort((left, right) => {
    if (left.at && right.at) return left.at.localeCompare(right.at);
    if (left.at) return -1;
    if (right.at) return 1;
    return 0;
  });

  const capture = input.capture ? {
    sha256: requireDigest(input.capture.sha256, 'THREAT_CAPTURE_INVALID', 'capture.sha256'),
    bytes: Number.isSafeInteger(input.capture.bytes) && input.capture.bytes >= 0 ? input.capture.bytes : null,
    packetCount: Number.isSafeInteger(input.capture.packetCount) && input.capture.packetCount >= 0 ? input.capture.packetCount : null,
    packetLoss: text(input.capture.packetLoss, 40) ?? 'UNKNOWN',
  } : null;

  const covered = [...new Set(events.map(event => event.source))].sort();
  const limitations = (Array.isArray(input.limitations) ? input.limitations : []).map(item => text(item, 500)).filter(Boolean);
  if (!limitations.some(item => /unknown|not_/i.test(item))) limitations.push('Process attribution, clock accuracy or packet loss remain UNKNOWN for this run.');
  const missing = (Array.isArray(input.missing) ? input.missing : ['process attribution', 'external clock calibration', 'packet loss measurement']).map(item => text(item, 120)).filter(Boolean);
  const profile = {
    schemaVersion: THREAT_PROFILE_VERSION,
    kind: 'cetamesh-threat-profile',
    generatedAt: isoTime(input.generatedAt) ?? new Date().toISOString(),
    run: {runId, leaseId: text(run.leaseId, 120), taskId: text(run.taskId, 120), workspaceId: text(run.workspaceId, 120), attemptId: text(run.attemptId, 120)},
    sample: {sha256: sampleHash, bytes: sampleBytes, format: sampleFormat, ref: sampleRef, formatStatus: sampleFormat === 'unknown' ? 'UNKNOWN' : 'STATIC_EXTRACTED'},
    family: {name: text(input.family?.name, 120), status: text(input.family?.name, 120) ? 'NAMED_SOURCE_REQUIRED' : 'UNASSIGNED', sources: Array.isArray(input.family?.sources) ? input.family.sources.map(item => text(item, 200)).filter(Boolean) : []},
    fileFeatures: {
      status: Array.isArray(input.fileFeatures) && input.fileFeatures.length ? 'PRESENT' : 'UNKNOWN',
      items: (Array.isArray(input.fileFeatures) ? input.fileFeatures : []).map(item => text(item, 300)).filter(Boolean),
      absentReason: Array.isArray(input.fileFeatures) && input.fileFeatures.length ? null : (text(input.fileFeaturesAbsentReason, 300) ?? 'No static feature extraction was run for this sample in the retained analysis.'),
    },
    behavior: {count: events.length, events},
    analysis: {
      status: input.analysis?.status === 'REA_AND_TUPLE_LINKS' ? 'REA_AND_TUPLE_LINKS' : 'NOT_ANALYSED',
      reason: text(input.analysis?.reason, 300) ?? (input.analysis?.status === 'REA_AND_TUPLE_LINKS' ? null : 'No offline REA/tuple correlation was run for this run.'),
      refs: (Array.isArray(input.analysis?.refs) ? input.analysis.refs : []).map(item => text(item, 300)).filter(Boolean),
    },
    network: {
      iocs,
      c2: {status: c2Status, reason: text(input.c2?.reason, 300) ?? 'No external C2 was observed; loopback-only traffic must not be reported as attacker infrastructure.'},
      capture,
    },
    timeline,
    attack,
    observability: {
      clock: text(input.clock, 60) ?? 'NOT_EXTERNALLY_CALIBRATED',
      processAttribution: text(input.processAttribution, 60) ?? 'UNKNOWN_PROCESS',
      packetLoss: text(input.packetLoss, 40) ?? 'UNKNOWN',
      covered,
      missing,
    },
    limitations: limitations.length ? limitations : ['Process attribution remains UNKNOWN_PROCESS.', 'Clock is NOT_EXTERNALLY_CALIBRATED.', 'Packet loss is UNKNOWN.'],
    provenance: {static: formatStatus, observed: 'OBSERVED', simulated: 'SIMULATED', inferred: 'INFERRED', unknown: 'UNKNOWN'},
    evidenceRefs,
    selfDigest: null,
  };
  profile.selfDigest = profileDigest(profile);
  validateThreatProfile(profile);
  return profile;
}

function profileDigest({ selfDigest, ...body }) {
  return digest(JSON.stringify(body));
}

export function validateThreatProfile(profile) {
  if (!profile || profile.schemaVersion !== THREAT_PROFILE_VERSION || profile.kind !== 'cetamesh-threat-profile') throw fail('THREAT_PROFILE_INVALID', 'Unsupported threat profile.');
  if (!SHA256.test(profile.sample?.sha256 ?? '')) throw fail('THREAT_PROFILE_INVALID', 'sample.sha256 is invalid.');
  if (!Array.isArray(profile.evidenceRefs) || !profile.evidenceRefs.length) throw fail('THREAT_PROFILE_INVALID', 'evidenceRefs are required.');
  for (const ref of profile.evidenceRefs) requireRef(ref?.ref, 'evidenceRefs[].ref');
  if (profile.family?.status !== 'UNASSIGNED' && !(Array.isArray(profile.family?.sources) && profile.family.sources.length)) throw fail('THREAT_PROFILE_INVALID', 'A named family needs a source.');
  if (profile.network?.c2?.status === 'SUSPECTED' && !profile.network.iocs?.some(ioc => ioc.role === 'EXTERNAL' && ioc.provenance === 'OBSERVED')) throw fail('THREAT_PROFILE_INVALID', 'Suspected C2 needs an observed external IOC.');
  if (profile.analysis?.status !== 'REA_AND_TUPLE_LINKS' && profile.network?.iocs?.length) throw fail('THREAT_PROFILE_INVALID', 'Network IOCs require the same-run REA/tuple analysis.');
  if (!profile.limitations?.some(item => /unknown|not_/i.test(item))) throw fail('THREAT_PROFILE_INVALID', 'Limitations must keep unknown fields explicit.');
  if (profile.selfDigest !== profileDigest(profile)) throw fail('THREAT_DIGEST_MISMATCH', 'Profile digest is missing or inconsistent.');
  return profile;
}
