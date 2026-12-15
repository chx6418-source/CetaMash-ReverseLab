// SPDX-License-Identifier: AGPL-3.0-only
import path from 'node:path';
import { readData, directory } from './analysis.js';
import { buildThreatProfile } from '../reverselab/threat-profile/profile.js';
import { writeThreatProfileExport } from '../reverselab/threat-profile/export.js';
import { normalizeWatchEvent, watchEventId } from '../reverselab/watch/events.js';
import { attributePopup } from '../reverselab/adware/attribution.js';
import { compareAlternatives } from '../reverselab/freefeature/alternatives.js';
import { validateNetworkObservation } from '../reverselab/observations/agentos-network-observation.js';
import { correlateNetworkEvents } from '../reverselab/observations/correlate.js';
import { millisecondBounds } from '../reverselab/observations/network-time.js';

function requireInput(condition) {
  if (!condition) throw Object.assign(new Error('Invalid offline input.'), { code: 'OFFLINE_INPUT' });
}

// Only called on validated receipts. Preserve the observed packet direction, not a guessed client direction.
// A socket snapshot cannot supply event lifetimes, NAT evidence, a calibrated clock or loss counters.
export function correlationInput({ capture, packetRows }) {
  const scope = { runRef: capture.runId, leaseRef: capture.observationScopeId };
  const captureRef = 'sha256:' + capture.sha256;
  const flows = packetRows.map(({ packetNumber, observedNs, tuple }) => {
    const { floorMs, ceilMs } = millisecondBounds(BigInt(observedNs));
    const id = 'packet-' + packetNumber;
    return { ...scope, ...tuple, id, captureRef, sourceRef: captureRef + '#' + id,
      startNs: observedNs, endNs: observedNs, startMs: floorMs, endMs: ceilMs,
      provenance: 'unknown', natObserved: null };
  });
  return { scope, flows, events: [], clock: null, coverage: null };
}

export function offline(operation, input) {
  requireInput(input && typeof input === 'object' && !Array.isArray(input));
  switch (operation) {
    case 'events': {
      requireInput(Array.isArray(input.events) && input.events.length <= 10000);
      const unique = new Map();
      for (const raw of input.events) {
        const item = normalizeWatchEvent(raw);
        unique.set(watchEventId(item), item);
      }
      return { duplicates: input.events.length - unique.size, events: Array.from(unique, ([id, event]) => ({ id, event })) };
    }
    case 'popup': {
      requireInput(Array.isArray(input.observations) && input.observations.length <= 20);
      const records = new Map(input.observations.map(row => [row.ref, row]));
      requireInput(records.size === input.observations.length);
      return attributePopup({ observationRefs: input.observationRefs }, {
        scope: input.scope, readObservation: ref => records.get(ref),
      });
    }
    case 'alternatives': return compareAlternatives(input);
    case 'network': {
      requireInput(input.expected?.binding && input.observation);
      const validated = validateNetworkObservation(input.observation, input.expected);
      return { ...validated, correlation: correlationInput(validated) };
    }
    case 'correlate': {
      requireInput(Array.isArray(input.flows) && Array.isArray(input.events) &&
        input.flows.length <= 1024 && input.events.length <= 4096);
      return correlateNetworkEvents(input);
    }
    case 'profile': return buildThreatProfile(input);
    default: requireInput(false);
  }
}

export function offlineFile(operation, file, destination) {
  const absolute = path.resolve(file);
  directory(path.dirname(absolute));
  const data = readData(absolute);
  requireInput(data.length <= 8 * 1024 * 1024 && (destination === undefined || operation === 'profile'));
  const result = offline(operation, JSON.parse(data.toString('utf8').replace(/^\uFEFF/, '')));
  return destination === undefined ? result : writeThreatProfileExport({ outDir: destination, profile: result });
}
