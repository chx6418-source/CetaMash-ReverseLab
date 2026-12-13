// SPDX-License-Identifier: GPL-3.0-only
// Ported from AgentOS e43a1ab, server/managed-v2/network-observation.mjs.
// Consumer additions close the capture node and retain directed packet and snapshot locators.
import crypto from 'node:crypto';
import schema from './agentos-windows-capture-observation-v2.schema.json' with {type:'json'};
import {parseUtcNanoseconds} from './network-time.js';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-5][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i;
const REF = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/;
const SHA = /^[a-f0-9]{64}$/;
const fail = code => Object.assign(new Error('Managed network observation failed verification.'), {code});
function closed(value, keys, code) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
    Object.keys(value).length !== keys.length || keys.some(key => !Object.hasOwn(value, key))) throw fail(code);
}

export const OBSERVATION_MODE = 'guest-loopback-raw-ip-v2';
export const OBSERVATION_SCOPE = 'owned-ipv4-loopback-tcp-udp';
export const OBSERVATION_MAX_BYTES = 32768;
const method = 'Windows-raw-IP-socket';
const address = '127.0.0.1';
const transportByLabel = {tcp:'tcp', http:'tcp', tls:'tcp', dns:'udp'};
const bindingKeys = ['environmentId','workspaceId','taskId','attemptId','sampleRef','sampleHash'];
const ownerKeys = ['pid','startUtc'];
const errorCode = 'CAPTURE_OBSERVATION_INVALID';
const hash = value => crypto.createHash('sha256').update(value).digest('hex');
const require = condition => { if (!condition) throw fail(errorCode); };
const shape = (value, keys) => closed(value, keys, errorCode);
const int = (value, min, max) => Number.isSafeInteger(value) && value >= min && value <= max;
const port = value => int(value, 1, 65535);
const utc = value => {
  if (typeof value !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3,7}Z$/.test(value)) return NaN;
  const ns = parseUtcNanoseconds(value);
  return ns === null ? NaN : Number(ns / 1000000n);
};
const utcTicks = value => parseUtcNanoseconds(value) / 100n;

function parseRaw(raw, limit) {
  require(typeof raw === 'string' && Buffer.byteLength(raw) <= limit && Buffer.from(raw).toString('utf8') === raw);
  try { return JSON.parse(raw); } catch { throw fail(errorCode); }
}

function anchor(value) {
  shape(value, ['utc','ticksBefore','ticksAfter','frequency','uncertaintyMs','externalClockUncertaintyMs']);
  require(Number.isFinite(utc(value.utc)) &&
    [value.ticksBefore,value.ticksAfter].every(t => typeof t === 'string' && /^\d{1,19}$/.test(t)) &&
    int(value.frequency,1,100_000_000_000) && Number.isFinite(value.uncertaintyMs) &&
    value.uncertaintyMs >= 16 && value.uncertaintyMs <= 60_000 && value.externalClockUncertaintyMs === null);
  const before = BigInt(value.ticksBefore), after = BigInt(value.ticksAfter);
  require(before <= after && after <= 9223372036854775807n);
  const width = Number(after - before) * 1000 / value.frequency;
  require(value.uncertaintyMs + 0.01 >= width / 2 + 16);
  return {qpc:before + (after - before) / 2n, lower:before, upper:after, utc:utc(value.utc),
    frequency:value.frequency, uncertaintyMs:value.uncertaintyMs};
}

function assessClock(anchors) {
  const ordered = anchors.map(anchor).sort((a,b) => a.qpc < b.qpc ? -1 : a.qpc > b.qpc ? 1 : 0);
  const first = ordered[0], last = ordered.at(-1);
  let maxError = 0, maxDrift = 0;
  for (const point of ordered) {
    if (point.frequency !== first.frequency) return {status:'UNCERTAIN',reason:'QPC_FREQUENCY_MISMATCH',maxRelativeUncertaintyMs:null,externalClockUncertaintyMs:null};
    const delta = Number(point.qpc - first.qpc) * 1000 / first.frequency;
    const drift = Math.abs(point.utc - first.utc - delta);
    const error = point.uncertaintyMs + first.uncertaintyMs + 2;
    if (delta > 60_000 || error > 125 || drift > error) {
      return {status:'UNCERTAIN',reason:'GUEST_UTC_AND_QPC_OUTSIDE_BOUND',maxRelativeUncertaintyMs:null,externalClockUncertaintyMs:null};
    }
    maxDrift = Math.max(maxDrift, drift);
    maxError = Math.max(maxError, error);
  }
  return {status:'SAME_GUEST_ANCHORS',basis:'Guest UTC at packet receive and Windows system-wide QPC brackets',
    startUtc:new Date(first.utc).toISOString(),endUtc:new Date(last.utc).toISOString(),
    maxObservedDriftMs:Math.ceil(maxDrift),maxRelativeUncertaintyMs:Math.ceil(2*maxError),externalClockUncertaintyMs:null};
}

function owner(value) {
  shape(value, ownerKeys);
  require(int(value.pid,1,4294967295) && Number.isFinite(utc(value.startUtc)));
  return value;
}

function sameOwner(a,b) { return a?.pid === b.pid && a?.startUtc === b.startUtc; }

function validateScope(raw, expected) {
  const scope = parseRaw(raw, 4096);
  shape(scope, ['schemaVersion','runId','leaseId','profileDigest','process','flows']);
  require(scope.schemaVersion === 2 && scope.runId === expected.runId && scope.leaseId === expected.leaseId &&
    scope.profileDigest === expected.profileDigest && Array.isArray(scope.flows) && scope.flows.length === 4);
  owner(scope.process);
  const labels = new Set(), ports = new Set();
  for (const flow of scope.flows) {
    shape(flow, ['label','transport','clientPort','serverPort']);
    require(Object.hasOwn(transportByLabel, flow.label) && flow.transport === transportByLabel[flow.label] &&
      !labels.has(flow.label) && port(flow.clientPort) && port(flow.serverPort) && flow.clientPort !== flow.serverPort &&
      !ports.has(flow.transport+flow.clientPort) && !ports.has(flow.transport+flow.serverPort));
    labels.add(flow.label);
    ports.add(flow.transport+flow.clientPort); ports.add(flow.transport+flow.serverPort);
  }
  return scope;
}

function countPackets(bytes, flows) {
  require(bytes.length >= 24 && bytes.readUInt32LE(0) === 0xa1b2c3d4 &&
    bytes.readUInt16LE(4) === 2 && bytes.readUInt16LE(6) === 4 &&
    bytes.readUInt32LE(16) === 65535 && bytes.readUInt32LE(20) === 101);
  const counts = new Map(flows.map(flow => [flow.label,{clientToServer:0,serverToClient:0}]));
  const packets = [];
  let total = 0, firstTimestampMs = Infinity, lastTimestampMs = -Infinity;
  for (let offset = 24; offset < bytes.length;) {
    require(offset + 16 <= bytes.length && bytes.readUInt32LE(offset + 4) < 1_000_000);
    const seconds = bytes.readUInt32LE(offset), microseconds = bytes.readUInt32LE(offset + 4);
    const packetTime = seconds * 1000 + microseconds / 1000;
    firstTimestampMs = Math.min(firstTimestampMs,packetTime);
    lastTimestampMs = Math.max(lastTimestampMs,packetTime);
    const n = bytes.readUInt32LE(offset + 8);
    require(n >= 28 && n === bytes.readUInt32LE(offset + 12) && offset + 16 + n <= bytes.length);
    offset += 16;
    const p = bytes.subarray(offset, offset + n), header = (p[0] & 15) * 4;
    require(p[0] >>> 4 === 4 && header >= 20 && p.readUInt16BE(2) === n && (p.readUInt16BE(6) & 0x3fff) === 0 &&
      p.readUInt32BE(12) === 0x7f000001 && p.readUInt32BE(16) === 0x7f000001);
    const transport = p[9] === 6 ? 'tcp' : p[9] === 17 ? 'udp' : null;
    require(transport && n >= header + (transport === 'tcp' ? 20 : 8));
    if (transport === 'tcp') {
      const transportHeaderLength = (p[header + 12] >>> 4) * 4;
      require(transportHeaderLength >= 20 && header + transportHeaderLength <= n);
    } else {
      require(p.readUInt16BE(header + 4) === n - header);
    }
    const from = p.readUInt16BE(header), to = p.readUInt16BE(header + 2);
    const flow = flows.find(({transport:t,clientPort,serverPort}) =>
      t === transport && ((from === clientPort && to === serverPort) || (to === clientPort && from === serverPort)));
    require(flow);
    const count = counts.get(flow.label);
    const fromClient = from === flow.clientPort;
    if (fromClient) count.clientToServer++; else count.serverToClient++;
    packets.push({
      packetNumber: ++total,
      observedNs: String(BigInt(seconds) * 1_000_000_000n + BigInt(microseconds) * 1000n),
      flowLabel: flow.label,
      direction: fromClient ? 'client-to-server' : 'server-to-client',
      tuple: {protocol:transport,sourceAddress:address,sourcePort:from,destinationAddress:address,destinationPort:to},
    });
    offset += n;
  }
  return {counts,total,packets,firstTimestampMs,lastTimestampMs};
}

function assessOwner(flow, snapshot, identity, packets) {
  shape(snapshot, ['label','clockStart','clockEnd','processBefore','processAfter','reason','rows']);
  const start = anchor(snapshot.clockStart), end = anchor(snapshot.clockEnd);
  require(snapshot.label === flow.label && start.upper <= end.lower && Array.isArray(snapshot.rows) &&
    snapshot.rows.length <= 8 && (snapshot.reason === null || snapshot.reason === 'WINDOWS_OWNER_QUERY_UNAVAILABLE'));
  if (snapshot.processBefore !== null) owner(snapshot.processBefore);
  if (snapshot.processAfter !== null) owner(snapshot.processAfter);
  const tcp = flow.transport === 'tcp';
  const source = tcp ? 'GetExtendedTcpTable/OWNER_MODULE_CONNECTIONS' : 'GetExtendedUdpTable/OWNER_MODULE';
  const unknown = reason => ({processAttribution:'UNKNOWN_PROCESS',process:null,endpointsCreatedByUtc:null,ownershipSource:source,reason});
  for (const row of snapshot.rows) {
    shape(row, ['source','ipVersion','transport','localAddress','localPort','remoteAddress','remotePort','pid','creationUtc','state']);
    require(row.source === source && row.ipVersion === 4 && row.transport === flow.transport &&
      row.localAddress === address && [flow.clientPort,flow.serverPort].includes(row.localPort) &&
      int(row.pid,0,4294967295) && (row.creationUtc === null || Number.isFinite(utc(row.creationUtc))) &&
      (tcp ? row.remoteAddress === address && row.remotePort === (row.localPort === flow.clientPort ? flow.serverPort : flow.clientPort) &&
       typeof row.state === 'string' && /^[A-Za-z]{1,25}$/.test(row.state) :
        row.remoteAddress === null && row.remotePort === null && row.state === null));
  }
  if (snapshot.reason) return unknown(snapshot.reason);
  if (!sameOwner(snapshot.processBefore,identity) || !sameOwner(snapshot.processAfter,identity)) return unknown('PROCESS_INSTANCE_NOT_CORROBORATED');
  if (snapshot.rows.length !== 2 || new Set(snapshot.rows.map(row => row.localPort)).size !== 2) return unknown('WINDOWS_OWNER_ROWS_MISSING_OR_AMBIGUOUS');
  if (snapshot.rows.some(row => row.pid !== identity.pid || !Number.isFinite(utc(row.creationUtc)) ||
      utcTicks(row.creationUtc) < utcTicks(identity.startUtc) || utc(row.creationUtc) > end.utc + snapshot.clockEnd.uncertaintyMs ||
      (tcp && row.state !== 'Established'))) return unknown('WINDOWS_OWNER_OR_ENDPOINT_LIFETIME_NOT_CORROBORATED');
  if (!packets.clientToServer && !packets.serverToClient) return unknown('NO_SCOPED_PACKETS');
  const [left,right]=snapshot.rows.map(row=>row.creationUtc);
  const endpointsCreatedByUtc=utcTicks(left)>=utcTicks(right)?left:right;
  return {processAttribution:'OBSERVED_PROCESS',process:identity,ownershipSource:tcp ? source : source+'+owned-endpoint-pair',
    endpointsCreatedByUtc,reason:null};
}

/** Verify the opt-in v2 receipt from exact originals and the trusted managed binding.
 * Ownership describes a live endpoint snapshot, not an attribution of every packet. */
export function validateNetworkObservation(capture, expected) {
  shape(capture, schema.required);
  require(capture?.schemaVersion === 2 && UUID.test(expected.runId) && UUID.test(expected.leaseId) &&
    SHA.test(expected.profileDigest) && capture.runRef === expected.runId && capture.leaseId === expected.leaseId &&
    capture.profileDigest === expected.profileDigest && capture.method === method && capture.scope === OBSERVATION_SCOPE &&
    SHA.test(capture.scriptSha256) && capture.scriptSha256 === expected.scriptSha256 &&
    SHA.test(capture.collectorEnvelopeSha256) && capture.collectorEnvelopeSha256 === expected.collectorEnvelopeSha256 &&
    capture.socketClosed === true && capture.packetLoss === 'UNKNOWN');
  shape(capture.binding,bindingKeys);
  require(bindingKeys.every(key => typeof capture.binding[key] === 'string' && REF.test(capture.binding[key]) &&
    capture.binding[key] === expected.binding[key]) && SHA.test(capture.binding.sampleHash));
  const ready = parseRaw(capture.readyRaw, 8192), raw = parseRaw(capture.receiptRaw, 8192);
  const observation = parseRaw(capture.observationRaw, OBSERVATION_MAX_BYTES);
  const terminal = parseRaw(capture.observationTerminalRaw, 2048);
  shape(ready, ['schemaVersion','runId','leaseId','profileDigest','method','scope','pid','startUtc','clock']);
  shape(raw, ['schemaVersion','runId','observationScopeId','profileDigest','method','scope','linkType','timestampSource','clockStart','clockEnd',
    'packetCount','receivedPackets','filteredOut','limitDiscarded','droppedPackets','dropCounter','durationMs','socketClosed',
    'endReason','error','file','bytes','sha256','scriptSha256','observationScopeSha256','networkConfigurationChanged']);
  shape(observation, ['schemaVersion','runId','leaseId','profileDigest','scopeRaw','scriptSha256','clockStart','clockEnd','snapshots']);
  shape(terminal, ['schemaVersion','runId','leaseId','profileDigest','process','closed','error','resultSha256']);
  for (const original of [ready,raw,observation,terminal]) {
    require(original.schemaVersion === 2 && original.runId === expected.runId && original.profileDigest === expected.profileDigest);
  }
  require(ready.leaseId === expected.leaseId && observation.leaseId === expected.leaseId && raw.observationScopeId === expected.leaseId &&
    ready.method === method && raw.method === method && ready.scope === OBSERVATION_SCOPE && raw.scope === OBSERVATION_SCOPE &&
    int(ready.pid,1,4294967295) && Number.isFinite(utc(ready.startUtc)) &&
    raw.linkType === 101 && raw.timestampSource === 'Guest-UTC-at-receive' && raw.file === 'capture-raw.pcap' &&
    raw.networkConfigurationChanged === false && raw.socketClosed === true && raw.error === null &&
    raw.scriptSha256 === capture.scriptSha256 && observation.scriptSha256 === expected.observationScriptSha256 &&
    SHA.test(observation.scriptSha256) && hash(capture.observationRaw) === capture.observationSha256);
  const scope = validateScope(observation.scopeRaw,expected);
  require(hash(observation.scopeRaw) === raw.observationScopeSha256 && terminal.leaseId === expected.leaseId &&
    terminal.closed === true && terminal.error === null && terminal.resultSha256 === capture.observationSha256 &&
    sameOwner(owner(terminal.process),scope.process));
  const captureStart = anchor(raw.clockStart), captureReady = anchor(ready.clock), captureEnd = anchor(raw.clockEnd);
  const observedStart = anchor(observation.clockStart), observedEnd = anchor(observation.clockEnd);
  require(raw.clockStart.utc === capture.startedUtc && raw.clockEnd.utc === capture.finishedUtc && ready.clock.utc === capture.readyUtc &&
    captureStart.upper <= captureReady.lower && captureReady.upper <= observedStart.lower &&
    observedStart.upper <= observedEnd.lower && observedEnd.upper <= captureEnd.lower);
  shape(raw.dropCounter, ['source','reason']);
  require(raw.droppedPackets === null && raw.dropCounter.source === null && raw.dropCounter.reason === 'WINSOCK_RAW_SOCKET_NO_CAPTURE_LOSS_COUNTER' &&
    int(raw.durationMs,0,60_000) && ['requested','limit'].includes(raw.endReason) && int(raw.receivedPackets,1,10_000_000) &&
    int(raw.filteredOut,0,raw.receivedPackets) && int(raw.limitDiscarded,0,raw.receivedPackets) &&
    (raw.endReason === 'limit') === (raw.limitDiscarded > 0) && int(raw.packetCount,1,512) &&
    raw.receivedPackets === raw.packetCount + raw.filteredOut + raw.limitDiscarded &&
    raw.packetCount === capture.packetCount && raw.bytes === capture.bytes && raw.sha256 === capture.sha256 &&
    int(capture.bytes,24,OBSERVATION_MAX_BYTES) && typeof capture.rawBase64 === 'string' && capture.rawBase64.length <= 43692);
  const bytes = Buffer.from(capture.rawBase64,'base64');
  require(bytes.length === capture.bytes && bytes.toString('base64') === capture.rawBase64 && hash(bytes) === capture.sha256);
  const {total,counts,packets:packetRows,firstTimestampMs,lastTimestampMs} = countPackets(bytes,scope.flows);
  require(total === raw.packetCount && Array.isArray(observation.snapshots) && observation.snapshots.length === 4);
  const clocks = [raw.clockStart,ready.clock,raw.clockEnd,observation.clockStart,observation.clockEnd];
  const flows = scope.flows.map(flow => {
    const candidates = observation.snapshots.filter(snapshot => snapshot?.label === flow.label);
    require(candidates.length === 1);
    const snapshot = candidates[0], packets = counts.get(flow.label);
    const attribution = assessOwner(flow,snapshot,scope.process,packets);
    require(observedStart.upper <= anchor(snapshot.clockStart).lower && anchor(snapshot.clockEnd).upper <= observedEnd.lower);
    clocks.push(snapshot.clockStart,snapshot.clockEnd);
    return {...flow,ipVersion:4,clientAddress:address,serverAddress:address,packets,snapshotIndex:observation.snapshots.indexOf(snapshot),
      ownerObservedFromUtc:snapshot.clockStart.utc,ownerObservedToUtc:snapshot.clockEnd.utc,...attribution};
  });
  let clock=assessClock(clocks);
  if(clock.status==='SAME_GUEST_ANCHORS'&&
    (firstTimestampMs < captureReady.utc-clock.maxRelativeUncertaintyMs ||
      lastTimestampMs > captureEnd.utc+clock.maxRelativeUncertaintyMs)){
    clock={status:'UNCERTAIN',reason:'PACKET_UTC_OUTSIDE_CAPTURE_WINDOW',
      maxRelativeUncertaintyMs:null,externalClockUncertaintyMs:null};
  }
  return {capture:raw,clock,flows,packetRows};
}
