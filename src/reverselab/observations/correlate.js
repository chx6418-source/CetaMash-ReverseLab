// SPDX-License-Identifier: GPL-3.0-only
import {freezeJson} from '../run-contracts.js';
import {reverseLabError} from '../engine-assets.js';
import {isIP} from 'node:net';
import {millisecondBounds} from './network-time.js';

const text=value=>typeof value==='string'&&value.length>0&&value.length<=512&&!value.includes('\0');
const time=value=>Number.isSafeInteger(value)&&value>=0;
const address=value=>text(value)&&!value.includes('%')&&isIP(value)!==0;
const canonicalAddress=value=>isIP(value)===6?new URL('http://['+value+']/').hostname.slice(1,-1):value;
const observedSources=new Set(['isolated-guest','synthetic-fixture','lab-simulation','local-test']);
const tupleKeys=['protocol','sourceAddress','sourcePort','destinationAddress','destinationPort'];
const tuple=item=>item&&['tcp','udp'].includes(item.protocol)&&address(item.sourceAddress)&&address(item.destinationAddress)&&
  ['sourcePort','destinationPort'].every(key=>Number.isInteger(item[key])&&item[key]>0&&item[key]<=65535);
const identity=item=>text(item.id)&&text(item.leaseRef)&&text(item.runRef)&&text(item.sourceRef);
const tupleKey=item=>JSON.stringify(tupleKeys.map(key=>key.endsWith('Address')?canonicalAddress(item[key]):item[key]));
const nanoseconds=value=>typeof value==='string'&&value.length<=32&&/^(0|[1-9]\d*)$/.test(value)?BigInt(value):null;

/** Correlation is derived and scoped; missing capture clocks or process lifetimes stay unknown. */
export function correlateNetworkEvents({flows,events,clock,coverage,scope,signal}){
  const fail=message=>{throw reverseLabError('REVERSELAB_NETWORK_CORRELATION',message);};
  signal?.throwIfAborted();
  if(!Array.isArray(flows)||!Array.isArray(events)||flows.length>1024||events.length>4096)fail('Correlation item limit exceeded.');
  if(!scope||!text(scope.leaseRef)||!text(scope.runRef))fail('Correlation scope missing.');
  for(const f of flows)if(!tuple(f)||!identity(f)||!text(f.captureRef)||!time(f.startMs)||!time(f.endMs)||f.endMs<f.startMs||!(f.natObserved===null||typeof f.natObserved==='boolean'))fail('Invalid flow observation.');
  for(const e of events)if(!tuple(e)||!identity(e)||!time(e.atMs)||!(e.processGuid===null||text(e.processGuid))||
    !(e.processId===null||Number.isSafeInteger(e.processId)&&e.processId>0)||!(e.processStartMs===null||time(e.processStartMs))||
    !(e.processEndMs===null||e.processStartMs!==null&&time(e.processEndMs)&&e.processEndMs>=e.processStartMs))fail('Invalid process observation.');
  for(const f of flows)if(Object.hasOwn(f,'startNs')||Object.hasOwn(f,'endNs')){
    const a=nanoseconds(f.startNs),b=nanoseconds(f.endNs);
    if(a===null||b===null||b<a||millisecondBounds(a)?.floorMs!==f.startMs||millisecondBounds(b)?.ceilMs!==f.endMs)fail('Inconsistent exact flow timestamp.');
  }
  for(const e of events)if(Object.hasOwn(e,'observedNs')&&millisecondBounds(nanoseconds(e.observedNs))?.floorMs!==e.atMs)fail('Inconsistent exact event timestamp.');
  if(new Set(flows.map(f=>f.id)).size!==flows.length||new Set(events.map(e=>e.id)).size!==events.length)fail('Duplicate observation identity.');
  const inScope=item=>item.leaseRef===scope.leaseRef&&item.runRef===scope.runRef;
  const byTuple=new Map();
  for(const e of events)if(inScope(e)){const key=tupleKey(e);if(!byTuple.has(key))byTuple.set(key,[]);byTuple.get(key).push(e);}
  const clockVerified=clock&&inScope(clock)&&Number.isSafeInteger(clock.guestMinusCaptureMs)&&Number.isSafeInteger(clock.uncertaintyMs)&&
    clock.uncertaintyMs>=0&&clock.uncertaintyMs<=2000&&text(clock.evidenceRef)&&text(clock.captureRef)&&
    time(clock.validFromCaptureMs)&&time(clock.validToCaptureMs)&&clock.validToCaptureMs>=clock.validFromCaptureMs;
  // These are caller-declared offline observations, not authenticated Guest admission.
  const coverageVerified=coverage&&inScope(coverage)&&text(coverage.captureRef)&&text(coverage.evidenceRef)&&
    typeof coverage.eventStreamComplete==='boolean'&&time(coverage.droppedEvents)&&time(coverage.droppedPackets);
  const derive=flow=>{
    signal?.throwIfAborted();
    const base={flowId:flow.id,leaseRef:flow.leaseRef,runRef:flow.runRef,status:'UNKNOWN_PROCESS',processGuid:null,processId:null,
      confidence:'derived',sourceRefs:[flow.sourceRef],securityConclusion:'NOT_ASSESSED',
      provenance:observedSources.has(flow.provenance)?flow.provenance:'unknown',evidenceTrust:'caller-declared-offline'};
    if(!inScope(flow))return {...base,reason:'SCOPE_MISMATCH'};
    if(flow.natObserved===null)return {...base,reason:'NAT_UNVERIFIED'};
    if(flow.natObserved)return {...base,reason:'NAT_UNMAPPED'};
    if(!observedSources.has(flow.provenance))return {...base,reason:'UNOBSERVED_SOURCE'};
    if(!clockVerified||clock.captureRef!==flow.captureRef||clock.validFromCaptureMs>flow.startMs||clock.validToCaptureMs<flow.endMs)
      return {...base,reason:'CLOCK_UNVERIFIED'};
    if(!coverageVerified||coverage.captureRef!==flow.captureRef)return {...base,reason:'COVERAGE_UNVERIFIED'};
    base.sourceRefs=[...new Set([flow.sourceRef,clock.evidenceRef,coverage.evidenceRef])];
    if(!coverage.eventStreamComplete||coverage.droppedEvents>0||coverage.droppedPackets>0)return {...base,reason:'INCOMPLETE_OBSERVATIONS'};
    const start=flow.startMs+clock.guestMinusCaptureMs-clock.uncertaintyMs;
    const end=flow.endMs+clock.guestMinusCaptureMs+clock.uncertaintyMs;
    if(!time(start)||!time(end))return {...base,reason:'CLOCK_UNVERIFIED'};
    let candidates=(byTuple.get(tupleKey(flow))??[]).filter(e=>e.atMs>=start&&e.atMs<=end);
    base.sourceRefs=[...new Set([...base.sourceRefs,...candidates.map(e=>e.sourceRef)])];
    if(candidates.some(e=>!observedSources.has(e.provenance)))return {...base,reason:'UNOBSERVED_SOURCE'};
    if(candidates.some(e=>e.provenance!==flow.provenance))return {...base,reason:'MIXED_PROVENANCE'};
    if(flow.startNs!==undefined){
      if(candidates.some(e=>e.observedNs===undefined))return {...base,reason:'TIME_PRECISION_UNVERIFIED'};
      const offset=BigInt(clock.guestMinusCaptureMs)*1000000n,error=BigInt(clock.uncertaintyMs)*1000000n;
      const startNs=BigInt(flow.startNs)+offset-error,endNs=BigInt(flow.endNs)+offset+error;
      candidates=candidates.filter(e=>BigInt(e.observedNs)>=startNs&&BigInt(e.observedNs)<=endNs);
    }
    if(!candidates.length||candidates.some(e=>!e.processGuid||e.processId===null||e.processStartMs===null||e.processStartMs>start||e.processEndMs===null||e.processEndMs<end))
      return {...base,reason:'NO_UNIQUE_LIFETIME_MATCH'};
    const identities=new Set(candidates.map(e=>JSON.stringify([e.processGuid,e.processId,e.processStartMs,e.processEndMs])));
    if(identities.size!==1)return {...base,reason:'AMBIGUOUS_PROCESS'};
    return {...base,status:'CORRELATED',reason:'EXACT_TUPLE_AND_BOUNDED_LIFETIME',processGuid:candidates[0].processGuid,
      processId:candidates[0].processId,
      clockUncertaintyMs:clock.uncertaintyMs};
  };
  let bytes=2;
  return freezeJson(flows.map(flow=>{const result=derive(flow);bytes+=Buffer.byteLength(JSON.stringify(result))+1;
    if(bytes>4*1024*1024)fail('Correlation report byte limit exceeded.');return result;}));
}
