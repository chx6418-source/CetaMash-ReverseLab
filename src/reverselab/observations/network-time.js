// SPDX-License-Identifier: GPL-3.0-only
// Exact source precision is retained. Milliseconds are only an outward rounded
// interval for the existing correlator, never a replacement for source time.
export function parseUtcNanoseconds(value){
  if(typeof value!=='string')return null;
  const m=/^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.(\d{1,9}))?(Z|([+-])(\d\d):(\d\d))$/.exec(value);
  if(!m)return null;
  const parts=m.slice(1,7).map(Number),hours=Number(m[10]??0),minutes=Number(m[11]??0);
  if(parts[3]>23||parts[4]>59||parts[5]>59||hours>23||minutes>59)return null;
  const ms=Date.parse(m[1]+'-'+m[2]+'-'+m[3]+'T'+m[4]+':'+m[5]+':'+m[6]+'.000Z');
  if(!Number.isFinite(ms))return null;
  const d=new Date(ms),actual=[d.getUTCFullYear(),d.getUTCMonth()+1,d.getUTCDate(),d.getUTCHours(),d.getUTCMinutes(),d.getUTCSeconds()];
  if(parts.some((v,i)=>v!==actual[i]))return null;
  return BigInt(ms)*1000000n+BigInt((m[7]??'').padEnd(9,'0'))-BigInt(hours*60+minutes)*60000000000n*(m[9]==='-'?-1n:1n);
}
export function parseEpochNanoseconds(value){
  if(typeof value!=='string'||value.length>40||!/^(?:0|[1-9]\d*)(?:\.\d{1,9})?$/.test(value))return null;
  const [seconds,fraction='']=value.split('.');return BigInt(seconds)*1000000000n+BigInt(fraction.padEnd(9,'0'));
}
export function millisecondBounds(ns){
  if(typeof ns!=='bigint'||ns<0n)return null;
  const floor=ns/1000000n,ceil=(ns+999999n)/1000000n;
  if(ceil>BigInt(Number.MAX_SAFE_INTEGER))return null;
  return {floorMs:Number(floor),ceilMs:Number(ceil)};
}
