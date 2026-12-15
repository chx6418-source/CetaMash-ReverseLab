// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {loadEngineAssets,reverseLabError,sha256} from './engine-assets.js';
import {hasUniqueEvidenceIds} from './run-contracts.js';

// The trusted host owns worker launch, process identity and durable JSON storage.
export function createReverseLabAnalyzer({engine,maxWorkers=2,timeoutMs=120000,
  verifyOnCreate=true,createReaWorker,probeProcessIdentity,readJsonFile,writeJsonAtomic}={}){
  for(const hook of [createReaWorker,probeProcessIdentity,readJsonFile,writeJsonAtomic]){
    if(typeof hook!=='function')throw new TypeError('Missing trusted ReverseLab host binding.');
  }
  const active=new Set();let closed=false;
  let healthError=null,healthState={status:fs.existsSync(path.join(engine?.root??'','engine-manifest.json'))?'DEGRADED':'PROVIDER_MISSING',
    verification:'pending',checkedAt:null};
  const initialController=new AbortController();
  async function verify(signal){
    try{const assets=await loadEngineAssets(engine,{signal});healthError=null;healthState={status:'ENGINE_READY',version:assets.version,
      assetDigest:assets.assetDigest,verification:'last-complete-integrity-check',checkedAt:Date.now()};return assets;}
    catch(error){if(!signal?.aborted){healthError=error;healthState={status:error.code==='REVERSELAB_ENGINE_MISSING'?'PROVIDER_MISSING':'DEGRADED',
      code:error.code??'REVERSELAB_ENGINE_IDENTITY',verification:'failed',checkedAt:Date.now()};}throw error;}
  }
  let initialVerification=verifyOnCreate?verify(initialController.signal).catch(()=>null):null;
  const analyzer={
    health(){return {...healthState,...(closed?{status:'STOPPING'}:{}),active:active.size};},
    async ready(){
      if(!initialVerification&&!closed&&healthState.verification==='pending')initialVerification=verify(initialController.signal).catch(()=>null);
      await initialVerification;if(healthError)throw healthError;return analyzer.health();
    },
    analyze({target,artifactRoot,taskId=null,workspaceId=null,identity=null,operationId=null,signal,validateOutput,source,protocolMode}){
      if(typeof validateOutput!=='function')throw new TypeError('A host scope validator is required.');
      if(closed)return Promise.reject(reverseLabError('REVERSELAB_STOPPING','ReverseLab is stopping.'));
      if(active.size>=maxWorkers)return Promise.reject(reverseLabError('REVERSELAB_CAPACITY','ReverseLab Worker capacity is full; retry after an active analysis settles.'));
      const controller=new AbortController(),deadline=AbortSignal.timeout(timeoutMs);
      const combined=AbortSignal.any([controller.signal,deadline,...(signal?[signal]:[])]);
      const run={controller,worker:null,done:null};
      const coreProcess={pid:process.pid,...probeProcessIdentity(process.pid)};
      active.add(run);
      run.done=(async()=>{
        const analysisRunId=crypto.randomUUID(),startedAt=new Date().toISOString();
        const binding=source?{app:source.app,sourceDigest:source.sourceDigest}:{};
        const statePath=path.join(artifactRoot,'run-state.json');
        let receipt,processRecord=null,created=false,phase='prepare',cleanup='not_started';
        function state(status,extra={}){
          writeJsonAtomic(statePath,{schemaVersion:1,runId:analysisRunId,operationKey:'p1:static',taskId,workspaceId,identity,
            operationId,coreProcess,process:processRecord,...binding,startedAt,phase,status,cleanup,...extra});
        }
        function advance(next){
          combined.throwIfAborted();
          phase=next;
          state('running');
        }
        async function closeWorker(){
          const worker=run.worker;
          run.worker=null;
          if(!worker)return;
          try{await worker.close();cleanup='confirmed';}
          catch(error){cleanup=worker.exited===true?'confirmed':'unconfirmed';throw error;}
        }
        try{
          combined.throwIfAborted();
          if(!fs.statSync(target).isDirectory())throw reverseLabError('REVERSELAB_TARGET_INVALID','P1 expects an extracted JavaScript application directory.');
          validateOutput();
          try{fs.mkdirSync(artifactRoot,{mode:0o700});}catch(error){if(error.code==='EEXIST')throw reverseLabError('REVERSELAB_OUTPUT_EXISTS','Analysis output already exists; choose a fresh run path.');throw error;}
          created=true;
          advance('verify');
          const assets=await verify(combined);
          validateOutput();
          writeJsonAtomic(path.join(artifactRoot,'run-start.json'),{schemaVersion:1,analysisRunId,taskId,workspaceId,
            identity,operationId,coreProcess,...binding,startedAt,engineVersion:assets.version,assetDigest:assets.assetDigest,status:'PREPARING'});
          advance('launch');
          cleanup='unconfirmed';
          run.worker=createReaWorker({assets,runRoot:artifactRoot,signal:combined,timeoutMs,onProcessStart({pid}){
            processRecord={pid,identity:probeProcessIdentity(pid).identity??null};
          }});
          cleanup='pending';
          advance('initialize');
          await run.worker.initialize();
          advance('capabilities');
          const tools=await run.worker.listTools();
          if(!tools.tools.some(t=>t.name==='analyze_javascript_application'))throw reverseLabError('REVERSELAB_CAPABILITY_MISSING','Pinned REA tool is absent.');
          advance('analysis');
          const analysis=await run.worker.callTool('analyze_javascript_application',{input_path:target,format:'directory',detail:'summary'});
          writeJsonAtomic(path.join(artifactRoot,'analysis-result.json'),analysis);
          // Always use the upstream file export: complete bundles may exceed MCP delivery budgets.
          const bundlePath=path.join(artifactRoot,'evidence-bundle.json');
          validateOutput();
          advance('export');
          const exported=await run.worker.callTool('export_evidence_bundle',{path:bundlePath,overwrite:false});
          writeJsonAtomic(path.join(artifactRoot,'export-result.json'),exported);
          if(exported.isError||!fs.existsSync(bundlePath))throw reverseLabError('REVERSELAB_EVIDENCE_FAILED','REA did not export its original Evidence bundle.');
          advance('evidence');
          const bundle=readJsonFile(bundlePath),records=bundle.records??[];
          const primary=hasUniqueEvidenceIds(records)&&records.find(r=>r.operation==='analyze_javascript_application');
          if(!primary)throw reverseLabError('REVERSELAB_ANALYSIS_FAILED','No uniquely identified REA analysis evidence exists. Raw diagnostics were retained.');
          if(analysis.isError){const text=JSON.stringify(analysis);if(!/response.{0,20}(?:large|budget)|(?:large|budget).{0,20}response|overflow/i.test(text))
            throw reverseLabError('REVERSELAB_ANALYSIS_FAILED','REA returned a non-delivery error; raw result and bundle retained.');}
          combined.throwIfAborted();validateOutput();
          receipt={schemaVersion:source?2:1,analysisRunId,taskId,workspaceId,...binding,startedAt,engineVersion:assets.version,assetDigest:assets.assetDigest,
            workerPid:run.worker.pid,targetSha256:primary.subject?.digest?.sha256??null,evidenceIds:records.map(r=>r.evidence_id),
            bundlePath,rawProtocolPath:run.worker.rawProtocolPath,indexPath:path.join(artifactRoot,'index.json'),
            bundleSha256:sha256(fs.readFileSync(bundlePath)),status:analysis.isError?'COMPLETED_DELIVERY_LIMIT':'COMPLETED'};
          // Worker exit is part of successful completion. Commit marker is written only afterwards.
          advance('close');
          const finishedWorker=run.worker;
          await closeWorker();
          combined.throwIfAborted();validateOutput();
          if(protocolMode){
            advance('archive');
            receipt.protocol=finishedWorker.archive(protocolMode);
          }
          phase='commit';
          receipt.endedAt=new Date().toISOString();
          state('succeeded',{endedAt:receipt.endedAt,protocolSha256:receipt.protocol?.sha256});
          writeJsonAtomic(receipt.indexPath,receipt);return receipt;
        }catch(error){
          const timeout=combined.aborted&&deadline.aborted&&combined.reason===deadline.reason;
          const status=timeout?'timed_out':combined.aborted?'cancelled':'failed';
          const failure=timeout?reverseLabError('REVERSELAB_TIMEOUT','Analysis timed out.'):
            combined.aborted?reverseLabError('REVERSELAB_CANCELLED','Analysis cancelled.'):error;
          const reason=/^[A-Z][A-Z0-9_]{1,70}$/.test(failure?.code??'')?failure.code:'REVERSELAB_ANALYSIS_FAILED';
          try{await closeWorker();}catch{/* Keep the primary error and the independently observed exit state. */}
          if(created){
            try{state(status,{reason,endedAt:new Date().toISOString()});}
            catch{/* A storage failure cannot replace the original error. No index was committed. */}
          }
          throw failure;
        }finally{
          active.delete(run);
        }
      })();
      return run.done;
    },
    async stop(){
      for(const run of active)run.controller.abort(reverseLabError('REVERSELAB_CANCELLED','Plugin stop requested; analysis artifacts are retained.'));
      await Promise.allSettled([...active].map(run=>run.done));
    },
    async close(){closed=true;initialController.abort();await analyzer.stop();await initialVerification;}
  };
  return analyzer;
}
