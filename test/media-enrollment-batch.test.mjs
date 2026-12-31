import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {discoverMediaRoots} from '../src/core/media-root-discover.mjs';
import {enrollMediaRoot,browseMediaRoot} from '../src/core/media-inventory.mjs';
import {prepareLocalMediaBatch,commitLocalMediaBatch} from '../src/core/media-enrollment-batch.mjs';
import {mediaInventoryCli,assertLocalBatchTerminal} from '../src/cli/media-inventory.mjs';
import {PluginStateStore} from '../src/ssss-store.mjs';
const empty=()=>({schema:'mesh.media-roots/v1',roots:[]});
function fixture(t){
 const dir=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'mesh-batch-fixture-'));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const home=path.join(dir,'home');fs.mkdirSync(home);for(const n of ['Music','Movies','Photos'])fs.mkdirSync(path.join(home,n));
 fs.writeFileSync(path.join(home,'Music','fixture.mp3'),'test');
 const storePath=path.join(dir,'registry','media.json'),store=new PluginStateStore(storePath,'mesh'),nodeId='fixture.node',meshNodeId='fixture.1';let now=Date.now();
 const clock=()=>now,options={home,store,nodeId,meshNodeId,clock};
 const mountSample={nodeId:meshNodeId,state:'observed',observedAt:new Date(now).toISOString(),mounts:[],pools:[]};
 const discover=()=>discoverMediaRoots({nodeId,meshNodeId,home,mountSample},{now});
 return {dir,home,storePath,store,options,discover,mountSample,advance:n=>now+=n,other:()=>new PluginStateStore(storePath,'mesh')};
}
test('one actual native CAS event atomically persists exact new roots and replay receipt, existing roots preserved; catalog indexes without import',async t=>{
 const f=fixture(t),old=enrollMediaRoot({...f.options,target:path.join(f.home,'Music'),label:'Existing music',allowedKinds:['audio']});
 f.store.read(empty());f.store.write({...empty(),roots:[old]});
 const plan=prepareLocalMediaBatch(f.discover(),f.options);assert.equal(plan.already,1);assert.equal(plan.plan.roots.length,2);
 let prompts=0;const result=await commitLocalMediaBatch(plan,{...f.options,approve:async (text,challenge)=>{prompts++;assert.equal(challenge,'ENROLL '+plan.plan.digest);assert.ok(text.includes(plan.plan.digest)&&text.includes(path.join(f.home,'Photos'))&&text.includes('mount device')&&text.includes('inode'));assert.ok(!text.includes(old.cursorKey));return true;}});
 assert.equal(prompts,1);assert.equal(result.enrolled.length,2);assert.equal(result.metadataOnly,true);assert.equal(result.changed,true);assert.ok(!JSON.stringify(result).includes(f.home));
 const fresh=f.other();const current=fresh.read(empty());assert.equal(current.roots.length,3);assert.deepEqual(current.roots[0],old);assert.deepEqual(current.batchReceipts.map(r=>r.digest),[plan.plan.digest]);
 assert.equal(browseMediaRoot(current.roots[0]).items[0].title,'fixture.mp3');
 const next=prepareLocalMediaBatch(f.discover(),{...f.options,store:fresh});assert.equal(next.plan,null);assert.equal(next.already,3);
 assert.equal((await commitLocalMediaBatch(next,{...f.options,store:fresh,approve:async()=>{throw Error('unexpected prompt');}})).changed,false);
});
test('native CAS conflicts on concurrent enrollment/revocation, preserving unrelated mutation and rejecting whole batch',async t=>{
 const f=fixture(t),old=enrollMediaRoot({...f.options,target:path.join(f.home,'Music'),label:'Music',allowedKinds:['audio']});
 f.store.read(empty());f.store.write({...empty(),roots:[old]});
 const prepared=prepareLocalMediaBatch(f.discover(),f.options);
 await assert.rejects(commitLocalMediaBatch(prepared,{...f.options,approve:async()=>{
  const other=f.other(),state=other.read(empty());other.write({...state,roots:[]});return true;
 }}),/registry-cas-rejected/);
 assert.deepEqual(f.other().read(empty()).roots,[]);
 assert.equal(f.other().read(empty()).batchReceipts,undefined);
});
test('decline, stale expiry, changed inode or symlink after approval all deny entire batch',async t=>{
 const f=fixture(t);
 let plan=prepareLocalMediaBatch(f.discover(),f.options);
 await assert.rejects(commitLocalMediaBatch(plan,{...f.options,approve:async()=>false}),/enrollment-cancelled/);
 assert.deepEqual(f.other().read(empty()),empty());
 await assert.rejects(commitLocalMediaBatch(plan,{...f.options,approve:async()=>{f.advance(300001);return true;}}),/expired-plan/);
 f.advance(-300001);plan=prepareLocalMediaBatch(f.discover(),f.options);
 await assert.rejects(commitLocalMediaBatch(plan,{...f.options,approve:async()=>{fs.renameSync(path.join(f.home,'Movies'),path.join(f.home,'replaced'));fs.mkdirSync(path.join(f.home,'Movies'));return true;}}),/root-identity-changed/);
 plan=prepareLocalMediaBatch(f.discover(),f.options);
 await assert.rejects(commitLocalMediaBatch(plan,{...f.options,approve:async()=>{fs.rmdirSync(path.join(f.home,'Movies'));fs.symlinkSync(path.join(f.home,'replaced'),path.join(f.home,'Movies'));return true;}}),/unsafe-directory/);
 assert.deepEqual(f.other().read(empty()),empty());
});
test('replay remains denied after root revocation, duplicate/changed scope refuses fresh batch',async t=>{
 const f=fixture(t);const prepared=prepareLocalMediaBatch(f.discover(),f.options);
 await commitLocalMediaBatch(prepared,{...f.options,approve:async()=>true});
 const other=f.other(),state=other.read(empty());other.write({...state,roots:[]});
 const replayStore=f.other(),replayConfig=replayStore.read(empty());
 await assert.rejects(commitLocalMediaBatch({...prepared,snapshot:{config:replayConfig,version:replayStore.version}},{...f.options,store:replayStore,approve:async()=>{throw Error('replay prompted');}}),/plan-replayed/);
 assert.equal(f.other().read(empty()).roots.length,0);
 const old=enrollMediaRoot({...f.options,target:path.join(f.home,'Photos'),label:'Photos image only',allowedKinds:['image']});
 const other2=f.other(),s=other2.read(empty());other2.write({...s,roots:[old]});
 assert.throws(()=>prepareLocalMediaBatch(f.discover(),{...f.options,store:other2}),/duplicate-or-overlapping-root/);
});
test('noninteractive, SSH, wrong OS console or pseudo-terminal outside native terminal rejected before registry reads; no flags to bypass',async t=>{
 const f=fixture(t),base={stdin:{isTTY:true},stdout:{isTTY:true},env:{},platform:'darwin',uid:501,consoleUid:501,hasNativeTerminalAncestor:true};
 assert.doesNotThrow(()=>assertLocalBatchTerminal(base));
 for(const bad of [{stdin:{isTTY:false}},{stdout:{isTTY:false}},{env:{SSH_CONNECTION:'x'}},{env:{SSH_TTY:'x'}},{env:{TMUX:'x'}},{platform:'linux'},{uid:0},{consoleUid:502},{hasNativeTerminalAncestor:false}]){
  assert.throws(()=>assertLocalBatchTerminal({...base,...bad}));
 }
 const noStore={read(){throw Error('registry touched');},write(){throw Error('registry touched');}};
 await assert.rejects(mediaInventoryCli('media-root-enroll-batch',[],{store:noStore}),/local interactive owner terminal|local Mac owner/);
 for(const flag of ['--yes','--plan-file','--confirm','--path'])await assert.rejects(mediaInventoryCli('media-root-enroll-batch',[flag],{store:noStore}),/Invalid or repeated option/);
 assert.deepEqual(f.other().read(empty()),empty());
});
test('actual owner CLI handler fixture does one explicit challenge for generated plan and writes real native registry; no path/plan args',async t=>{
 const f=fixture(t);let called=0;
 const result=await mediaInventoryCli('media-root-enroll-batch',[],{nodeId:f.options.nodeId,meshNodeId:f.options.meshNodeId,store:f.store,home:f.home,mountSample:f.mountSample,batchOptions:{clock:f.options.clock},discoveryOptions:{now:f.options.clock()},approveBatch:async(prompt,challenge)=>{called++;assert.ok(prompt.includes(challenge));return true;}});
 assert.equal(called,1);assert.equal(result.enrolled.length,3);assert.equal(f.other().read(empty()).roots.length,3);
});
