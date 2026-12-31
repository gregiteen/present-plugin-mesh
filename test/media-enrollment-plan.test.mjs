import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
 createLocalMediaEnrollmentPlan,validateLocalMediaEnrollmentPlan,revalidateLocalMediaEnrollmentPlan,
 composeMediaEnrollmentBatch,validateMediaEnrollmentBatch,reviewMediaEnrollmentApprovalPrototype
} from '../src/core/media-enrollment-plan.mjs';

const now=1700000000000,owner='fixture-owner';
function fixture(t){
 const home=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),'mesh-plan-')));
 t.after(()=>fs.rmSync(home,{recursive:true,force:true}));
 for(const d of ['Music','Music/Album','Movies','Pictures','Pictures/Photos.photoslibrary','Music/backup','github','github/audio'])fs.mkdirSync(path.join(home,d),{recursive:true});
 fs.writeFileSync(path.join(home,'Music','fixture.mp3'),'synthetic bytes never read');
 fs.symlinkSync(path.join(home,'Music','Album'),path.join(home,'Music','link'));
 const io=new Proxy(fs,{get(target,key){if(['readFileSync','createReadStream','readSync','openSync','opendirSync','readdirSync','writeFileSync','mkdirSync'].includes(key))throw Error('unexpected content/tree/write access');return Reflect.get(target,key);}});
 const roots=[{target:path.join(home,'Music'),label:'Music files',kinds:['audio']},{target:path.join(home,'Movies'),label:'Movie files',kinds:['video']},{target:path.join(home,'Pictures'),label:'Picture files',kinds:['image']}];
 const options={home,io,now};
 const create=(meshNodeId='2',nodeId='fixture-node',selected=roots)=>createLocalMediaEnrollmentPlan({meshNodeId,nodeId,roots:selected},options);
 return {home,roots,options,create};
}
const nodeProof=async(receipt,plan)=>({ok:true,signatureVerified:true,meshNodeId:plan.meshNodeId,nodeId:plan.nodeId,planDigest:plan.digest,receiptRef:receipt,expiresAt:plan.expiresAt});
const entry=(plan,receipt='fixture-receipt')=>({plan,observationReceipt:receipt});
function approval(expected,overrides={}){return {ok:true,signatureVerified:true,explicitOwnerApproval:true,oneUseConsumed:true,nodeObservationsVerified:true,owner:expected.owner,action:expected.action,batchDigest:expected.batchDigest,nodeCount:expected.nodeCount,rootCount:expected.rootCount,scope:expected.scope,receiptRef:'fixture-owner-receipt',expiresAt:expected.expiresAt,...overrides};}

test('local read-only plan binds exact directory identities, kinds, expiry and never returns keys or media bytes',t=>{
 const f=fixture(t),plan=f.create();
 assert.equal(plan.schema,'mesh.media-enrollment-plan/v1');assert.equal(plan.roots.length,3);assert.match(plan.digest,/^[a-f0-9]{64}$/);
 assert.deepEqual(plan.scope,{metadataOnly:true,mediaBytes:false,playback:false,copy:false,export:false});
 assert.equal(plan.expiresAt-now,300000);
 assert(plan.roots.every(r=>Number.isSafeInteger(r.dev)&&Number.isSafeInteger(r.ino)));
 assert(!JSON.stringify(plan).includes('cursorKey'));assert(!JSON.stringify(plan).includes('synthetic bytes'));
 assert.deepEqual(validateLocalMediaEnrollmentPlan(plan,{now}),plan);
 assert.equal(revalidateLocalMediaEnrollmentPlan(plan,{...f.options,meshNodeId:'2',nodeId:'fixture-node'}).enrolled,false);
});
test('reject broad home, repo paths, links, backup, packages, overlap, and wrong node',t=>{
 const f=fixture(t);
 for(const target of [f.home,path.join(f.home,'github','audio'),path.join(f.home,'Music','link'),path.join(f.home,'Music','backup'),path.join(f.home,'Pictures','Photos.photoslibrary')]){
  assert.throws(()=>f.create('2','fixture-node',[{target,label:'denied',kinds:['audio']}]));
 }
 assert.throws(()=>f.create('2','fixture-node',[f.roots[0],{target:path.join(f.home,'Music','Album'),label:'overlap',kinds:['audio']}]),e=>e.code==='duplicate-or-overlapping-root');
 assert.throws(()=>f.create('2','fixture-node',[f.roots[0],f.roots[0]]),e=>e.code==='duplicate-or-overlapping-root');
 assert.throws(()=>revalidateLocalMediaEnrollmentPlan(f.create(),{...f.options,meshNodeId:'6',nodeId:'fixture-node'}),e=>e.code==='wrong-node');
});
test('modified plan, expired approval window, changed mount identity fail closed',t=>{
 const f=fixture(t),plan=f.create(),tampered=JSON.parse(JSON.stringify(plan));
 tampered.roots[0].label='Changed';
 assert.throws(()=>validateLocalMediaEnrollmentPlan(tampered,{now}),e=>e.code==='plan-digest-mismatch');
 assert.throws(()=>validateLocalMediaEnrollmentPlan(plan,{now:plan.expiresAt}),e=>e.code==='expired-plan');
 fs.renameSync(path.join(f.home,'Music'),path.join(f.home,'Music-original'));fs.mkdirSync(path.join(f.home,'Music'));
 assert.throws(()=>revalidateLocalMediaEnrollmentPlan(plan,{...f.options,meshNodeId:'2',nodeId:'fixture-node'}),e=>e.code==='root-identity-changed');
});
test('compose exact authenticated node plans; one owner proof binds all nodes and six specific roots only',async t=>{
 const f=fixture(t),a=f.create('2','fixture-a'),b=f.create('6','fixture-b');
 const batch=await composeMediaEnrollmentBatch({owner,plans:[entry(b,'proof-b'),entry(a,'proof-a')]},{verifyNodeObservation:nodeProof,now});
 assert.equal(batch.nodeCount,2);assert.equal(batch.rootCount,6);assert.equal(batch.entries[0].plan.meshNodeId,'2');assert.deepEqual(validateMediaEnrollmentBatch(batch,{now}),batch);
 let calls=0;const reviewed=await reviewMediaEnrollmentApprovalPrototype(batch,'fixture-explicit-owner-approval',{owner,now,verifyAndConsumeApproval:async(receipt,expected)=>{
  assert.equal(receipt,'fixture-explicit-owner-approval');assert.equal(expected.batchDigest,batch.digest);assert.equal(expected.nodeObservations.length,2);assert.equal(expected.rootCount,6);calls++;return approval(expected);
 }});
 assert.equal(calls,1);assert.equal(reviewed.enrolled,false);assert.equal(reviewed.qualifiedPrototype,true);
 assert(!JSON.stringify(reviewed).includes('cursorKey'));assert(!JSON.stringify(reviewed).includes(f.home));
});
test('presence or unsigned/bad node observations cannot compose an approval batch',async t=>{
 const f=fixture(t),a=f.create();
 await assert.rejects(composeMediaEnrollmentBatch({owner,plans:[entry(a)]},{now}),e=>e.code==='node-proof-unavailable');
 for(const change of [{signatureVerified:false},{meshNodeId:'wrong'},{nodeId:'wrong'},{planDigest:'0'.repeat(64)},{expiresAt:now}]){
  await assert.rejects(composeMediaEnrollmentBatch({owner,plans:[entry(a)]},{now,verifyNodeObservation:async(r,p)=>({...await nodeProof(r,p),...change})}),e=>e.code==='node-proof-unverified');
 }
 await assert.rejects(composeMediaEnrollmentBatch({owner,plans:[entry(a),entry(a)]},{now,verifyNodeObservation:nodeProof}),e=>e.code==='duplicate-node');
});
test('explicit owner approval unavailable until trusted Auth verifier; receipt mismatch, broad scope, replay denied',async t=>{
 const f=fixture(t),batch=await composeMediaEnrollmentBatch({owner,plans:[entry(f.create())]},{now,verifyNodeObservation:nodeProof});
 await assert.rejects(reviewMediaEnrollmentApprovalPrototype(batch,'any',{owner,now}),e=>e.code==='owner-proof-unavailable');
 await assert.rejects(reviewMediaEnrollmentApprovalPrototype(batch,'any',{owner:'other-owner',now,verifyAndConsumeApproval:async()=>{throw Error('must not call');}}),e=>e.code==='owner-proof-unavailable');
 for(const change of [{signatureVerified:false},{explicitOwnerApproval:false},{oneUseConsumed:false},{nodeObservationsVerified:false},{owner:'wrong'},{rootCount:4},{batchDigest:'0'.repeat(64)},{scope:{...batch.scope,copy:true}},{expiresAt:now}]){
  await assert.rejects(reviewMediaEnrollmentApprovalPrototype(batch,'any',{owner,now,verifyAndConsumeApproval:async(_,expected)=>approval(expected,change)}),e=>e.code==='owner-proof-unverified');
 }
 let consumed=false;
 const verifyAndConsumeApproval=async(_,expected)=>{if(consumed)throw Error('synthetic replay rejected by owner');consumed=true;return approval(expected);};
 assert.equal((await reviewMediaEnrollmentApprovalPrototype(batch,'one-use',{owner,now,verifyAndConsumeApproval})).enrolled,false);
 await assert.rejects(reviewMediaEnrollmentApprovalPrototype(batch,'one-use',{owner,now,verifyAndConsumeApproval}),e=>e.code==='owner-proof-unverified');
 const tampered=JSON.parse(JSON.stringify(batch));tampered.rootCount++;
 assert.throws(()=>validateMediaEnrollmentBatch(tampered,{now}));
});
test('plan prototype not exposed by live plugin manifest',()=>{
 assert(!fs.readFileSync(new URL('../plugin.json',import.meta.url),'utf8').includes('media-enrollment-plan'));
});
