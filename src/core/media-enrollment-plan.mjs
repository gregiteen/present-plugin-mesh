/**
 * NON-ACTIVATED media root enrollment planning prototype.
 * No CLI/HTTP registration, no store writes, no media byte reads or actual
 * enrollment. Digests bind exact scope but are not owner consent/signatures.
 * The future Mesh/Auth owner must verify observations and consume a real
 * explicit operator approval in existing canonical SSSS state.
 */
import os from 'node:os';
import fs from 'node:fs';
import path from 'node:path';
import {createHash,randomBytes} from 'node:crypto';
import {enrollMediaRoot,publicMediaRoot} from './media-inventory.mjs';

const LOCAL='mesh.media-enrollment-plan/v1',BATCH='mesh.media-enrollment-batch/v1';
const ACTION='mesh.private-media.enroll-metadata/v1',TTL=5*60*1000;
const KIND=new Set(['audio','video','image']),ID=/^[A-Za-z0-9_.:-]{1,253}$/,HASH=/^[a-f0-9]{64}$/;
const exact=(obj,keys)=>obj&&typeof obj==='object'&&!Array.isArray(obj)&&Object.keys(obj).length===keys.length&&keys.every(k=>Object.hasOwn(obj,k));
const fail=code=>{throw Object.assign(new Error(code),{code});};
const need=(ok,code='invalid-plan')=>{if(!ok)fail(code);};
const cmp=(a,b)=>a<b?-1:a>b?1:0;
const freeze=x=>{if(x&&typeof x==='object'){for(const v of Object.values(x))freeze(v);Object.freeze(x);}return x;};
const clone=x=>freeze(JSON.parse(JSON.stringify(x)));
const stable=x=>Array.isArray(x)?'['+x.map(stable).join(',')+']':x&&typeof x==='object'?'{'+Object.keys(x).sort(cmp).map(k=>JSON.stringify(k)+':'+stable(x[k])).join(',')+'}':JSON.stringify(x);
const digest=x=>createHash('sha256').update(stable(x)).digest('hex');
const id=x=>typeof x==='string'&&ID.test(x);
const hash=x=>typeof x==='string'&&HASH.test(x);
const scopeFlags=Object.freeze({metadataOnly:true,mediaBytes:false,playback:false,copy:false,export:false});
const same=(a,b)=>stable(a)===stable(b);
function dates(createdAt,expiresAt,now){
 need(Number.isSafeInteger(createdAt)&&Number.isSafeInteger(expiresAt)&&Number.isSafeInteger(now)&&createdAt<=now+30000&&expiresAt>now&&expiresAt>createdAt&&expiresAt-createdAt<=TTL,'expired-plan');
}
function kindList(kinds){need(Array.isArray(kinds)&&kinds.length>0&&kinds.length<=3&&kinds.every(x=>KIND.has(x))&&new Set(kinds).size===kinds.length);return [...kinds].sort(cmp);}
function targetOf(root){
 need(typeof root.target==='string'&&path.isAbsolute(root.target)&&path.normalize(root.target)===root.target&&root.target.length<=2048&&root.target!=='/');
 need(typeof root.label==='string'&&root.label.trim()===root.label&&root.label.length>0&&root.label.length<=80&&!/[\x00-\x1f\x7f]/.test(root.label));
 need(Number.isSafeInteger(root.dev)&&Number.isSafeInteger(root.ino));
 need(same(root.kinds,kindList(root.kinds)));
 return root;
}
function noOverlap(roots){
 for(let i=0;i<roots.length;i++)for(let j=0;j<i;j++){
  const a=roots[i],b=roots[j];
  need(a.target!==b.target&&!a.target.startsWith(b.target+path.sep)&&!b.target.startsWith(a.target+path.sep)&&!(a.dev===b.dev&&a.ino===b.ino),'duplicate-or-overlapping-root');
 }
}
const rootKeys=['target','label','kinds','dev','ino'];
const localKeys=['schema','action','scope','meshNodeId','nodeId','nonce','createdAt','expiresAt','roots','digest'];
function rootObservation({target,label,kinds},nodeId,{home,io}){
 // Reuse the existing proven local operator directory restrictions and
 // lstat/realpath/mount identity check. Transient random inventory fields are
 // deliberately discarded; no cursor key or root state leaves this function.
 const r=enrollMediaRoot({target,label,allowedKinds:kindList(kinds),nodeId,home,io});
 need(publicMediaRoot(r,io).availability==='available','unavailable-root');
 return {target:r.target,label:r.label,kinds:kindList(r.kinds),dev:r.dev,ino:r.ino};
}
export function createLocalMediaEnrollmentPlan({meshNodeId,nodeId,roots},{home=os.homedir(),io=fs,now=Date.now()}={}){
 need(id(meshNodeId)&&id(nodeId)&&Array.isArray(roots)&&roots.length>0&&roots.length<=16);
 need(Number.isSafeInteger(now));
 const observed=roots.map(r=>{need(exact(r,['target','label','kinds']));return rootObservation(r,nodeId,{home,io});}).sort((a,b)=>cmp(a.target,b.target));
 noOverlap(observed);
 const body={schema:LOCAL,action:ACTION,scope:scopeFlags,meshNodeId,nodeId,nonce:randomBytes(16).toString('hex'),createdAt:now,expiresAt:now+TTL,roots:observed};
 return freeze({...body,digest:digest(body)});
}
export function validateLocalMediaEnrollmentPlan(input,{now=Date.now()}={}){
 need(exact(input,localKeys)&&input.schema===LOCAL&&input.action===ACTION&&same(input.scope,scopeFlags)&&id(input.meshNodeId)&&id(input.nodeId)&&typeof input.nonce==='string'&&/^[a-f0-9]{32}$/.test(input.nonce)&&hash(input.digest));
 dates(input.createdAt,input.expiresAt,now);
 need(Array.isArray(input.roots)&&input.roots.length>0&&input.roots.length<=16);
 const roots=input.roots.map(r=>{need(exact(r,rootKeys));return targetOf(r);});
 need(roots.every((r,i)=>i===0||roots[i-1].target<r.target));
 noOverlap(roots);
 const {digest:reported,...body}=input;need(digest(body)===reported,'plan-digest-mismatch');return clone(input);
}
/** Future node owner must revalidate immediately before mutation, but this
 * prototype only returns evidence/no-write. No remote paths are dereferenced. */
export function revalidateLocalMediaEnrollmentPlan(input,{meshNodeId,nodeId,home=os.homedir(),io=fs,now=Date.now()}={}){
 const plan=validateLocalMediaEnrollmentPlan(input,{now});
 need(plan.meshNodeId===meshNodeId&&plan.nodeId===nodeId,'wrong-node');
 for(const r of plan.roots){
  const observed=rootObservation({target:r.target,label:r.label,kinds:r.kinds},nodeId,{home,io});
  need(same(observed,r),'root-identity-changed');
 }
 return freeze({ok:true,planDigest:plan.digest,meshNodeId,nodeId,rootCount:plan.roots.length,metadataOnly:true,enrolled:false});
}
/**
 * Host-only synthetic prototype. The verifier must independently validate the
 * actual authenticated node observation against its exact plan digest. A
 * caller-supplied JSON record or device presence does not authorize anything.
 */
export async function composeMediaEnrollmentBatch({owner,plans},{verifyNodeObservation,now=Date.now()}={}){
 need(id(owner)&&Array.isArray(plans)&&plans.length>0&&plans.length<=8);
 need(typeof verifyNodeObservation==='function','node-proof-unavailable');
 const seen=new Set(),seenNames=new Set(),entries=[];
 for(const input of plans){
  need(exact(input,['plan','observationReceipt'])&&input.observationReceipt!=null,'node-proof-unavailable');
  const plan=validateLocalMediaEnrollmentPlan(input.plan,{now});
  need(!seen.has(plan.meshNodeId)&&!seenNames.has(plan.nodeId),'duplicate-node');seen.add(plan.meshNodeId);seenNames.add(plan.nodeId);
  let proof;try{proof=await verifyNodeObservation(input.observationReceipt,plan);}catch{fail('node-proof-unverified');}
  need(proof?.ok===true&&proof.signatureVerified===true&&proof.meshNodeId===plan.meshNodeId&&proof.nodeId===plan.nodeId&&proof.planDigest===plan.digest&&id(proof.receiptRef)&&Number.isSafeInteger(proof.expiresAt)&&proof.expiresAt>now,'node-proof-unverified');
  entries.push({plan,observationRef:proof.receiptRef,observationExpiresAt:proof.expiresAt});
 }
 entries.sort((a,b)=>cmp(a.plan.meshNodeId,b.plan.meshNodeId));
 const rootCount=entries.reduce((n,e)=>n+e.plan.roots.length,0);need(rootCount<=40);
 const expiresAt=Math.min(now+TTL,...entries.flatMap(e=>[e.plan.expiresAt,e.observationExpiresAt]));
 dates(now,expiresAt,now);
 const body={schema:BATCH,action:ACTION,scope:scopeFlags,owner,createdAt:now,expiresAt,nodeCount:entries.length,rootCount,entries};
 return freeze({...body,digest:digest(body)});
}
export function validateMediaEnrollmentBatch(input,{now=Date.now()}={}){
 need(exact(input,['schema','action','scope','owner','createdAt','expiresAt','nodeCount','rootCount','entries','digest'])&&input.schema===BATCH&&input.action===ACTION&&same(input.scope,scopeFlags)&&id(input.owner)&&hash(input.digest));
 dates(input.createdAt,input.expiresAt,now);
 need(Array.isArray(input.entries)&&input.entries.length>0&&input.entries.length<=8&&input.nodeCount===input.entries.length);
 let rootCount=0,previous='';const names=new Set();
 for(const e of input.entries){
  need(exact(e,['plan','observationRef','observationExpiresAt'])&&id(e.observationRef)&&Number.isSafeInteger(e.observationExpiresAt)&&e.observationExpiresAt>=input.expiresAt);
  const plan=validateLocalMediaEnrollmentPlan(e.plan,{now});
  need(plan.meshNodeId>previous&&plan.expiresAt>=input.expiresAt&&!names.has(plan.nodeId));names.add(plan.nodeId);previous=plan.meshNodeId;rootCount+=plan.roots.length;
 }
 need(rootCount===input.rootCount&&rootCount<=40);
 const {digest:reported,...body}=input;need(digest(body)===reported,'batch-digest-mismatch');return clone(input);
}
/**
 * Synthetic-only owner admission contract; intentionally no enrollment method.
 * Trusted existing Auth/SSSS owner must check persisted observation receipts,
 * verify the exact explicit operator approval and atomically consume a one-use
 * nonce against this batch, not create a new secret store. No live verifier is
 * supplied or registered. Even a successful fixture means enrolled:false.
 */
export async function reviewMediaEnrollmentApprovalPrototype(batchInput,approvalReceipt,{owner,verifyAndConsumeApproval,now=Date.now()}={}){
 const batch=validateMediaEnrollmentBatch(batchInput,{now});
 need(id(owner)&&batch.owner===owner&&approvalReceipt!=null&&typeof verifyAndConsumeApproval==='function','owner-proof-unavailable');
 const expected=freeze({owner,action:ACTION,batchDigest:batch.digest,nodeCount:batch.nodeCount,rootCount:batch.rootCount,scope:scopeFlags,expiresAt:batch.expiresAt,nodeObservations:batch.entries.map(e=>({meshNodeId:e.plan.meshNodeId,nodeId:e.plan.nodeId,planDigest:e.plan.digest,observationRef:e.observationRef}))});
 let proof;try{proof=await verifyAndConsumeApproval(approvalReceipt,expected);}catch{fail('owner-proof-unverified');}
 need(proof?.ok===true&&proof.signatureVerified===true&&proof.explicitOwnerApproval===true&&proof.oneUseConsumed===true&&proof.nodeObservationsVerified===true&&proof.owner===owner&&proof.action===ACTION&&proof.batchDigest===batch.digest&&proof.nodeCount===batch.nodeCount&&proof.rootCount===batch.rootCount&&same(proof.scope,scopeFlags)&&id(proof.receiptRef)&&Number.isSafeInteger(proof.expiresAt)&&proof.expiresAt>now&&proof.expiresAt<=batch.expiresAt,'owner-proof-unverified');
 return freeze({schema:'mesh.media-enrollment-review/v1',batchDigest:batch.digest,owner,nodeCount:batch.nodeCount,rootCount:batch.rootCount,receiptRef:proof.receiptRef,qualifiedPrototype:true,enrolled:false,metadataOnly:true});
}
