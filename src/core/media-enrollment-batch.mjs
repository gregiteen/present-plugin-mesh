/** Local owner terminal enrollment only. No remote signing, route or automated
 * confirmation. One native SSSS CAS commits all exact fresh proposed roots
 * plus replay receipt, or rejects the batch without partial enrollment.
 */
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import {createLocalMediaEnrollmentPlan,validateLocalMediaEnrollmentPlan,revalidateLocalMediaEnrollmentPlan} from './media-enrollment-plan.mjs';
import {enrollMediaRoot,validateInventory,publicMediaRoot} from './media-inventory.mjs';
const MAX_RECEIPTS=128,MAX_ROOTS=100;
const empty=()=>({schema:'mesh.media-roots/v1',roots:[]});
const fail=code=>{throw Object.assign(Error(code),{code});};
const need=(v,code)=>{if(!v)fail(code);};
const freeze=x=>{if(x&&typeof x==='object'){for(const v of Object.values(x))freeze(v);Object.freeze(x);}return x;};
const hash=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const sameKinds=(a,b)=>[...a].sort().join(',')===[...b].sort().join(',');
const sameRoot=(a,b)=>a.target===b.target&&a.dev===b.dev&&a.ino===b.ino&&sameKinds(a.kinds,b.kinds);
const overlaps=(a,b)=>a.target===b.target||a.target.startsWith(b.target+path.sep)||b.target.startsWith(a.target+path.sep)||(a.dev===b.dev&&a.ino===b.ino);
export function validateBatchReceipts(config){
 const entries=config.batchReceipts??[];need(Array.isArray(entries)&&entries.length<=MAX_RECEIPTS,'invalid-batch-receipts');
 const seen=new Set();
 for(const e of entries){
  need(e&&Object.keys(e).length===3&&hash(e.digest)&&!seen.has(e.digest)&&Number.isSafeInteger(e.expiresAt)&&Number.isSafeInteger(e.consumedAt)&&e.consumedAt<e.expiresAt,'invalid-batch-receipts');seen.add(e.digest);
 }
 return entries;
}
function currentRegistry(store,nodeId){
 const config=validateInventory(store.read(empty()),nodeId);
 validateBatchReceipts(config);
 // Native PluginStateStore read pins the exact canonical revision. No
 // unversioned adapter and no fresh read after approval that would reset CAS.
 need(store.version===null||hash(store.version),'native-cas-required');
 need(typeof store.write==='function','native-cas-required');
 return freeze({config:structuredClone(config),version:store.version});
}
/** Filter exact already authorized roots before a prompt, while refusing any
 * changed mount/overlap. Rebuild and revalidate the exact missing subset only.
 */
export function prepareLocalMediaBatch(discovery,{store,nodeId,meshNodeId,home=os.homedir(),io=fs,clock=Date.now}={}){
 need(discovery?.schema==='mesh.media-root-discovery/v1'&&discovery.enrolled===false&&!discovery.truncated&&discovery.plan,'fresh-complete-discovery-required');
 const original=validateLocalMediaEnrollmentPlan(discovery.plan,{now:clock()});
 revalidateLocalMediaEnrollmentPlan(original,{nodeId,meshNodeId,home,io,now:clock()});
 const snapshot=currentRegistry(store,nodeId);
 const missing=[];let already=0;
 for(const planned of original.roots){
  const matches=snapshot.config.roots.filter(r=>overlaps(r,planned));
  if(matches.length===1&&sameRoot(matches[0],planned)){already++;continue;}
  need(matches.length===0,'duplicate-or-overlapping-root');
  missing.push(planned);
 }
 if(!missing.length)return Object.freeze({plan:null,already,snapshot,coverage:discovery.coverage});
 const plan=createLocalMediaEnrollmentPlan({nodeId,meshNodeId,roots:missing.map(({target,label,kinds})=>({target,label,kinds}))},{home,io,now:clock()});
 for(const r of plan.roots)need(missing.some(m=>sameRoot(r,m)),'root-identity-changed');
 return Object.freeze({plan,already,snapshot,coverage:discovery.coverage});
}
export function formatLocalBatchConfirmation(plan,already=0,coverage='bounded-direct-media-folders'){
 const lines=['Authorize metadata-only inventory on '+plan.nodeId+' (Mesh '+plan.meshNodeId+'):',...plan.roots.map(r=>'  '+r.target+' ['+r.kinds.join(', ')+'] mount device '+r.dev+' inode '+r.ino),'Discovery coverage: '+coverage,'Already authorized, unchanged: '+already,'No file contents, copies, export or playback.','Expires '+new Date(plan.expiresAt).toISOString(),'Exact plan SHA-256: '+plan.digest];
 return lines.join('\n')+'\nType ENROLL '+plan.digest+' to approve all listed folders: ';
}
/** Only the local interactive owner adapter calls this function; tests use a
 * synthetic native registry and explicit fixture approval. No public CLI flag
 * can inject a confirmation, path, plan file or root state.
 */
export async function commitLocalMediaBatch(prepared,{store,nodeId,meshNodeId,approve,home=os.homedir(),io=fs,clock=Date.now}={}){
 const {plan,snapshot,already,coverage}=prepared??{};
 need(snapshot&&(snapshot.version===null||hash(snapshot.version))&&store.version===snapshot.version,'registry-changed');
 const config=validateInventory(snapshot.config,nodeId),receipts=validateBatchReceipts(config);
 if(plan===null)return Object.freeze({schema:'mesh.media-batch-enrollment/v1',enrolled:[],already,metadataOnly:true,changed:false});
 need(typeof approve==='function','local-confirmation-required');
 const checked=validateLocalMediaEnrollmentPlan(plan,{now:clock()});
 need(!receipts.some(r=>r.digest===checked.digest),'plan-replayed');
 need(config.roots.length+checked.roots.length<=MAX_ROOTS,'root-limit');
 need(checked.roots.every(p=>!config.roots.some(r=>overlaps(r,p))),'duplicate-or-overlapping-root');
 revalidateLocalMediaEnrollmentPlan(checked,{nodeId,meshNodeId,home,io,now:clock()});
 const challenge='ENROLL '+checked.digest;
 need(await approve(formatLocalBatchConfirmation(checked,already,coverage),challenge)===true,'enrollment-cancelled');
 // Recheck every path/mount and deadline after human confirmation. Do not
 // reread the store here: a concurrent revoke/change must conflict on CAS.
 revalidateLocalMediaEnrollmentPlan(checked,{nodeId,meshNodeId,home,io,now:clock()});
 const roots=checked.roots.map(p=>enrollMediaRoot({target:p.target,label:p.label,allowedKinds:p.kinds,nodeId,home,io}));
 need(roots.every((r,i)=>sameRoot(r,checked.roots[i])),'root-identity-changed');
 const consumedAt=clock();
 need(consumedAt<checked.expiresAt&&store.version===snapshot.version,'registry-changed');
 const activeReceipts=receipts.filter(r=>r.expiresAt>consumedAt);
 need(activeReceipts.length<MAX_RECEIPTS,'receipt-limit');
 const next={...config,roots:[...config.roots,...roots],batchReceipts:[...activeReceipts,{digest:checked.digest,expiresAt:checked.expiresAt,consumedAt}]};
 validateInventory(next,nodeId);validateBatchReceipts(next);
 let result;try{result=store.write(next);}catch{fail('registry-cas-rejected');}
 need(result?.success===true,'registry-commit-unconfirmed');
 return Object.freeze({schema:'mesh.media-batch-enrollment/v1',enrolled:roots.map(r=>publicMediaRoot(r,io)),already,metadataOnly:true,changed:true,planDigest:checked.digest});
}
