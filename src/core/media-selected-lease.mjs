/** Nonactivated selected-item playback admission prototype.
 * No file opens, network route, bytes, public URL, download/copy or bulk read.
 * Trusted owner host must verify separate playback consent, exact selected source,
 * current root grant, recording, and mint/recheck a short revocable range permit.
 */
import {randomBytes} from 'node:crypto';
import {revalidateRecordedMediaSelection} from './media-inventory.mjs';
const id=v=>typeof v==='string'&&/^[A-Za-z0-9_.:-]{1,253}$/.test(v);
const hash=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const rootId=v=>typeof v==='string'&&/^[a-f0-9]{32}$/.test(v);
const exact=(o,keys)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).length===keys.length&&keys.every(k=>Object.hasOwn(o,k));
const MAX_LEASE=30000,MAX_RANGE=4*1024*1024;
const scope='mesh.media.selected-playback/v1';
const deny=()=>Object.freeze({ok:false,code:'selection-unavailable',playable:false});
const freeze=o=>Object.freeze(o);
function validRequest(r){return exact(r,['owner','workspace','nodeId','rootId','sourceId','version','sessionId','start','end'])&&[r.owner,r.workspace,r.nodeId,r.sessionId].every(id)&&rootId(r.rootId)&&hash(r.sourceId)&&hash(r.version)&&Number.isSafeInteger(r.start)&&Number.isSafeInteger(r.end)&&r.start>=0&&r.end>=r.start&&r.end-r.start+1<=MAX_RANGE;}
/** The only input is opaque exact catalog identity/version and one bounded
 * range. Host callbacks are privileged, not obtainable from request data.
 */
export function createSelectedMediaLeasePrototype({lookupRoot,lookupSelection,verifySelectionConsent,issuePermit,verifyPermit,clock=Date.now,io}={}){
 if([lookupRoot,lookupSelection,verifySelectionConsent,issuePermit,verifyPermit,clock].some(fn=>typeof fn!=='function'))throw Error('trusted owner transport unavailable');
 async function context(r,signal){
  if(!validRequest(r))throw Error('invalid selection');signal?.throwIfAborted();
  const root=await lookupRoot({owner:r.owner,workspace:r.workspace,nodeId:r.nodeId,rootId:r.rootId,signal});
  if(!root||root.id!==r.rootId||root.nodeId!==r.nodeId)throw Error('unavailable');
  const record=await lookupSelection({owner:r.owner,workspace:r.workspace,nodeId:r.nodeId,rootId:r.rootId,sourceId:r.sourceId,version:r.version,signal});
  if(record?.sourceId!==r.sourceId||record.version!==r.version)throw Error('unavailable');
  const current=revalidateRecordedMediaSelection(root,record,{io});
  if(current.bytes<=r.end)throw Error('range unavailable');
  const auth=await verifySelectionConsent({...r,scope,rootRevision:current.rootRevision,signal});
  if(auth?.ok!==true||auth.explicitOwnerSelection!==true||auth.currentGrant!==true||auth.scope!==scope||auth.owner!==r.owner||auth.workspace!==r.workspace||auth.nodeId!==r.nodeId||auth.rootId!==r.rootId||auth.sourceId!==r.sourceId||auth.version!==r.version||auth.sessionId!==r.sessionId||auth.rootRevision!==current.rootRevision||!Number.isSafeInteger(auth.expiresAt)||auth.expiresAt<=clock())throw Error('approval unavailable');
  signal?.throwIfAborted();return {current,auth};
 }
 return freeze({
  async prepare(request,{signal}={}){
   try{
    const r=freeze(structuredClone(request)),{current,auth}=await context(r,signal);
    const now=clock(),lease=freeze({...r,scope,rootRevision:current.rootRevision,mime:current.mime,bytes:current.bytes,issuedAt:now,expiresAt:Math.min(now+MAX_LEASE,auth.expiresAt),nonce:randomBytes(16).toString('hex'),copy:false,export:false,bulk:false});
    const permit=await issuePermit(lease,{signal});
    if(!id(permit)||lease.expiresAt<=clock())return deny();
    signal?.throwIfAborted();return freeze({ok:true,qualifiedPrototype:true,playable:false,lease,permitRef:permit,mediaBytesRead:0});
   }catch{return deny();}
  },
  async revalidate(lease,permitRef,{signal}={}){
   try{
    signal?.throwIfAborted();
    const fields=['owner','workspace','nodeId','rootId','sourceId','version','sessionId','start','end','scope','rootRevision','mime','bytes','issuedAt','expiresAt','nonce','copy','export','bulk'];
    if(!exact(lease,fields)||lease.scope!==scope||lease.copy!==false||lease.export!==false||lease.bulk!==false||!id(permitRef)||!Number.isSafeInteger(lease.issuedAt)||!Number.isSafeInteger(lease.expiresAt)||lease.issuedAt>clock()||lease.expiresAt<=clock()||lease.expiresAt-lease.issuedAt>MAX_LEASE||!hash(lease.rootRevision)||!/^[a-f0-9]{32}$/.test(lease.nonce))return deny();
    const r=freeze(Object.fromEntries(fields.slice(0,9).map(k=>[k,lease[k]])));
    if(await verifyPermit(permitRef,lease,{signal})!==true)return deny();
    const {current,auth}=await context(r,signal);
    if(current.rootRevision!==lease.rootRevision||current.mime!==lease.mime||current.bytes!==lease.bytes||lease.expiresAt<=clock()||lease.expiresAt>auth.expiresAt)return deny();
    return freeze({ok:true,qualifiedPrototype:true,playable:false,mediaBytesRead:0});
   }catch{return deny();}
  }
 });
}
