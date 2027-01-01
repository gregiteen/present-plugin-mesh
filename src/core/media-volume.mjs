/** Separate exact local owner-approved media-only volume scope.
 * Registry never accepted by generic VFS or dedicated media-root operations.
 * Discovery examines mount/root stat only; approved recursive pages examine
 * directory metadata and regular media-extension file stats, never file bytes.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {performance} from 'node:perf_hooks';
import {createHash,createHmac,createCipheriv,createDecipheriv,randomBytes} from 'node:crypto';
import {safeName,mediaFormatForName,isProtectedInfrastructureName} from './media-inventory.mjs';
import {localMountEligible} from './media-root-discover.mjs';
export const VOLUME_POLICY='mesh.media-volume-metadata/v1';
const SCHEMA='mesh.media-volume-roots/v1',PLAN='mesh.media-volume-plan/v1';
const MAX_SCOPES=16,MAX_RECEIPTS=128,TTL=300000,MAX_DEPTH=32,MAX_DIR_ENTRIES=50000,MAX_DIRS=12,MAX_VISITS=1000,MAX_PAGE_MS=2000;
const types=['audio','image','video'],scopeFlags=Object.freeze({metadataOnly:true,mediaBytes:false,playback:false,copy:false,export:false,genericVfs:false});
const protectedDir=/^(?:system|library|applications|application support|users|shared|private|private data|credentials?|auth|authentication|secrets?|passwords?|keychains?|mail|messages|security|config(?:uration)?|settings|node_modules|bower_components|vendor|target|build|dist|deriveddata|package-caches|caches?|tmp|temp|temporary items|lost\+found|recovery|backup(?:s)?|backup archives|timemachine|time machine|system volume information|recycle bin|desktop.ini|docker|containers?|virtual machines|vm|proc|sys|dev|etc|var|log(?:s)?|__pycache__)$/i;
const protectedParts=/(?:^|[ _.-])(?:credential(?:s)?|password(?:s)?|secret(?:s)?|keychain(?:s)?|auth(?:entication)?|backup(?:s)?|time[-_ ]?machine|mail|messages)(?:$|[ _.-])/i;
const packages=/\.(?:aplibrary|lrdata|lrcat|fcpbundle|imovielibrary|backupbundle|xcodeproj|xcworkspace|kext|docker|vmwarevm|pvm|vbox|vmdk|photoslibrary|photolibrary|musiclibrary|tvlibrary|logicx|band|sparsebundle|backupdb|app|bundle|framework|plugin|pkg|mbox)$/i;
export const volumeExclusions=Object.freeze(['hidden files and internals (.git etc.)','backup/Time Machine and system volumes','other users or shared/private directories','credential/auth/keychain/mail/messages and configuration','Photos and application/project packages','node_modules, build/dist, model/package caches and virtual machines','symlinks, special files, nested mounts and hard-linked media','nonmedia file contents (never opened)']);
const fail=code=>{throw Object.assign(Error(code),{code});};
const need=(v,c='invalid-volume-scope')=>{if(!v)fail(c);};
const hash=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v),sid=v=>typeof v==='string'&&/^[a-f0-9]{32}$/.test(v),id=v=>typeof v==='string'&&/^[A-Za-z0-9_.:-]{1,253}$/.test(v);
const exact=(v,keys)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
const cmp=(a,b)=>a<b?-1:a>b?1:0;
const stable=x=>Array.isArray(x)?'['+x.map(stable).join(',')+']':x&&typeof x==='object'?'{'+Object.keys(x).sort(cmp).map(k=>JSON.stringify(k)+':'+stable(x[k])).join(',')+'}':JSON.stringify(x);
const digest=x=>createHash('sha256').update(stable(x)).digest('hex');
const hmac=(key,x)=>createHmac('sha256',Buffer.from(key,'hex')).update(stable(x)).digest('hex');
const same=(a,b)=>stable(a)===stable(b);
const freeze=x=>{if(x&&typeof x==='object'){for(const v of Object.values(x))freeze(v);Object.freeze(x);}return x;};
const stamp=s=>[s.dev,s.ino,s.mtimeMs,s.ctimeMs].join(':');
export const safeVolumeEntryName=n=>safeName(n)&&!isProtectedInfrastructureName(n)&&!protectedDir.test(n)&&!protectedParts.test(n)&&!packages.test(n);
function rootPathSafe(target){
 return typeof target==='string'&&path.isAbsolute(target)&&target===path.normalize(target)&&target!=='/'&&target.length<=2048&&target.split(path.sep).filter(Boolean).every(safeName);
}
function canonicalRoot(target,io){
 need(rootPathSafe(target),'unsafe-root');
 let current=path.parse(target).root;
 for(const n of target.slice(current.length).split(path.sep).filter(Boolean)){
  current=path.join(current,n);const st=io.lstatSync(current);need(st.isDirectory()&&!st.isSymbolicLink(),'unsafe-root');
 }
 need(io.realpathSync(target)===target,'unsafe-root');return io.lstatSync(target);
}
function freshSample(sample,node,now){
 return sample?.nodeId===node&&['observed','partial'].includes(sample?.state)&&Array.isArray(sample?.mounts)&&sample.mounts.length<=1024&&Number.isFinite(Date.parse(sample.observedAt))&&now-Date.parse(sample.observedAt)<=120000&&Date.parse(sample.observedAt)-now<=30000;
}
function observeVolume({target,origin,home,ownerUid,mountSample,meshNodeId,platform,now,io}){
 const s=canonicalRoot(target,io);
 let mount=null,kinds=types;
 if(origin==='owner-home'){
  need(target===home&&Number.isSafeInteger(ownerUid)&&ownerUid>0&&s.uid===ownerUid,'owner-home-unverified');
  // The user home is the only internal data-volume subtree we authorize.
  // Never enumerate the primary system mount or other users.
  const data=freshSample(mountSample,meshNodeId,now)?mountSample.mounts.find(m=>m.path==='/System/Volumes/Data'&&m.kind==='filesystem'):null;
  mount=data?{path:data.path,source:data.source,volumeId:data.volumeId??null,protection:data.protection}:null;
 }else if(origin==='local-volume'){
  need(freshSample(mountSample,meshNodeId,now),'mount-observation-unavailable');
  const rows=mountSample.mounts.filter(m=>m.path===target&&localMountEligible(m,mountSample.pools??[],platform));
  need(rows.length===1,'mount-ineligible');
  const m=rows[0];mount={path:m.path,source:m.source,volumeId:m.volumeId??null,protection:m.protection};
  kinds=m.protection==='music-only'?['audio']:types;
 }else fail('invalid-origin');
 return {target,origin,label:origin==='owner-home'?'Owner home':path.basename(target),kinds:[...kinds],dev:s.dev,ino:s.ino,ownerUid,mount};
}
const observationKeys=['target','origin','label','kinds','dev','ino','ownerUid','mount'];
function validateObservation(o){
 need(exact(o,observationKeys)&&rootPathSafe(o.target)&&['owner-home','local-volume'].includes(o.origin)&&typeof o.label==='string'&&o.label.length>0&&o.label.length<=255&&safeName(o.label)&&Array.isArray(o.kinds)&&o.kinds.length>0&&o.kinds.every((k,i)=>types.includes(k)&&(i===0||o.kinds[i-1]<k))&&Number.isSafeInteger(o.dev)&&Number.isSafeInteger(o.ino)&&Number.isSafeInteger(o.ownerUid)&&o.ownerUid>0);
 if(o.origin==='local-volume')need(exact(o.mount,['path','source','volumeId','protection'])&&o.mount.path===o.target&&['unclassified','music-only'].includes(o.mount.protection)&&typeof o.mount.source==='string'&&/^\/dev\/[A-Za-z0-9_./-]+$/.test(o.mount.source));
 else need(o.mount===null||exact(o.mount,['path','source','volumeId','protection']));
 return o;
}
export function discoverVolumeMedia({nodeId,meshNodeId,home=os.homedir(),ownerUid=process.getuid?.(),mountSample},{io=fs,platform=process.platform,now=Date.now()}={}){
 need(id(nodeId)&&id(meshNodeId)&&Number.isSafeInteger(ownerUid)&&ownerUid>0);
 const fresh=freshSample(mountSample,meshNodeId,now),candidates=[],skips={protectedOrUnqualified:0,unavailable:0};
 const add=(target,origin)=>{try{const o=observeVolume({target,origin,home,ownerUid,mountSample,meshNodeId,platform,now,io});if(!candidates.some(x=>x.dev===o.dev&&x.ino===o.ino))candidates.push(o);}catch{skips.unavailable++;}};
 add(home,'owner-home');
 if(fresh)for(const m of mountSample.mounts){
  if(localMountEligible(m,mountSample.pools??[],platform))add(m.path,'local-volume');
  else if(typeof m.path==='string'&&/^\/(?:Volumes|mnt|media)\//.test(m.path))skips.protectedOrUnqualified++;
 }
 candidates.sort((a,b)=>cmp(a.target,b.target));
 const truncated=candidates.length>MAX_SCOPES;
 let plan=null;
 if(candidates.length&&!truncated){
  const body={schema:PLAN,policy:VOLUME_POLICY,scope:scopeFlags,nodeId,meshNodeId,ownerUid,createdAt:now,expiresAt:now+TTL,nonce:randomBytes(16).toString('hex'),roots:candidates};
  plan=freeze({...body,digest:digest(body)});
 }
 return freeze({schema:'mesh.media-volume-discovery/v1',metadataOnly:true,mediaBytesRead:0,scannedEntries:0,enrolled:false,nodeId,meshNodeId,mountState:fresh?'observed':'unavailable',coverage:fresh&&!truncated&&!skips.unavailable?'eligible-local-data':'partial',skips,truncated,candidates:candidates.slice(0,MAX_SCOPES),plan,exclusions:volumeExclusions,photosLibrary:'os-authorization-required',spotlight:'not-used-before-consent'});
}
function validatePlan(p,{nodeId,meshNodeId,ownerUid,now}){
 need(exact(p,['schema','policy','scope','nodeId','meshNodeId','ownerUid','createdAt','expiresAt','nonce','roots','digest'])&&p.schema===PLAN&&p.policy===VOLUME_POLICY&&same(p.scope,scopeFlags)&&p.nodeId===nodeId&&p.meshNodeId===meshNodeId&&p.ownerUid===ownerUid&&Number.isSafeInteger(p.createdAt)&&p.createdAt<=now&&Number.isSafeInteger(p.expiresAt)&&p.expiresAt>now&&p.expiresAt-p.createdAt<=TTL&&sid(p.nonce)&&hash(p.digest)&&Array.isArray(p.roots)&&p.roots.length>0&&p.roots.length<=MAX_SCOPES,'invalid-or-expired-volume-plan');
 let last='';const seen=new Set();
 for(const r of p.roots){validateObservation(r);need(r.ownerUid===ownerUid&&r.target>last&&!seen.has(r.dev+':'+r.ino));last=r.target;seen.add(r.dev+':'+r.ino);}
 const {digest:d,...body}=p;need(digest(body)===d,'volume-plan-digest-mismatch');return freeze(structuredClone(p));
}
export const emptyVolumeRegistry=()=>({schema:SCHEMA,scopes:[],receipts:[]});
export function validateVolumeRegistry(config,nodeId,ownerUid){
 need(exact(config,['schema','scopes','receipts'])&&config.schema===SCHEMA&&Array.isArray(config.scopes)&&config.scopes.length<=MAX_SCOPES&&Array.isArray(config.receipts)&&config.receipts.length<=MAX_RECEIPTS);
 const ids=new Set(),targets=new Set();
 for(const s of config.scopes){
  need(exact(s,['id','cursorKey','nodeId','meshNodeId','policy','enrolledAt','observation'])&&sid(s.id)&&!ids.has(s.id)&&hash(s.cursorKey)&&s.nodeId===nodeId&&id(s.meshNodeId)&&s.policy===VOLUME_POLICY&&typeof s.enrolledAt==='string');
  validateObservation(s.observation);need(s.observation.ownerUid===ownerUid&&!targets.has(s.observation.target));
  ids.add(s.id);targets.add(s.observation.target);
 }
 const consumed=new Set();
 for(const r of config.receipts){need(exact(r,['digest','expiresAt','consumedAt'])&&hash(r.digest)&&!consumed.has(r.digest)&&Number.isSafeInteger(r.expiresAt)&&Number.isSafeInteger(r.consumedAt)&&r.consumedAt<r.expiresAt);consumed.add(r.digest);}
 return config;
}
const scopeRevision=s=>hmac(s.cursorKey,[s.id,s.nodeId,s.meshNodeId,s.policy,s.enrolledAt,s.observation]);
function currentObservation(scope,opts){
 const r=scope.observation;
 const actual=observeVolume({target:r.target,origin:r.origin,...opts,meshNodeId:scope.meshNodeId});
 // Home data observation may be unavailable at scan time; require explicit
 // same mount stat; external volume identity and protection must reverify.
 need(same(actual,r),'mount-identity-changed');return actual;
}
export function publicVolumeScope(s,opts){
 let availability='available';try{currentObservation(s,opts);}catch(e){availability=e.code==='ENOENT'?'offline':e.code==='mount-identity-changed'?'changed':'unavailable';}
 return {id:s.id,scopeId:s.id,nodeId:s.nodeId,label:s.observation.label,kinds:s.observation.kinds,scopeKind:'volume-media-only',rootRevision:scopeRevision(s),availability,enrolledAt:s.enrolledAt};
}
function registrySnapshot(store,nodeId,ownerUid){
 const config=validateVolumeRegistry(store.read(emptyVolumeRegistry()),nodeId,ownerUid);
 need(store.version===null||hash(store.version),'native-cas-required');
 return {config:freeze(structuredClone(config)),version:store.version};
}
export async function enrollVolumePlan(discovery,{store,nodeId,meshNodeId,ownerUid,home,platform=process.platform,io=fs,clock=Date.now,approve,refreshMountSample}={}){
 need(discovery?.schema==='mesh.media-volume-discovery/v1'&&!discovery.truncated&&discovery.plan&&typeof approve==='function'&&typeof refreshMountSample==='function','fresh-volume-plan-required');
 const p=validatePlan(discovery.plan,{nodeId,meshNodeId,ownerUid,now:clock()}),snapshot=registrySnapshot(store,nodeId,ownerUid);
 need(!snapshot.config.receipts.some(r=>r.digest===p.digest),'volume-plan-replayed');
 const roots=[],already=[];
 for(const r of p.roots){
  const sameTarget=snapshot.config.scopes.filter(s=>s.observation.target===r.target||s.observation.dev===r.dev&&s.observation.ino===r.ino);
  if(sameTarget.length){need(sameTarget.length===1&&same(sameTarget[0].observation,r),'volume-scope-changed');already.push(r);continue;}
  roots.push(r);
 }
 if(!roots.length)return {schema:'mesh.media-volume-enrollment/v1',changed:false,enrolled:[],already:already.length,metadataOnly:true};
 need(snapshot.config.scopes.length+roots.length<=MAX_SCOPES,'scope-limit');
 const body={...p,roots};delete body.digest;const plan=freeze({...body,digest:digest(body)});
 const show=['Authorize recursive media METADATA ONLY on this owner node. No generic VFS, file contents, copy or playback.',...roots.map(r=>'  '+r.target+' ['+r.kinds.join(', ')+'] device '+r.dev+' inode '+r.ino+(r.mount?.volumeId?' volume '+r.mount.volumeId:'')),'Exclusions: '+volumeExclusions.join('; '),'Coverage: '+discovery.coverage,'Expires '+new Date(plan.expiresAt).toISOString(),'Exact SHA-256 '+plan.digest].join('\n');
 need(await approve(show+'\nType ENROLL '+plan.digest+': ','ENROLL '+plan.digest)===true,'enrollment-cancelled');
 const mountSample=await refreshMountSample(),now=clock();validatePlan(plan,{nodeId,meshNodeId,ownerUid,now});
 for(const r of roots){const check=observeVolume({target:r.target,origin:r.origin,home,ownerUid,mountSample,meshNodeId,platform,now,io});need(same(check,r),'mount-identity-changed');}
 need(store.version===snapshot.version,'registry-changed');need(!snapshot.config.receipts.some(r=>r.digest===plan.digest),'volume-plan-replayed');
 const receipts=snapshot.config.receipts.filter(r=>r.expiresAt>now);need(receipts.length<MAX_RECEIPTS,'receipt-limit');
 const scopes=roots.map(observation=>({id:randomBytes(16).toString('hex'),cursorKey:randomBytes(32).toString('hex'),nodeId,meshNodeId,policy:VOLUME_POLICY,enrolledAt:new Date(now).toISOString(),observation}));
 const next={schema:SCHEMA,scopes:[...snapshot.config.scopes,...scopes],receipts:[...receipts,{digest:plan.digest,expiresAt:plan.expiresAt,consumedAt:now}]};
 validateVolumeRegistry(next,nodeId,ownerUid);let receipt;try{receipt=store.write(next);}catch{fail('registry-cas-rejected');}need(receipt?.success===true,'registry-commit-unconfirmed');
 return {schema:'mesh.media-volume-enrollment/v1',changed:true,enrolled:scopes.map(s=>publicVolumeScope(s,{home,ownerUid,mountSample,platform,now,io})),already:already.length,metadataOnly:true};
}
export async function revokeVolumeScope(scopeId,{store,nodeId,ownerUid,approve}){
 need(sid(scopeId)&&typeof approve==='function');const snapshot=registrySnapshot(store,nodeId,ownerUid),scope=snapshot.config.scopes.find(s=>s.id===scopeId);need(scope,'scope-unavailable');
 need(await approve('Revoke volume media metadata scope '+scope.observation.label+'? Type REVOKE '+scopeId+': ','REVOKE '+scopeId)===true,'revocation-cancelled');
 need(store.version===snapshot.version,'registry-changed');let result;try{result=store.write({...snapshot.config,scopes:snapshot.config.scopes.filter(s=>s.id!==scopeId)});}catch{fail('registry-cas-rejected');}need(result?.success===true,'registry-commit-unconfirmed');return {revoked:scopeId};
}
function inspectDir(scope,relative,io){
 const r=scope.observation,root=canonicalRoot(r.target,io);need(root.dev===r.dev&&root.ino===r.ino,'mount-identity-changed');
 let current=r.target,st=root;
 if(relative){
  need(relative.length<=2048&&relative.split('/').every(safeVolumeEntryName),'excluded-path');
  for(const part of relative.split('/')){
   current=path.join(current,part);st=io.lstatSync(current);need(st.isDirectory()&&!st.isSymbolicLink()&&st.dev===r.dev,'unsafe-directory');
  }
 }
 need(io.realpathSync(current)===current,'unsafe-directory');return {target:current,s:st};
}
function cursorEncode(scope,frames,gaps){
 const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',Buffer.from(scope.cursorKey,'hex'),iv);
 c.setAAD(Buffer.from(scopeRevision(scope)));const body=Buffer.concat([c.update(JSON.stringify({frames,gaps}),'utf8'),c.final()]);return [iv,c.getAuthTag(),body].map(b=>b.toString('base64url')).join('.');
}
function cursorDecode(scope,token){
 if(!token)return {frames:[{relative:'',after:null,stamp:null}],gaps:0};
 try{
  need(typeof token==='string'&&token.length<=140000,'invalid-cursor');
  const parts=token.split('.');need(parts.length===3&&parts.every(x=>/^[A-Za-z0-9_-]+$/.test(x)),'invalid-cursor');
  const [iv,tag,body]=parts.map(x=>Buffer.from(x,'base64url'));need(iv.length===12&&tag.length===16&&[iv,tag,body].every((b,i)=>b.toString('base64url')===parts[i]),'invalid-cursor');
  const c=createDecipheriv('aes-256-gcm',Buffer.from(scope.cursorKey,'hex'),iv);c.setAAD(Buffer.from(scopeRevision(scope)));c.setAuthTag(tag);
  const x=JSON.parse(Buffer.concat([c.update(body),c.final()]).toString());need(exact(x,['frames','gaps'])&&Number.isSafeInteger(x.gaps)&&x.gaps>=0&&Array.isArray(x.frames)&&x.frames.length>=1&&x.frames.length<=MAX_DEPTH,'invalid-cursor');
  for(const [i,f] of x.frames.entries())need(exact(f,['relative','after','stamp'])&&typeof f.relative==='string'&&f.relative.length<=2048&&(!f.relative||f.relative.split('/').every(safeVolumeEntryName))&&(f.after===null||safeVolumeEntryName(f.after))&&(f.stamp===null||typeof f.stamp==='string')&&(!i?f.relative==='':f.relative===[x.frames[i-1].relative,x.frames[i-1].after].filter(Boolean).join('/')),'invalid-cursor');
  return x;
 }catch{fail('invalid-cursor');}
}
function directoryNames(scope,relative,io,deadline,clock){
 const pre=inspectDir(scope,relative,io),dir=io.opendirSync(pre.target),names=[];let count=0;
 try{
  need(stamp(inspectDir(scope,relative,io).s)===stamp(pre.s),'directory-changed');
  for(let e;(e=dir.readSync())!==null;){
   if(++count>MAX_DIR_ENTRIES)fail('directory-too-large');
   if(clock()>deadline)fail('directory-budget');
   if(safeVolumeEntryName(e.name)&&!e.isSymbolicLink()&&(e.isDirectory()||e.isFile()&&mediaFormatForName(e.name)))names.push({name:e.name,directory:e.isDirectory()});
  }
 }finally{dir.closeSync();}
 const post=inspectDir(scope,relative,io);need(stamp(pre.s)===stamp(post.s),'directory-changed');names.sort((a,b)=>cmp(a.name,b.name));return {names,stamp:stamp(pre.s)};
}
function recordFor(scope,relative,s,format){
 const sourceId=hmac(scope.cursorKey,[relative,s.dev,s.ino]),rootRevision=scopeRevision(scope),version=hmac(scope.cursorKey,[rootRevision,sourceId,s.dev,s.ino,s.size,s.mtimeMs,s.ctimeMs]);
 return {sourceId,version,rootRevision,scopeId:scope.id,nodeId:scope.nodeId,relative,dev:s.dev,ino:s.ino,bytes:s.size,mtimeMs:s.mtimeMs,ctimeMs:s.ctimeMs,kind:format[0],mime:format[1]};
}
/** Metadata-only filesystem walker; no file opens. Stored owner scope and a
 * fresh verified local Storage sample are required for each page.
 */
export function browseVolumeMedia(scope,{limit=100,cursor=null,home=os.homedir(),ownerUid=process.getuid?.(),mountSample,platform=process.platform,now=Date.now(),io=fs,clock=()=>performance.now(),recordSelection,maxPageMs=MAX_PAGE_MS}={}){
 need(Number.isInteger(limit)&&limit>0&&limit<=500&&Number.isInteger(maxPageMs)&&maxPageMs>0&&maxPageMs<=MAX_PAGE_MS,'invalid-limit');
 const opts={home,ownerUid,mountSample,platform,now,io},pub=publicVolumeScope(scope,opts),out={schema:'mesh.media-volume-inventory/v1',scopeId:scope.id,rootId:scope.id,nodeId:scope.nodeId,rootRevision:pub.rootRevision,availability:pub.availability,metadataOnly:true,mediaBytesRead:0,items:[],nextCursor:null,exhausted:false,complete:false,gaps:0,visitedEntries:0,visitedDirectories:0,mimeBasis:'extension'};
 if(pub.availability!=='available')return out;
 const state=cursorDecode(scope,cursor),frames=state.frames;let gaps=state.gaps;
 for(const f of frames)if(f.stamp!==null&&stamp(inspectDir(scope,f.relative,io).s)!==f.stamp)fail('stale-cursor');
 const deadline=clock()+maxPageMs,cache=new Map();
 while(frames.length&&out.items.length<limit&&out.visitedEntries<MAX_VISITS&&clock()<deadline){
  const f=frames.at(-1);let list=cache.get(f.relative);
  if(!list){
   if(out.visitedDirectories>=MAX_DIRS)break;
   try{
    const x=directoryNames(scope,f.relative,io,deadline,clock);
    if(f.stamp!==null&&f.stamp!==x.stamp)fail('stale-cursor');f.stamp=x.stamp;
    list={...x,index:f.after===null?0:x.names.findIndex(e=>cmp(e.name,f.after)>0)};if(list.index<0)list.index=list.names.length;
    cache.set(f.relative,list);out.visitedDirectories++;
   }catch(e){
    if(e.code==='directory-budget'){if(out.visitedDirectories===0)out.blocked='directory-budget';break;}
    if(['EACCES','EPERM','directory-too-large'].includes(e.code)){gaps++;frames.pop();continue;}
    throw e;
   }
  }
  if(list.index>=list.names.length){frames.pop();continue;}
  const entry=list.names[list.index++];f.after=entry.name;out.visitedEntries++;
  const relative=[f.relative,entry.name].filter(Boolean).join('/');
  if(relative.length>2048){gaps++;continue;}
  const parent=inspectDir(scope,f.relative,io);need(stamp(parent.s)===f.stamp,'directory-changed');
  let s;try{s=io.lstatSync(path.join(parent.target,entry.name));}catch(e){if(e.code==='ENOENT')fail('directory-changed');if(['EACCES','EPERM'].includes(e.code)){gaps++;continue;}throw e;}
  need(stamp(inspectDir(scope,f.relative,io).s)===f.stamp,'directory-changed');
  if(s.isSymbolicLink()||s.dev!==scope.observation.dev)continue;
  if(s.isDirectory()){
   if(frames.length>=MAX_DEPTH){gaps++;continue;}frames.push({relative,after:null,stamp:null});
  }else if(s.isFile()&&s.nlink===1){
   const format=mediaFormatForName(entry.name);
   if(!format||!scope.observation.kinds.includes(format[0]))continue;
   const record=recordFor(scope,relative,s,format);
   out.items.push({id:record.sourceId,version:record.version,title:entry.name,kind:format[0],mime:format[1],bytes:s.size,modifiedAt:s.mtime.toISOString(),availability:'available'});
   if(typeof recordSelection==='function')recordSelection(freeze(record));
  }
 }
 out.gaps=gaps;out.exhausted=frames.length===0;out.complete=out.exhausted&&gaps===0;out.nextCursor=out.exhausted||out.blocked?null:cursorEncode(scope,frames,gaps);return out;
}

/** Selected-source metadata revalidation for a separately approved playback
 * lease. The locator comes only from trusted local catalog recording, not
 * a user path, and this function never opens file contents or issues bytes.
 */
export function revalidateRecordedVolumeSelection(scope,record,opts){
 currentObservation(scope,opts);
 need(record?.scopeId===scope.id&&record.nodeId===scope.nodeId&&record.rootRevision===scopeRevision(scope)&&typeof record.relative==='string'&&record.relative.length<=2048&&record.relative.split('/').every(safeVolumeEntryName),'selection-unavailable');
 const io=opts.io??fs,parts=record.relative.split('/'),name=parts.pop(),parent=inspectDir(scope,parts.join('/'),io),target=path.join(parent.target,name),s=io.lstatSync(target);
 need(s.isFile()&&!s.isSymbolicLink()&&s.nlink===1&&s.dev===scope.observation.dev&&io.realpathSync(target)===target,'selection-unavailable');
 need(stamp(inspectDir(scope,parts.join('/'),io).s)===stamp(parent.s),'directory-changed');
 const format=mediaFormatForName(name);need(format&&scope.observation.kinds.includes(format[0]),'selection-unavailable');
 const actual=recordFor(scope,record.relative,s,format);need(same(actual,record),'selection-changed');return freeze(actual);
}
