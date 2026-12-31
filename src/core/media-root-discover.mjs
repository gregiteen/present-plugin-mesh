/** Bounded metadata-only proposals, never enrollment or recursive pre-consent file walks.
 * Storage's local mount observation is authoritative for protection classes.
 * No arbitrary path input in the public CLI. The host selects its own mount sample.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {safeName,safeMediaEntryName,recognizedMediaDirectory,enrollMediaRoot} from './media-inventory.mjs';
import {createLocalMediaEnrollmentPlan} from './media-enrollment-plan.mjs';
const MAX_ENTRIES=2048,MAX_MOUNTS=16,MAX_ROOTS=16,MAX_AGE=120000;
const deny=code=>{throw Object.assign(Error(code),{code});};
export function localMountEligible(m,pools,platform){
 if(!m||m.kind!=='filesystem'||!['music-only','unclassified'].includes(m.protection)||typeof m.source!=='string'||typeof m.path!=='string'||!/^\/dev\/[A-Za-z0-9_./-]+$/.test(m.source))return false;
 const p=m.path;
 if(!/^\/(?:Volumes|mnt)\/[^/]+$/.test(p)&&!/^\/media\/[^/]+\/[^/]+$/.test(p))return false;
 if(!p.split('/').slice(1).every(safeName)||p.split('/').some(x=>/backup|time.?machine|\.localsnapshots|install|recovery/i.test(x)))return false;
 // macOS unclassified disk-image/non-APFS rows cannot be distinguished from
 // external user storage using df alone. Require independently observed APFS
 // data volume (or Storage's positive music-only class). No guessing.
 if(platform==='darwin'&&m.protection!=='music-only'){
  const v=pools.flatMap(x=>Array.isArray(x.volumes)?x.volumes:[]).find(v=>v.id===m.volumeId&&m.source==='/dev/'+v.device);
  if(!v||!Array.isArray(v.roles)||v.roles.length!==0)return false;
 }
 return true;
}
function canonicalDir(target,io){
 if(!path.isAbsolute(target)||target!==path.normalize(target)||target.length>2048)deny('unsafe-directory');
 let p=path.parse(target).root;
 for(const n of target.slice(p.length).split(path.sep).filter(Boolean)){
  if(!safeName(n))deny('excluded-path');
  p=path.join(p,n);const s=io.lstatSync(p);if(!s.isDirectory()||s.isSymbolicLink())deny('unsafe-directory');
 }
 if(io.realpathSync(target)!==target)deny('unsafe-directory');
 return io.lstatSync(target);
}
function recognizedChildren(parent,io,limit){
 const before=canonicalDir(parent,io);const dir=io.opendirSync(parent),matches=[];let visits=0,truncated=false;
 try{
  for(let x;(x=dir.readSync())!==null;){
   if(++visits>limit){truncated=true;break;}
   if(!x.isDirectory()||x.isSymbolicLink()||!safeMediaEntryName(x.name))continue;
   const kinds=recognizedMediaDirectory(x.name);if(kinds)matches.push({name:x.name,kinds});
  }
 }finally{dir.closeSync();}
 const after=canonicalDir(parent,io);
 if(before.dev!==after.dev||before.ino!==after.ino||before.mtimeMs!==after.mtimeMs||before.ctimeMs!==after.ctimeMs)deny('directory-changed');
 return {matches:matches.sort((a,b)=>a.name.localeCompare(b.name)),visits:Math.min(visits,limit),truncated,dev:before.dev};
}
export function discoverMediaRoots({nodeId,meshNodeId,mountSample,home=os.homedir()},{io=fs,now=Date.now(),platform=process.platform,maxEntries=MAX_ENTRIES}={}){
 if(typeof nodeId!=='string'||!nodeId||typeof meshNodeId!=='string'||!meshNodeId||!Number.isInteger(maxEntries)||maxEntries<1||maxEntries>MAX_ENTRIES)deny('invalid-discovery');
 const at=Date.parse(mountSample?.observedAt);
 const trustedMounts=Array.isArray(mountSample?.mounts)&&mountSample?.mounts.length<=1024&&Number.isFinite(at)&&now-at<=MAX_AGE&&at-now<=30000&&mountSample?.nodeId===meshNodeId&&['observed','partial'].includes(mountSample?.state);
 const eligible=trustedMounts?mountSample.mounts.filter(m=>localMountEligible(m,Array.isArray(mountSample.pools)?mountSample.pools:[],platform)).sort((a,b)=>a.path.localeCompare(b.path)):[];
 const containers=[{path:home,kinds:null,origin:'home'},...eligible.slice(0,MAX_MOUNTS).map(m=>({path:m.path,kinds:m.protection==='music-only'?['audio']:null,origin:'local-volume'}))];
 let visited=0,truncated=eligible.length>MAX_MOUNTS,unread=0,skipped=0;
 const candidates=[],seen=new Set();
 for(const container of containers){
  if(visited>=maxEntries){truncated=true;break;}
  let row;try{row=recognizedChildren(container.path,io,maxEntries-visited);}catch{unread++;continue;}
  visited+=row.visits;truncated ||= row.truncated;
  for(const child of row.matches){
   const kinds=container.kinds?child.kinds.filter(k=>container.kinds.includes(k)):child.kinds;if(!kinds.length)continue;
   try{
    const target=path.join(container.path,child.name);
    const root=enrollMediaRoot({target,label:child.name,allowedKinds:kinds,nodeId,home,io});
    // Never follow mount boundaries or alias the same root/inode.
    if(root.dev!==row.dev){skipped++;continue;}
    const identity=root.dev+':'+root.ino;
    if(seen.has(identity)){skipped++;continue;}seen.add(identity);
    candidates.push({target:root.target,label:root.label,kinds:root.kinds,origin:container.origin});
   }catch{skipped++;}
  }
 }
 candidates.sort((a,b)=>a.target<b.target?-1:a.target>b.target?1:0);
 if(candidates.length>MAX_ROOTS)truncated=true;
 let plan=null;const selected=candidates.slice(0,MAX_ROOTS);
 // A truncated scan may be reviewed but no deceptively complete plan is issued:
 // owner can narrow/continue via a future explicitly approved node plan.
 if(selected.length&&!truncated)plan=createLocalMediaEnrollmentPlan({nodeId,meshNodeId,roots:selected.map(({target,label,kinds})=>({target,label,kinds}))},{home,io,now});
 return {schema:'mesh.media-root-discovery/v1',nodeId,meshNodeId,metadataOnly:true,mediaBytesRead:0,enrolled:false,coverage:truncated||unread||!trustedMounts?'partial':'bounded-direct-media-folders',mountState:trustedMounts?'observed':'unavailable',eligibleVolumes:eligible.length,visitedEntries:visited,unreadContainers:unread,skippedCandidates:skipped,truncated,candidates:selected,plan,photosLibrary:{state:'os-authorization-required',provider:'PhotoKit',packageTraversal:false}};
}
