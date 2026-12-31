import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline/promises';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {assertLocalBatchTerminal} from './media-inventory.mjs';
import {discoverVolumeMedia,emptyVolumeRegistry,validateVolumeRegistry,publicVolumeScope,browseVolumeMedia,enrollVolumePlan,revokeVolumeScope} from '../core/media-volume.mjs';
const exec=promisify(execFile),sid=/^[a-f0-9]{32}$/;
function argsOf(argv,allowed){
 const out=Object.create(null);
 for(let i=0;i<argv.length;i++){
  const k=argv[i];if(!Object.hasOwn(allowed,k)||Object.hasOwn(out,k))throw Error('Invalid or repeated option: '+k);
  if(allowed[k]==='boolean')out[k]=true;
  else{const v=argv[++i];if(!v||v.startsWith('--'))throw Error('Missing value: '+k);out[k]=v;}
 }
 return out;
}
async function localConfirmation(prompt,challenge){
 assertLocalBatchTerminal();
 const rl=readline.createInterface({input:process.stdin,output:process.stdout});
 try{return await rl.question(prompt)===challenge;}finally{rl.close();}
}
async function localStorageSample(meshNodeId){
 try{
  const {stdout}=await exec('present',['storage','mounts'],{timeout:90000,maxBuffer:4*1024*1024});
  const rows=JSON.parse(stdout).nodes?.filter(n=>String(n.nodeId)===meshNodeId)??[];
  return rows.length===1?{...rows[0],nodeId:meshNodeId}:null;
 }catch{return null;}
}
export async function mediaVolumeCli(operation,argv,deps={}){
 const mutating=operation==='media-volume-enroll-batch'||operation==='media-volume-revoke';
 const opts=argsOf(argv,operation==='media-volume-browse'?{'--scope-id':'string','--cursor':'string','--limit':'string','--json':'boolean'}:operation==='media-volume-revoke'?{'--scope-id':'string'}:operation==='media-volume-enroll-batch'?{}:{'--json':'boolean'});
 // No prompt, discovery, mount lookup or registry access before owner terminal
 // admission on a state-changing invocation. Fixture deps never exposed in CLI.
 if(mutating&&!deps.approve)assertLocalBatchTerminal();
 let nodeId=deps.nodeId,meshNodeId=deps.meshNodeId;
 if(!nodeId){const {getMeshHostname}=await import('../core/mesh.mjs');nodeId=getMeshHostname()||os.hostname();}
 const ownerUid=deps.ownerUid??process.getuid?.(),home=deps.home??os.homedir(),platform=deps.platform??process.platform,io=deps.io??fs,clock=deps.clock??Date.now;
 if(!Number.isSafeInteger(ownerUid)||ownerUid<=0)throw Error('Verified non-root local owner required');
 const options={nodeId,ownerUid,home,platform,io};
 async function localNode(){
  if(!meshNodeId){
   const {meshStatus}=await import('../core/status.mjs');
   const self=(await meshStatus()).nodes?.filter(n=>n.self===true&&n.id!=null)??[];
   if(self.length!==1)throw Error('Local Mesh identity not verified');
   meshNodeId=String(self[0].id);
  }
  return meshNodeId;
 }
 async function sampleFor(id){return deps.mountSample?deps.mountSample:localStorageSample(id);}
 async function discover(){
  const id=await localNode(),mountSample=await sampleFor(id);
  return discoverVolumeMedia({...options,meshNodeId:id,mountSample},{io,platform,now:clock()});
 }
 if(operation==='media-volume-discover')return discover();
 let store=deps.store;
 if(!store){
  const {default:runtimeConfig}=await import('../core/config.mjs');
  const {PluginStateStore}=await import('../ssss-store.mjs');
  store=new PluginStateStore(path.join(runtimeConfig.globalBrainDir,'config','mesh-private-volume-media-'+nodeId.replace(/[^A-Za-z0-9_.-]/g,'_')+'.json'),'mesh');
 }
 if(operation==='media-volume-enroll-batch'){
  const discovery=await discover(),id=await localNode();
  return enrollVolumePlan(discovery,{...options,meshNodeId:id,store,clock,approve:deps.approve??localConfirmation,refreshMountSample:()=>sampleFor(id)});
 }
 if(operation==='media-volume-revoke'){
  if(!sid.test(opts['--scope-id']||''))throw Error('Invalid enrolled volume scope ID');
  return revokeVolumeScope(opts['--scope-id'],{store,nodeId,ownerUid,approve:deps.approve??localConfirmation});
 }
 const readRegistry=()=>validateVolumeRegistry(store.read(emptyVolumeRegistry()),nodeId,ownerUid);
 const config=readRegistry();
 if(operation==='media-volume-roots'){
  if(!config.scopes.length)return {schema:'mesh.media-volume-roots/v1',nodeId,roots:[],metadataOnly:true};
  const id=await localNode(),mountSample=await sampleFor(id);
  return {schema:'mesh.media-volume-roots/v1',nodeId,metadataOnly:true,roots:readRegistry().scopes.filter(s=>s.meshNodeId===id).map(s=>publicVolumeScope(s,{...options,mountSample,now:clock()}))};
 }
 if(operation==='media-volume-browse'){
  if(!sid.test(opts['--scope-id']||''))throw Error('Invalid enrolled volume scope ID');
  const scope=config.scopes.find(s=>s.id===opts['--scope-id']);if(!scope)throw Error('Unenrolled volume media scope');
  const id=await localNode();if(scope.meshNodeId!==id)throw Error('Wrong Mesh node for volume scope');
  if(opts['--limit']!==undefined&&!/^\d{1,3}$/.test(opts['--limit']))throw Error('Invalid limit');
  const mountSample=await sampleFor(id);
  const stillAuthorized=()=>readRegistry().scopes.some(s=>s.id===scope.id&&JSON.stringify(s)===JSON.stringify(scope));
  if(!stillAuthorized())throw Error('Volume scope revoked or changed');
  try{
    const page=browseVolumeMedia(scope,{...options,mountSample,now:clock(),limit:opts['--limit']===undefined?100:Number(opts['--limit']),cursor:opts['--cursor']});
    if(!stillAuthorized())throw Object.assign(Error('Volume scope revoked or changed'),{code:'scope-revoked'});
    return page;
  }
  catch(e){throw Error('Volume metadata failed: '+(/^[a-zA-Z0-9-]+$/.test(e?.code||'')?e.code:'unknown'));}
 }
 throw Error('Unknown volume media operation');
}
