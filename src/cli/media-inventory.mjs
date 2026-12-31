import path from 'node:path';
import readline from 'node:readline/promises';
import os from 'node:os';
import {execFile,execFileSync} from 'node:child_process';
import fs from 'node:fs';
import {promisify} from 'node:util';
import {discoverMediaRoots} from '../core/media-root-discover.mjs';
import {prepareLocalMediaBatch,commitLocalMediaBatch} from '../core/media-enrollment-batch.mjs';
const exec=promisify(execFile);
// The host adapter is loaded only for the actual Present CLI invocation.
import { enrollMediaRoot, validateInventory, publicMediaRoot, browseMediaRoot } from '../core/media-inventory.mjs';

const idPattern=/^[a-f0-9]{32}$/;
const empty=()=>({schema:'mesh.media-roots/v1',roots:[]});
function argsOf(argv, allowed) {
  const result=Object.create(null);
  for(let i=0;i<argv.length;i++){
    const key=argv[i];
    if(!Object.hasOwn(allowed,key)||Object.hasOwn(result,key))throw new Error('Invalid or repeated option: '+key);
    if(allowed[key]==='boolean')result[key]=true;
    else {
      const value=argv[++i];if(!value||value.startsWith('--'))throw new Error('Missing value: '+key);
      result[key]=value;
    }
  }
  return result;
}
async function terminalApproval(prompt) {
  if(!process.stdin.isTTY||!process.stdout.isTTY)throw new Error('Enrollment requires a local interactive operator terminal; no web or scripted enrollment.');
  // SSH sessions and detached execution are not operator-enrollment surfaces.
  if(process.env.SSH_CONNECTION||process.env.SSH_TTY)throw new Error('Enroll media on the local operator terminal.');
  const rl=readline.createInterface({input:process.stdin,output:process.stdout});
  try{return (await rl.question(prompt))==='ENROLL';}finally{rl.close();}
}

export function assertLocalBatchTerminal({stdin=process.stdin,stdout=process.stdout,env=process.env,platform=process.platform,uid=process.getuid?.(),consoleUid,hasNativeTerminalAncestor}={}){
 if(!stdin.isTTY||!stdout.isTTY||env.SSH_CONNECTION||env.SSH_TTY||env.SSH_CLIENT||env.TMUX||env.STY)throw Error('Batch enrollment requires the local interactive owner terminal.');
 if(platform!=='darwin'||!Number.isInteger(uid)||uid===0)throw Error('Local console owner cannot be verified on this platform.');
 const actualConsoleUid=consoleUid??fs.statSync('/dev/console').uid;
 const actualAncestor=hasNativeTerminalAncestor??nativeTerminalAncestor();
 if(actualConsoleUid!==uid||!actualAncestor)throw Error('Batch enrollment requires the signed-in local Mac owner in Terminal.');
}
function nativeTerminalAncestor(){
 let pid=process.ppid;
 try{
  for(let i=0;i<16&&pid>1;i++){
   const row=execFileSync('/bin/ps',['-ww','-p',String(pid),'-o','ppid=','-o','comm='],{encoding:'utf8',timeout:1000}).trim();
   const m=row.match(/^(\d+)\s+(.+)$/);if(!m)return false;
   if(/\/(?:Terminal\.app\/Contents\/MacOS\/Terminal|iTerm\.app\/Contents\/MacOS\/iTerm2?)$/.test(m[2]))return true;
   if(/(?:^|\/)sshd(?:$|:)/.test(m[2]))return false;
   pid=Number(m[1]);
  }
 }catch{}
 return false;
}
async function batchTerminalApproval(prompt,challenge){
 assertLocalBatchTerminal();
 const rl=readline.createInterface({input:process.stdin,output:process.stdout});
 try{return (await rl.question(prompt))===challenge;}finally{rl.close();}
}
export async function mediaInventoryCli(operation,argv,deps={}) {
  if(operation==='media-root-enroll-batch'){
    argsOf(argv,{});
    if(!deps.approveBatch)assertLocalBatchTerminal();
  }
  let nodeId=deps.nodeId,store=deps.store;
  if(!nodeId){const {getMeshHostname}=await import('../core/mesh.mjs');nodeId=getMeshHostname()||os.hostname();}
  if(operation==='media-root-discover'){
    argsOf(argv,{'--json':'boolean'});
    let meshNodeId=deps.meshNodeId,mountSample=deps.mountSample;
    if(!meshNodeId){
      const {meshStatus}=await import('../core/status.mjs');
      const self=(await meshStatus()).nodes?.filter(n=>n.self===true&&n.id!=null)??[];
      if(self.length!==1)throw Error('Local Mesh identity not verified');
      meshNodeId=String(self[0].id);
    }
    if(!mountSample){
      try{
        const {stdout}=await exec('present',['storage','mounts'],{timeout:90000,maxBuffer:4*1024*1024});
        const rows=JSON.parse(stdout).nodes?.filter(n=>String(n.nodeId)===meshNodeId)??[];
        if(rows.length===1)mountSample={...rows[0],nodeId:meshNodeId};
      }catch{/* home candidates remain available, external coverage unknown */}
    }
    return discoverMediaRoots({nodeId,meshNodeId,mountSample,home:deps.home??os.homedir()},{...(deps.discoveryOptions??{})});
  }
  if(!store){
    const {default:runtimeConfig}=await import('../core/config.mjs');
    const {PluginStateStore}=await import('../ssss-store.mjs');
    store=new PluginStateStore(path.join(runtimeConfig.globalBrainDir,'config','mesh-private-media-'+nodeId.replace(/[^A-Za-z0-9_.-]/g,'_')+'.json'),'mesh');
  }
  const read=()=>validateInventory(store.read(empty()),nodeId);
  if(operation==='media-root-enroll-batch'){
    const discovery=await mediaInventoryCli('media-root-discover',['--json'],{...deps,nodeId});
    const options={store,nodeId,meshNodeId:discovery.meshNodeId,home:deps.home??os.homedir(),...(deps.batchOptions??{})};
    const prepared=prepareLocalMediaBatch(discovery,options);
    return commitLocalMediaBatch(prepared,{...options,approve:deps.approveBatch??batchTerminalApproval});
  }
  if(operation==='media-roots'){
    argsOf(argv,{'--json':'boolean'});
    return {schema:'mesh.media-roots/v1',nodeId,roots:read().roots.map(root=>publicMediaRoot(root))};
  }
  if(operation==='media-browse'){
    const opts=argsOf(argv,{'--root-id':'string','--cursor':'string','--limit':'string','--json':'boolean'});
    if(!idPattern.test(opts['--root-id']||''))throw new Error('Invalid root ID');
    const root=read().roots.find(r=>r.id===opts['--root-id']);
    if(!root)throw new Error('Unenrolled media root');
    if(opts['--limit']!==undefined&&!/^\d{1,3}$/.test(opts['--limit']))throw new Error('Invalid limit');
    try{return browseMediaRoot(root,{limit:opts['--limit']===undefined?50:Number(opts['--limit']),cursor:opts['--cursor']});}
    catch(err){throw new Error('Media metadata failed: '+(/^[A-Za-z0-9-]+$/.test(err?.code||'')?err.code:'unknown'));}
  }
  if(operation==='media-root-enroll'){
    const opts=argsOf(argv,{'--path':'string','--label':'string','--kinds':'string'});
    const root=enrollMediaRoot({nodeId,target:opts['--path'],label:opts['--label'],allowedKinds:opts['--kinds']?.split(','),...(deps.home?{home:deps.home}:{})});
    let config=read();
    if(config.roots.length>=100||config.roots.some(r=>r.target===root.target))throw new Error('Duplicate root or enrollment limit reached');
    if(!await (deps.approve||terminalApproval)('Authorize metadata-only inventory of '+root.target+' ['+root.kinds.join(', ')+'] on '+nodeId+'? Type ENROLL: '))throw new Error('Enrollment cancelled');
    // Recheck path after consent and reread state for the native revision precondition.
    const latest=publicMediaRoot(root);
    if(latest.availability!=='available')throw new Error('Root changed before enrollment');
    config=read();
    if(config.roots.length>=100||config.roots.some(r=>r.target===root.target))throw new Error('Duplicate root or enrollment limit reached');
    store.write({...config,roots:[...config.roots,root]});
    return {enrolled:latest};
  }
  if(operation==='media-root-revoke'){
    const opts=argsOf(argv,{'--root-id':'string'});
    if(!idPattern.test(opts['--root-id']||''))throw new Error('Invalid root ID');
    let config=read(),root=config.roots.find(r=>r.id===opts['--root-id']);
    if(!root)throw new Error('Unenrolled media root');
    if(!await (deps.approve||terminalApproval)('Revoke private inventory of '+root.label+'? Type ENROLL to confirm: '))throw new Error('Revocation cancelled');
    config=read();
    store.write({...config,roots:config.roots.filter(r=>r.id!==root.id)});
    return {revoked:root.id};
  }
  throw new Error('Unknown media inventory operation');
}
