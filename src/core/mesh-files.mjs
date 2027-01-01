/** Bounded atomic file transfer over the authenticated mesh execution owner. */
import fs from 'node:fs';
import crypto from 'node:crypto';
import zlib from 'node:zlib';

const MAX_RAW_BYTES = 32 * 1024 * 1024;
const MAX_WIRE_BYTES = 512 * 1024;
const GZIP_THRESHOLD = 16 * 1024;

const SINGLE_SHOT_PROGRAM = `const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),crypto=require('node:crypto'),zlib=require('node:zlib');let input='';for await(const chunk of process.stdin)input+=chunk;const p=JSON.parse(input);const f=p.destination.startsWith('~/')?path.join(os.homedir(),p.destination.slice(2)):path.resolve(p.destination);const raw=Buffer.from(p.data,'base64');const b=p.encoding==='gzip'?zlib.gunzipSync(raw):raw;if(crypto.createHash('sha256').update(b).digest('hex')!==p.sha256)throw Error('Transfer hash mismatch');fs.mkdirSync(path.dirname(f),{recursive:true,mode:448});const t=f+'.tr-transfer-'+process.pid;fs.writeFileSync(t,b,{mode:p.mode,flag:'wx'});fs.renameSync(t,f);const actual=crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');if(actual!==p.sha256)throw Error('Destination verification failed');console.log(JSON.stringify({path:f,bytes:b.length,sha256:actual}));`;

const CHUNKED_PROGRAM = `const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),crypto=require('node:crypto'),zlib=require('node:zlib');let input='';for await(const chunk of process.stdin)input+=chunk;const p=JSON.parse(input);const f=p.destination.startsWith('~/')?path.join(os.homedir(),p.destination.slice(2)):path.resolve(p.destination);if(!/^[0-9a-f]{16,32}$/.test(p.transferId))throw Error('Invalid transfer id');const stage=f+'.tr-chunk-'+p.transferId;if(p.op==='abort'){try{fs.rmSync(stage,{force:true});}catch{}console.log(JSON.stringify({ok:true,aborted:true}));return;}try{const piece=Buffer.from(p.data,'base64');if(p.index===0){fs.mkdirSync(path.dirname(f),{recursive:true,mode:448});fs.writeFileSync(stage,piece,{mode:384,flag:'w'});}else{if(!fs.existsSync(stage))throw Error('Missing staging file');fs.appendFileSync(stage,piece);}if(p.index<p.total-1){console.log(JSON.stringify({ok:true,index:p.index,receivedBytes:piece.length}));return;}const wire=fs.readFileSync(stage);const b=p.encoding==='gzip'?zlib.gunzipSync(wire):wire;if(crypto.createHash('sha256').update(b).digest('hex')!==p.sha256)throw Error('Transfer hash mismatch');const t=f+'.tr-transfer-'+process.pid;fs.writeFileSync(t,b,{mode:p.mode,flag:'wx'});fs.rmSync(stage,{force:true});fs.renameSync(t,f);const actual=crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');if(actual!==p.sha256)throw Error('Destination verification failed');console.log(JSON.stringify({path:f,bytes:b.length,sha256:actual,chunks:p.total}));}catch(err){try{fs.rmSync(stage,{force:true});}catch{}throw err;}`;

function wrapNodeInline(program) {
  return `node --input-type=commonjs -e '${('(async()=>{' + program + '})().catch(()=>{console.error("Mesh transfer failed");process.exitCode=1;});').replaceAll("'", "'\\''")}'`;
}

export async function putMeshFile({node,source,destination,mode=0o600,exec}={}) {
  if(!node || !source || typeof destination!=='string' || !destination || destination.includes('\0'))throw new Error('Node, source and destination are required');
  if(!Number.isInteger(mode) || mode<0 || mode>0o777)throw new Error('Invalid file mode');
  const bytes=fs.readFileSync(source);
  if(bytes.length>MAX_RAW_BYTES)throw new Error('Mesh file exceeds 32 MiB raw transfer budget');
  const sha256=crypto.createHash('sha256').update(bytes).digest('hex');
  const compress=bytes.length>GZIP_THRESHOLD;
  const wire=compress?zlib.gzipSync(bytes):bytes;
  exec ||= (await import('./mesh.mjs')).execMeshCommand;
  const encoding=compress?'gzip':'raw';

  if(wire.length<=MAX_WIRE_BYTES){
    const payload=JSON.stringify({destination,mode,encoding,data:wire.toString('base64'),sha256});
    const command=wrapNodeInline(SINGLE_SHOT_PROGRAM);
    const result=await exec(node,command,{timeoutMs:30000,input:payload});
    if(!result.success)throw new Error(result.stderr || 'Mesh file transfer failed');
    let observed;try{observed=JSON.parse(result.stdout);}catch{throw new Error('Invalid mesh file verification response');}
    if(observed.sha256!==sha256 || observed.bytes!==bytes.length)throw new Error('Remote file verification mismatch');
    return {ok:true,node,...observed};
  }

  const transferId=crypto.randomBytes(12).toString('hex');
  const total=Math.ceil(wire.length/MAX_WIRE_BYTES);
  const command=wrapNodeInline(CHUNKED_PROGRAM);
  let lastResult=null;
  try{
    for(let index=0;index<total;index+=1){
      const slice=wire.subarray(index*MAX_WIRE_BYTES,Math.min((index+1)*MAX_WIRE_BYTES,wire.length));
      const payload=JSON.stringify({op:'chunk',transferId,index,total,destination,mode,encoding,data:slice.toString('base64'),sha256});
      const result=await exec(node,command,{timeoutMs:30000,input:payload});
      if(!result.success)throw new Error(result.stderr || `Mesh file chunk ${index+1}/${total} failed`);
      try{lastResult=JSON.parse(result.stdout);}catch{throw new Error('Invalid mesh file verification response');}
    }
  }catch(err){
    try{
      await exec(node,command,{timeoutMs:10000,input:JSON.stringify({op:'abort',transferId,destination})});
    }catch{}
    throw err;
  }
  if(!lastResult || lastResult.sha256!==sha256 || lastResult.bytes!==bytes.length){
    throw new Error('Remote file verification mismatch');
  }
  return {ok:true,node,...lastResult};
}
