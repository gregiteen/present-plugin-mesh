import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {PluginStateStore} from '../src/ssss-store.mjs';
import {discoverVolumeMedia,enrollVolumePlan,emptyVolumeRegistry,validateVolumeRegistry,browseVolumeMedia,publicVolumeScope,revokeVolumeScope,safeVolumeEntryName,revalidateRecordedVolumeSelection} from '../src/core/media-volume.mjs';
import {mediaVolumeCli} from '../src/cli/media-volume.mjs';
import {validateInventory} from '../src/core/media-inventory.mjs';
function fixture(t,{many=0}={}){
 const dir=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'mesh-volume-fixture-'));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const home=path.join(dir,'home');fs.mkdirSync(home);
 const put=(relative,data='fixture')=>{const p=path.join(home,relative);fs.mkdirSync(path.dirname(p),{recursive:true});fs.writeFileSync(p,data);return p;};
 put('Arbitrary/Deep/Family/movie.mp4');put('Arbitrary/Deep/photo.jpg');put('another place/sound.flac');put('another place/note.txt');put('another place/payload.exe');
 for(const n of ['.git','node_modules','build','Library','Mail','Credentials','auth','Shared','Private','Backups','My.photoslibrary','My.app','package-caches','System','Applications','build-box-offload','Ai Models','ML_models','offload'])put(n+'/denied.jpg');
 put('Arbitrary/Deep/odd.txt');put('Arbitrary/Deep/hard-source.jpg');fs.linkSync(path.join(home,'Arbitrary/Deep/hard-source.jpg'),path.join(home,'Arbitrary/Deep/hard-copy.jpg'));
 fs.symlinkSync(path.join(home,'Credentials'),path.join(home,'Arbitrary','loop'));
 fs.symlinkSync(path.join(home,'Arbitrary'),path.join(home,'Arbitrary','self'));
 fs.symlinkSync(path.join(home,'Arbitrary/Deep/photo.jpg'),path.join(home,'link.jpg'));
 if(many){fs.mkdirSync(path.join(home,'thousands'));for(let i=0;i<many;i++)put('thousands/'+String(i).padStart(5,'0')+'.jpg');}
 const ownerUid=process.getuid(),nodeId='fixture.node',meshNodeId='fixture.1',storePath=path.join(dir,'registry','volume.json'),store=new PluginStateStore(storePath,'mesh');let time=Date.now();
 const opts={home,ownerUid,nodeId,meshNodeId,store,platform:'darwin',clock:()=>time};
 const sample={nodeId:meshNodeId,state:'observed',observedAt:new Date(time).toISOString(),mounts:[],pools:[]};
 const observations=[];
 const io=new Proxy(fs,{get(target,k){if(typeof target[k]!=='function')return target[k];if(!['lstatSync','realpathSync','opendirSync'].includes(k))return ()=>{throw Error('forbidden file I/O '+String(k));};return (...args)=>{observations.push([k,args[0]]);return target[k](...args);};}});
 const discover=()=>discoverVolumeMedia({...opts,mountSample:sample},{io,platform:'darwin',now:time});
 async function enroll(){const res=await enrollVolumePlan(discover(),{...opts,io,approve:async(prompt,challenge)=>{assert.ok(prompt.includes(home)&&prompt.includes('Exclusions:')&&prompt.includes(challenge));return true;},refreshMountSample:async()=>sample});assert.equal(res.enrolled.length,1);return store.read(emptyVolumeRegistry()).scopes[0];}
 return {dir,home,opts,sample,store,storePath,io,observations,discover,enroll,put,advance:ms=>time+=ms,now:()=>time,other:()=>new PluginStateStore(storePath,'mesh')};
}
test('discovery stats owner home only, no directory scan or generic root authority; native exact batch approval creates separate scope',async t=>{
 const f=fixture(t),r=f.discover();assert.equal(r.candidates.length,1);assert.equal(r.scannedEntries,0);assert.equal(r.mediaBytesRead,0);assert.equal(r.enrolled,false);assert.ok(!f.observations.some(([fn])=>fn==='opendirSync'));
 const scope=await f.enroll();assert.equal(scope.observation.target,f.home);assert.equal(scope.policy,'mesh.media-volume-metadata/v1');
 assert.throws(()=>validateInventory(f.store.read(emptyVolumeRegistry()),f.opts.nodeId),/invalid-root-config/);
 assert.equal(f.store.read(emptyVolumeRegistry()).receipts.length,1);
});
test('nested arbitrary media only; protected paths, symlink loops, hardlinks and nonmedia never opened or statted',async t=>{
 const f=fixture(t),scope=await f.enroll();f.observations.length=0;
 const all=[];let cursor=null,steps=0,out;
 do{out=browseVolumeMedia(scope,{...f.opts,io:f.io,mountSample:f.sample,now:f.now(),limit:2,cursor});all.push(...out.items);cursor=out.nextCursor;assert.ok(++steps<30);}while(cursor);
 assert.equal(out.complete,true);assert.deepEqual(all.map(i=>i.title).sort(),['movie.mp4','photo.jpg','sound.flac']);
 assert.ok(all.every(x=>/^[a-f0-9]{64}$/.test(x.id)&&/^[a-f0-9]{64}$/.test(x.version)));
 assert.ok(!JSON.stringify(all).includes(f.home)&&!JSON.stringify(all).includes('relative'));
 assert.ok(!f.observations.some(([,p])=>/\/(?:\.git|node_modules|build|Library|Mail|Credentials|auth|Shared|Private|Backups|My\.photoslibrary|My\.app|package-caches|System|Applications|build-box-offload|Ai Models|ML_models|offload)(?:\/|$)/.test(p)));
 assert.ok(!f.observations.some(([,p])=>/note\.txt|payload\.exe|odd\.txt|link\.jpg|\/loop$|\/self$/.test(p)));
});
test('thousands of nested regular media: deterministic resumable opaque pages, bounded budget, no duplicates, file version',async t=>{
 const f=fixture(t,{many:2400}),scope=await f.enroll();let cursor=null,out,steps=0;const ids=new Set(),names=new Map();
 do{out=browseVolumeMedia(scope,{...f.opts,mountSample:f.sample,now:f.now(),limit:250,cursor});for(const item of out.items){assert.ok(!ids.has(item.id));ids.add(item.id);names.set(item.title,item.version);}assert.ok(out.visitedEntries<=1000&&out.visitedDirectories<=12&&out.mediaBytesRead===0);cursor=out.nextCursor;assert.ok(++steps<40);}while(cursor);
 assert.equal(out.complete,true);assert.equal(ids.size,2403);
 const first=browseVolumeMedia(scope,{...f.opts,mountSample:f.sample,now:f.now(),limit:1});assert.ok(first.nextCursor&&!first.nextCursor.includes(f.home));
 assert.throws(()=>browseVolumeMedia(scope,{...f.opts,mountSample:f.sample,now:f.now(),cursor:first.nextCursor+'x'}),/invalid-cursor/);
 f.put('Arbitrary/Deep/changed.jpg');
 assert.throws(()=>browseVolumeMedia(scope,{...f.opts,mountSample:f.sample,now:f.now(),cursor:first.nextCursor}),/stale-cursor/);
});
test('eligible external data mounts only, no backup/Time Machine/system/remote/disk-image stat; exact fresh mount identity required',async t=>{
 const f=fixture(t),volumes=path.join(f.dir,'volumes');fs.mkdirSync(volumes);
 for(const n of ['AudioDrive','DataDrive','BackupDrive','Installer'])fs.mkdirSync(path.join(volumes,n));
 const map=p=>p==='/Volumes'?volumes:p.startsWith('/Volumes/')?path.join(volumes,p.slice(9)):p;
 const seen=[];const io={lstatSync:p=>{seen.push(p);return fs.lstatSync(map(p));},realpathSync:p=>fs.realpathSync(map(p))===map(p)?p:'bad',opendirSync:p=>{seen.push('list:'+p);return fs.opendirSync(map(p));}};
 const mount=(name,protection,source='/dev/disk1s1',volumeId)=>({path:'/Volumes/'+name,source,protection,kind:'filesystem',volumeId});
 const mountSample={...f.sample,mounts:[mount('AudioDrive','music-only'),mount('DataDrive','unclassified','/dev/disk2s1','fixture.vol'),mount('BackupDrive','backup-protected'),mount('Installer','unclassified'),mount('Remote','unclassified','server:/share'),mount('TimeMachine','unclassified')],pools:[{volumes:[{id:'fixture.vol',device:'disk2s1',roles:[]}]}]};
 const r=discoverVolumeMedia({...f.opts,mountSample},{io,platform:'darwin',now:f.now()});assert.equal(r.candidates.length,3);assert.equal(r.scannedEntries,0);
 assert.ok(!seen.some(p=>/BackupDrive|Installer|Remote|TimeMachine|list:/.test(p)));
 const scopeResult=await enrollVolumePlan(r,{...f.opts,io,approve:async()=>true,refreshMountSample:async()=>mountSample});assert.equal(scopeResult.enrolled.length,3);
 const scopes=f.store.read(emptyVolumeRegistry()).scopes,external=scopes.find(s=>s.observation.target==='/Volumes/AudioDrive');assert.deepEqual(external.observation.kinds,['audio']);
 fs.mkdirSync(path.join(volumes,'AudioDrive','Arbitrary'));fs.writeFileSync(path.join(volumes,'AudioDrive','Arbitrary','sound.mp3'),'audio');fs.writeFileSync(path.join(volumes,'AudioDrive','Arbitrary','photo.jpg'),'image');
 assert.deepEqual(browseVolumeMedia(external,{...f.opts,io,mountSample,now:f.now()}).items.map(i=>i.title),['sound.mp3']);
 const changed={...mountSample,mounts:mountSample.mounts.map(m=>m.path==='/Volumes/AudioDrive'?{...m,protection:'backup-protected'}:m)};
 assert.equal(publicVolumeScope(external,{...f.opts,io,mountSample:changed,now:f.now()}).availability,'unavailable');
 assert.equal(browseVolumeMedia(external,{...f.opts,io,mountSample:changed,now:f.now()}).items.length,0);
 fs.renameSync(path.join(volumes,'AudioDrive'),path.join(volumes,'removed'));assert.equal(publicVolumeScope(external,{...f.opts,io,mountSample,now:f.now()}).availability,'offline');
});
test('CAS race/revocation, mount change and stale plan deny entire scope; no replay after revoke',async t=>{
 const f=fixture(t),plan=f.discover();
 await assert.rejects(enrollVolumePlan(plan,{...f.opts,io:f.io,approve:async()=>{const other=f.other();other.read(emptyVolumeRegistry());other.write(emptyVolumeRegistry());return true;},refreshMountSample:async()=>f.sample}),/registry-cas-rejected/);
 assert.deepEqual(f.other().read(emptyVolumeRegistry()),emptyVolumeRegistry());
 const scope=await f.enroll();await revokeVolumeScope(scope.id,{...f.opts,approve:async()=>true});
 assert.equal(f.other().read(emptyVolumeRegistry()).scopes.length,0);
 await assert.rejects(enrollVolumePlan({ ...plan,plan:{...plan.plan,expiresAt:1}},{...f.opts,approve:async()=>true,refreshMountSample:async()=>f.sample}),/invalid-or-expired-volume-plan/);
 await assert.rejects(mediaVolumeCli('media-volume-browse',['--scope-id',scope.id],{...f.opts,mountSample:f.sample}),/Unenrolled/);
});
test('noninteractive write rejected; no path arguments, unapproved scope cannot scan, distinct registry empty',async t=>{
 const f=fixture(t);
 const noStore={read(){throw Error('state touched');},write(){throw Error('state touched');}};
 await assert.rejects(mediaVolumeCli('media-volume-enroll-batch',[],{...f.opts,store:noStore}),/local interactive owner terminal|local Mac owner/);
 await assert.rejects(mediaVolumeCli('media-volume-discover',['--path','/'],{...f.opts,store:noStore}),/Invalid or repeated option/);
 const result=await mediaVolumeCli('media-volume-roots',['--json'],{...f.opts,mountSample:f.sample});assert.equal(result.roots.length,0);
 await assert.rejects(mediaVolumeCli('media-volume-browse',['--scope-id','a'.repeat(32)],{...f.opts,mountSample:f.sample}),/Unenrolled/);
 assert.ok(!safeVolumeEntryName('.git')&&!safeVolumeEntryName('My.photoslibrary')&&!safeVolumeEntryName('Private')&&!safeVolumeEntryName('node_modules')&&safeVolumeEntryName('Arbitrary folder'));
});

test('selected-volume locator exact stat/version revalidation, deletion and changed scope fail without bytes or route',async t=>{
 const f=fixture(t),scope=await f.enroll(),records=[];
 browseVolumeMedia(scope,{...f.opts,io:f.io,mountSample:f.sample,now:f.now(),recordSelection:r=>records.push(r)});
 const r=records.find(r=>r.relative.endsWith('photo.jpg')),opts={...f.opts,io:f.io,mountSample:f.sample,now:f.now()};
 assert.equal(revalidateRecordedVolumeSelection(scope,r,opts).version,r.version);
 assert.throws(()=>revalidateRecordedVolumeSelection(scope,{...r,relative:'../private.jpg'},opts),/selection-unavailable/);
 fs.writeFileSync(path.join(f.home,r.relative),'new media version');
 assert.throws(()=>revalidateRecordedVolumeSelection(scope,r,opts),/selection-changed/);
 fs.unlinkSync(path.join(f.home,r.relative));
 assert.throws(()=>revalidateRecordedVolumeSelection(scope,r,opts));
});
test('actual CLI discards in-flight page if scope revoked before returning and no subsequent scans are possible',async t=>{
 const f=fixture(t),scope=await f.enroll();let revoked=false;
 const io={lstatSync:fs.lstatSync,realpathSync:fs.realpathSync,opendirSync:p=>{
  if(!revoked){revoked=true;const other=f.other(),c=other.read(emptyVolumeRegistry());other.write({...c,scopes:[]});}
  return fs.opendirSync(p);
 }};
 await assert.rejects(mediaVolumeCli('media-volume-browse',['--scope-id',scope.id],{...f.opts,mountSample:f.sample,io}),/scope-revoked/);
 assert.equal(revoked,true);
 await assert.rejects(mediaVolumeCli('media-volume-browse',['--scope-id',scope.id],{...f.opts,mountSample:f.sample,io}),/Unenrolled/);
});
test('unreadable subtrees give incomplete coverage, deletion invalidates active cursor, no silent exhaustion',async t=>{
 const f=fixture(t),scope=await f.enroll();
 const base={...f.opts,mountSample:f.sample,now:f.now()};
 const first=browseVolumeMedia(scope,{...base,limit:1});
 assert.ok(first.nextCursor);fs.unlinkSync(path.join(f.home,'Arbitrary/Deep/Family/movie.mp4'));
 assert.throws(()=>browseVolumeMedia(scope,{...base,cursor:first.nextCursor}),/stale-cursor/);
 const io={lstatSync:fs.lstatSync,realpathSync:fs.realpathSync,opendirSync:p=>{if(p===path.join(f.home,'Arbitrary'))throw Object.assign(Error('denied'),{code:'EACCES'});return fs.opendirSync(p);}};
 const out=browseVolumeMedia(scope,{...base,io});assert.equal(out.exhausted,true);assert.equal(out.complete,false);assert.equal(out.gaps,1);
 assert.deepEqual(out.items.map(i=>i.title),['sound.flac']);
});
