import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {discoverMediaRoots} from '../src/core/media-root-discover.mjs';
import {enrollMediaRoot,browseMediaRoot,revalidateRecordedMediaSelection} from '../src/core/media-inventory.mjs';
import {createSelectedMediaLeasePrototype} from '../src/core/media-selected-lease.mjs';
import {mediaInventoryCli} from '../src/cli/media-inventory.mjs';
function fixture(t){
 const temp=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'mesh-media-discovery-'));t.after(()=>fs.rmSync(temp,{recursive:true,force:true}));
 const home=path.join(temp,'home');fs.mkdirSync(home);
 for(const n of ['Music','Photos','Footage','Audiobooks','Documents','Shared','Library','github','Credentials'])fs.mkdirSync(path.join(home,n));
 fs.symlinkSync(path.join(home,'Music'),path.join(home,'Videos'));
 fs.mkdirSync(path.join(home,'Photos','Family Photos.photoslibrary'));fs.mkdirSync(path.join(home,'Music','github'));fs.mkdirSync(path.join(home,'Music','Mail'));
 fs.writeFileSync(path.join(home,'Music','song.mp3'),'fixture-audio');fs.writeFileSync(path.join(home,'Music','github','not-media.mp3'),'fixture');fs.writeFileSync(path.join(home,'Music','Mail','private.mp3'),'fixture');
 fs.writeFileSync(path.join(home,'Photos','image.jpg'),'fixture-image');
 const allowed=new Set(['lstatSync','realpathSync','opendirSync']),observed=[];
 const io=new Proxy(fs,{get(target,k){if(typeof target[k]!=='function')return target[k];if(!allowed.has(k))return ()=>{throw Error('forbidden IO '+String(k));};return (...args)=>{observed.push([k,args[0]]);return target[k](...args);};}});
 return {home,io,observed,temp};
}
test('exact automatic home candidates beyond three conventional roots; no file bytes, no recurse pre-consent, no symlinks/package/shared paths',t=>{
 const f=fixture(t),now=Date.now();
 const r=discoverMediaRoots({nodeId:'fixture.node',meshNodeId:'fixture.1',home:f.home,mountSample:{nodeId:'fixture.1',state:'observed',observedAt:new Date(now).toISOString(),mounts:[],pools:[]}},{io:f.io,now});
 assert.deepEqual(r.candidates.map(x=>x.label),['Audiobooks','Footage','Music','Photos']);
 assert.equal(r.plan.roots.length,4);assert.equal(r.enrolled,false);assert.equal(r.mediaBytesRead,0);assert.equal(r.photosLibrary.packageTraversal,false);
 assert.deepEqual(f.observed.filter(([fn])=>fn==='opendirSync').map(([,p])=>p),[f.home]);
 assert.ok(!f.observed.some(([,p])=>/github|Credentials|Shared|\.photoslibrary/.test(p)));
});
test('local eligible external mounts only; storage rejects backup/system/remote/disk-image and stale observations before traversal',t=>{
 const f=fixture(t),now=Date.now();
 // Virtual mount mapping into private fixture; only explicitly recognized
 // mount names can be touched. A caller cannot supply paths through CLI.
 const volumes=path.join(f.temp,'volumes');fs.mkdirSync(volumes);
 for(const n of ['MusicDrive','MediaDrive','BackupDrive','Installer'])fs.mkdirSync(path.join(volumes,n));
 fs.mkdirSync(path.join(volumes,'MusicDrive','Audio'));fs.mkdirSync(path.join(volumes,'MusicDrive','Photos'));
 fs.mkdirSync(path.join(volumes,'MediaDrive','Media'));fs.mkdirSync(path.join(volumes,'MediaDrive','git'));
 const map=p=>p==='/Volumes'?volumes:p.startsWith('/Volumes/')?path.join(volumes,p.slice(9)):p;
 const observed=[];
 const io={lstatSync:p=>{observed.push(p);return fs.lstatSync(map(p));},realpathSync:p=>fs.realpathSync(map(p))===map(p)?p:'bad',opendirSync:p=>{observed.push('list:'+p);return fs.opendirSync(map(p));}};
 const mount=(name,protection,source='/dev/disk1s1',volumeId)=>({path:'/Volumes/'+name,source,protection,kind:'filesystem',volumeId});
 const mountSample={nodeId:'fixture.1',state:'observed',observedAt:new Date(now).toISOString(),mounts:[mount('MusicDrive','music-only'),mount('MediaDrive','unclassified','/dev/disk2s1','fixture.vol'),mount('BackupDrive','backup-protected'),mount('Installer','unclassified'),mount('Remote','unclassified','server:/share'),mount('TimeMachine','unclassified')],pools:[{volumes:[{id:'fixture.vol',device:'disk2s1',roles:[]}]}]};
 const r=discoverMediaRoots({nodeId:'fixture.node',meshNodeId:'fixture.1',home:f.home,mountSample},{io,now,platform:'darwin'});
 assert.equal(r.eligibleVolumes,2);
 assert.deepEqual(r.candidates.filter(c=>c.origin==='local-volume').map(c=>[c.label,c.kinds]),[['Media',['audio','video','image']],['Audio',['audio']]]);
 assert.ok(!observed.some(p=>/BackupDrive|Installer|Remote|TimeMachine|MusicDrive\/Photos|MediaDrive\/git/.test(p)));
 observed.length=0;const stale=discoverMediaRoots({nodeId:'fixture.node',meshNodeId:'fixture.1',home:f.home,mountSample},{io,now:now+120001,platform:'darwin'});
 assert.equal(stale.mountState,'unavailable');assert.equal(stale.eligibleVolumes,0);assert.ok(!observed.some(p=>p.startsWith('/Volumes')));
});
test('bounded proposal cannot be presented as a complete approval plan, strict CLI no path input or store mutations',async t=>{
 const f=fixture(t),now=Date.now(),sample={nodeId:'fixture.1',state:'observed',observedAt:new Date(now).toISOString(),mounts:[],pools:[]};
 const args={nodeId:'fixture.node',meshNodeId:'fixture.1',home:f.home,mountSample:sample,discoveryOptions:{io:f.io,now,maxEntries:2},store:{read(){throw Error('read enrollment state');},write(){throw Error('write enrollment state');}}};
 const r=await mediaInventoryCli('media-root-discover',['--json'],args);assert.equal(r.truncated,true);assert.equal(r.plan,null);assert.ok(r.visitedEntries<=2);
 await assert.rejects(mediaInventoryCli('media-root-discover',['--path','/etc'],args));
});
test('enrolled incremental pages publish only opaque id/version and capture private exact local record; skip git/mail/package',t=>{
 const f=fixture(t),root=enrollMediaRoot({nodeId:'fixture.node',target:path.join(f.home,'Music'),home:f.home,label:'Music',allowedKinds:['audio']});
 const records=[],p=browseMediaRoot(root,{limit:1,io:f.io,recordSelection:r=>records.push(r)});
 assert.equal(p.items.length,1);assert.equal(p.items[0].title,'song.mp3');assert.equal(p.mediaBytesRead,0);
 assert.match(p.items[0].version,/^[a-f0-9]{64}$/);assert.equal(p.items[0].id,records[0].sourceId);
 assert.ok(!JSON.stringify(p.items).includes(f.home)&&!JSON.stringify(p.items).includes('relative'));
 assert.equal(revalidateRecordedMediaSelection(root,records[0],{io:f.io}).version,p.items[0].version);
 fs.writeFileSync(path.join(f.home,'Music','song.mp3'),'changed');
 assert.throws(()=>revalidateRecordedMediaSelection(root,records[0],{io:f.io}),/selection-changed/);
 const page2=browseMediaRoot(root,{limit:10,io:f.io});assert.equal(page2.items.length,1);assert.notEqual(page2.items[0].version,p.items[0].version);
});
test('opaque selected lease verifies current owner item/session, exact range, expiry, permit and revocation without bytes',async t=>{
 const f=fixture(t),root=enrollMediaRoot({nodeId:'fixture.node',target:path.join(f.home,'Music'),home:f.home,label:'Music',allowedKinds:['audio']});
 let record;const p=browseMediaRoot(root,{io:f.io,recordSelection:r=>record=r}),item=p.items[0];
 const req={owner:'fixture.owner',workspace:'fixture.workspace',nodeId:root.nodeId,rootId:root.id,sourceId:item.id,version:item.version,sessionId:'fixture.session',start:0,end:3};
 let now=Date.now(),revoked=false,issued=null;
 const adapter=createSelectedMediaLeasePrototype({io:f.io,clock:()=>now,lookupRoot:async()=>revoked?null:root,lookupSelection:async()=>record,verifySelectionConsent:async r=>({...r,ok:true,explicitOwnerSelection:true,currentGrant:true,expiresAt:now+60000}),issuePermit:async l=>{issued=l;return 'permit.fixture';},verifyPermit:async(ref,l)=>ref==='permit.fixture'&&JSON.stringify(issued)===JSON.stringify(l)});
 const r=await adapter.prepare(req);assert.equal(r.ok,true);assert.equal(r.playable,false);assert.equal(r.lease.export,false);assert.equal(r.mediaBytesRead,0);
 assert.ok(!JSON.stringify(r).includes(f.home)&&!JSON.stringify(r).includes('relative'));
 assert.equal((await adapter.revalidate(r.lease,r.permitRef)).ok,true);
 assert.equal((await adapter.prepare({...req,start:0,end:100})).ok,false);
 assert.equal((await adapter.prepare({...req,path:'/etc/passwd'})).ok,false);
 assert.equal((await adapter.revalidate({...r.lease,end:2},r.permitRef)).ok,false);
 revoked=true;assert.equal((await adapter.revalidate(r.lease,r.permitRef)).ok,false);revoked=false;
 now+=30001;assert.equal((await adapter.revalidate(r.lease,r.permitRef)).ok,false);
 const next=await adapter.prepare(req);fs.unlinkSync(path.join(f.home,'Music','song.mp3'));fs.symlinkSync(path.join(f.home,'Photos','image.jpg'),path.join(f.home,'Music','song.mp3'));
 assert.equal((await adapter.revalidate(next.lease,next.permitRef)).ok,false);
});
