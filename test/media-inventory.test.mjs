import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { enrollMediaRoot,browseMediaRoot,publicMediaRoot,validateInventory,safeName,safeMediaEntryName } from '../src/core/media-inventory.mjs';
function fixture(t) {
  const home=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),'mesh-media-')));
  const dir=path.join(home,'Music');fs.mkdirSync(dir);
  t.after(()=>fs.rmSync(home,{recursive:true,force:true}));
  return {home,dir,enroll:(allowedKinds=['audio','video','image'])=>enrollMediaRoot({target:dir,label:'Media',allowedKinds,nodeId:'test-node',home})};
}
function put(dir,name) {const file=path.join(dir,name);fs.mkdirSync(path.dirname(file),{recursive:true});fs.writeFileSync(file,'not-a-media-file');}
test('deterministic pages include audio video images; no file byte read, hidden paths or raw path metadata',t=>{
  const {dir,enroll}=fixture(t);
  for(const file of ['a.mp3','b.png','inside/c.mov','inside/d.jpg','inside/e.txt','z.flac','.hidden.jpg','Passwords/no.png','Photos Library.photoslibrary/no.jpg','Mail/a.mp3','backup/no.png','Build-Box-Offload/no.png','AI-Models/no.png','ML_models/no.jpg','offloads/no.jpg','x.svg'])put(dir,file);
  fs.symlinkSync(path.join(dir,'inside'),path.join(dir,'link'));
  fs.symlinkSync(path.join(dir,'a.mp3'),path.join(dir,'fake.mp3'));
  const root=enroll(),io=new Proxy(fs,{get(target,key){if(['readFileSync','openSync','readSync','createReadStream'].includes(key))return ()=>{throw new Error('byte reading forbidden')};return target[key]}});
  let cursor=null,all=[];
  for(let i=0;i<20;i++){
    const p=browseMediaRoot(root,{limit:2,cursor,io});assert.equal(p.mediaBytesRead,0);
    assert.ok(p.items.length<=2);assert.ok(p.visitedEntries<=600);assert.ok(p.visitedDirectories<=12);
    assert.ok(!JSON.stringify(p.items).includes(dir));
    all.push(...p.items);cursor=p.nextCursor;if(p.exhausted)break;
  }
  assert.deepEqual(all.map(x=>x.title),['a.mp3','b.png','c.mov','d.jpg','z.flac']);
  assert.deepEqual(all.map(x=>x.kind),['audio','image','video','image','audio']);assert.equal(new Set(all.map(x=>x.id)).size,5);assert.equal(cursor,null);
  assert.deepEqual(browseMediaRoot(root,{limit:2,io}).items,all.slice(0,2));
  const pub=publicMediaRoot(root);
  assert.equal(pub.availability,'available');assert.equal(pub.target,undefined);assert.equal(pub.cursorKey,undefined);
});
test('scope excludes unsafe roots, symlinks, backups, and library packages',t=>{
  const {home,dir}=fixture(t);
  const opts={label:'Media',allowedKinds:['audio'],nodeId:'test-node',home};
  for(const target of [home,'/',path.join(home,'Library'),dir+'/..',dir+'/Backup Archives',dir+'/Photos Library.photoslibrary',dir+'/Credentials'])assert.throws(()=>enrollMediaRoot({...opts,target}));
  const link=path.join(dir,'link');fs.symlinkSync(home,link);assert.throws(()=>enrollMediaRoot({...opts,target:link}));
  for(const name of ['..','.secret','Time Machine','My Backups','Google Chrome Passwords','Mail','Photos Library.photoslibrary','Logic Project.logicx','file\\path','a/b'])assert.equal(safeName(name),false,name);
});
test('infrastructure basename classes reject direct enrollment and preserve ordinary media folders',t=>{
  const {home,dir}=fixture(t);
  const opts={label:'Media',allowedKinds:['image'],nodeId:'test-node',home};
  for(const name of ['build-box-offload','workstation_offload','OFFLOADS','AI-Models','Ai Models','ml_model']){
    const target=path.join(dir,name);fs.mkdirSync(target);
    assert.equal(safeMediaEntryName(name),false,name);
    assert.throws(()=>enrollMediaRoot({...opts,target}),/unsafe-root|excluded-path/);
  }
  const target=path.join(dir,'Family Films');fs.mkdirSync(target);
  assert.equal(safeMediaEntryName('Family Films'),true);
  assert.equal(safeMediaEntryName('Offload Memories.mp3'),true);
  assert.equal(enrollMediaRoot({...opts,target}).target,target);
});
test('cursor rejects tampering, another root, stale directory and invalid limits',t=>{
  const {dir,enroll}=fixture(t);put(dir,'a.png');put(dir,'b.png');
  const root=enroll(),p=browseMediaRoot(root,{limit:1}),token=p.nextCursor;
  assert.throws(()=>browseMediaRoot(root,{cursor:token+'x'}),/invalid-cursor/);
  assert.throws(()=>browseMediaRoot(enroll(),{cursor:token}),/invalid-cursor/);
  assert.throws(()=>browseMediaRoot(root,{limit:101}),/invalid-limit/);
  put(dir,'c.png');fs.utimesSync(dir,new Date(),new Date(Date.now()+10_000));
  assert.throws(()=>browseMediaRoot(root,{cursor:token}),/stale-cursor/);
});
test('mount gone/replaced and symlink root fail closed, no metadata from the replacement',t=>{
  const {dir,enroll}=fixture(t);put(dir,'a.png');const root=enroll();
  fs.renameSync(dir,dir+'-old');
  assert.equal(browseMediaRoot(root).availability,'offline');
  fs.mkdirSync(dir);put(dir,'replacement.png');assert.equal(browseMediaRoot(root).availability,'changed');
  fs.rmSync(dir,{recursive:true});fs.symlinkSync(dir+'-old',dir);
  const page=browseMediaRoot(root);assert.equal(page.availability,'unavailable');assert.deepEqual(page.items,[]);
});
test('kind allowlist and enrolled config bind exact node',t=>{
  const {dir,enroll}=fixture(t);put(dir,'a.png');put(dir,'b.mp3');const root=enroll(['image']);
  assert.deepEqual(browseMediaRoot(root).items.map(x=>x.title),['a.png']);
  const cfg={schema:'mesh.media-roots/v1',roots:[root]};
  assert.deepEqual(validateInventory(cfg,'test-node'),cfg);assert.throws(()=>validateInventory(cfg,'other-node'));
  assert.throws(()=>validateInventory({...cfg,roots:[root,root]},'test-node'));
});
test('page limits visitation even when nothing matches and continues safely',t=>{
  const {dir,enroll}=fixture(t);
  for(let i=0;i<605;i++)put(dir,'dir/file'+String(i).padStart(4,'0')+'.txt');
  put(dir,'z.png');const root=enroll();
  const p=browseMediaRoot(root);assert.equal(p.items.length,0);assert.equal(p.visitedEntries,600);assert.ok(p.nextCursor);
  const p2=browseMediaRoot(root,{cursor:p.nextCursor});assert.deepEqual(p2.items.map(x=>x.title),['z.png']);assert.equal(p2.exhausted,true);
});

test('CLI accepts only enrolled root ID, noninteractive enrollment fails; explicit fixture approval and revocation',async t=>{
  const {home,dir}=fixture(t);put(dir,'a.png');
  const {mediaInventoryCli}=await import('../src/cli/media-inventory.mjs');
  let state=null,writes=0;
  const deps={home,nodeId:'test-node',store:{read:fallback=>state||fallback,write:value=>{state=value;writes++;}}};
  const options=['--path',dir,'--label','Fixture','--kinds','image'];
  assert.deepEqual((await mediaInventoryCli('media-roots',['--json'],deps)).roots,[]);
  await assert.rejects(mediaInventoryCli('media-root-enroll',options,deps),/local interactive/);
  assert.equal(writes,0);
  await assert.rejects(mediaInventoryCli('media-root-enroll',options,{...deps,approve:async()=>false}),/cancelled/);
  assert.equal(writes,0);
  const root=(await mediaInventoryCli('media-root-enroll',options,{...deps,approve:async()=>true})).enrolled;
  assert.equal(writes,1);assert.equal(root.target,undefined);
  await assert.rejects(mediaInventoryCli('media-browse',['--path',dir],deps),/Invalid or repeated/);
  await assert.rejects(mediaInventoryCli('media-browse',['--root-id','0'.repeat(32)],deps),/Unenrolled/);
  const page=await mediaInventoryCli('media-browse',['--root-id',root.id,'--limit','1','--json'],deps);
  assert.deepEqual(page.items.map(i=>i.title),['a.png']);assert.equal(writes,1);
  await mediaInventoryCli('media-root-revoke',['--root-id',root.id],{...deps,approve:async()=>true});
  assert.equal(writes,2);await assert.rejects(mediaInventoryCli('media-browse',['--root-id',root.id],deps),/Unenrolled/);
});
