/** Private enrolled media inventory. Reads directory names and stat metadata only.
 * Never follows symlinks, crosses a mounted volume, reads media bytes or emits raw paths.
 */
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { createHash, createHmac, createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

const formats = new Map(Object.entries({
  '.mp3':['audio','audio/mpeg'], '.m4a':['audio','audio/mp4'], '.aac':['audio','audio/aac'],
  '.wav':['audio','audio/wav'], '.flac':['audio','audio/flac'], '.ogg':['audio','audio/ogg'],
  '.opus':['audio','audio/ogg'], '.aiff':['audio','audio/aiff'], '.aif':['audio','audio/aiff'],
  '.mp4':['video','video/mp4'], '.m4v':['video','video/mp4'], '.mov':['video','video/quicktime'],
  '.webm':['video','video/webm'], '.mkv':['video','video/x-matroska'],
  '.jpeg':['image','image/jpeg'], '.jpg':['image','image/jpeg'], '.png':['image','image/png'],
  '.webp':['image','image/webp'], '.gif':['image','image/gif'], '.heic':['image','image/heic'],
  '.tiff':['image','image/tiff'], '.tif':['image','image/tiff'],
  '.m4b':['audio','audio/mp4'], '.wma':['audio','audio/x-ms-wma'], '.alac':['audio','audio/mp4'],
  '.avi':['video','video/x-msvideo'], '.mpeg':['video','video/mpeg'], '.mpg':['video','video/mpeg'], '.mts':['video','video/mp2t'], '.m2ts':['video','video/mp2t'], '.3gp':['video','video/3gpp'],
  '.bmp':['image','image/bmp'], '.heif':['image','image/heif'], '.avif':['image','image/avif'], '.dng':['image','image/x-adobe-dng'], '.cr2':['image','image/x-canon-cr2'], '.nef':['image','image/x-nikon-nef'], '.arw':['image','image/x-sony-arw'], '.raf':['image','image/x-fuji-raf']
}));
export const mediaFormatForName = name => formats.get(path.extname(name).toLowerCase())?.slice()??null;
const kinds = new Set(['audio','video','image']);
const idPattern = /^[a-f0-9]{32}$/;
const blocked = /(?:^|[ _-])(?:backup(?:s)?|credentials?|secrets?|keychains?|mail|messages|passwords?|timemachine|time machine)(?:$|[ _.-])/i;
const protectedMediaName = /^(?:github|git|repos?|repositories|node_modules|vendor|library|application support|applications|system|shared|users|private|tmp|temp|cache|caches|config|settings|cloud[- _]?(?:srv|www))$/i;
// Infrastructure classes are independent of the operator's machine or volume labels.
// Preserve the exclusion for model repositories and host-prefixed offload trees.
const protectedInfrastructureName = /^(?:(?:ai|ml)[ _-]+models?|(?:[a-z0-9]+[ _-]+)*offloads?)$/i;
export const isProtectedInfrastructureName = name => typeof name==='string'&&protectedInfrastructureName.test(name);
const mediaRootKinds = new Map(Object.entries({
 music:['audio'],audio:['audio'],songs:['audio'],albums:['audio'],recordings:['audio','video'], 'live recordings':['audio','video'],podcasts:['audio'],audiobooks:['audio'],
 movies:['video'],videos:['video'],video:['video'],films:['video'],footage:['video'],
 pictures:['image'],photos:['image','video'],images:['image'],'family photos':['image','video'],
 media:['audio','video','image'],'media library':['audio','video','image'],'music library':['audio'],'video library':['video'],'photo library':['image','video']
}));
export const recognizedMediaDirectory = name => mediaRootKinds.get(String(name).trim().toLowerCase())?.slice()??null;
export const safeMediaEntryName = name => safeName(name)&&!protectedMediaName.test(name)&&!isProtectedInfrastructureName(name);
export const mediaDirectoryNames = () => [...mediaRootKinds.keys()];
const packages = /\.(?:app|bundle|framework|plugin|photoslibrary|photolibrary|musiclibrary|tvlibrary|logicx|band|sparsebundle|backupdb|keychain(?:-db)?|mbox|pkg)$/i;
export function safeName(name) {
  return typeof name === 'string' && name.length > 0 && name.length <= 255 &&
    !(/[\/\\\x00-\x1f\x7f]/.test(name)) && !name.startsWith('.') &&
    !blocked.test(name) && !packages.test(name);
}
const fail = (code) => { const err = new Error(code); err.code=code; throw err; };
const same = (a,b) => a.dev===b.dev && a.ino===b.ino;
const compare = (a,b) => a < b ? -1 : a > b ? 1 : 0;
const stamp = s => [s.dev,s.ino,s.mtimeMs,s.ctimeMs].join(':');
const mac = (key,value) => createHmac('sha256',Buffer.from(key,'hex')).update(value).digest('hex');
function canonicalDirectory(target, io=fs) {
  if (typeof target!=='string' || target.length>2048 || !path.isAbsolute(target) || target!==path.normalize(target)) fail('unsafe-root');
  const parsed=path.parse(target), parts=target.slice(parsed.root.length).split(path.sep).filter(Boolean);
  if (parts.some(part=>!safeName(part))) fail('excluded-path');
  let current=parsed.root;
  for (const part of parts) {
    current=path.join(current,part);
    const s=io.lstatSync(current);
    if (!s.isDirectory() || s.isSymbolicLink()) fail('unsafe-directory');
  }
  if (io.realpathSync(target)!==target) fail('unsafe-directory');
  return io.lstatSync(target);
}
export function enrollMediaRoot({ target, label, allowedKinds, nodeId, home=os.homedir(), io=fs }) {
  if (typeof label!=='string' || !label.trim() || label.length>80 || /[\x00-\x1f\x7f]/.test(label)) fail('invalid-label');
  if (typeof nodeId!=='string' || !nodeId.length || nodeId.length>253 || /[\x00-\x1f\x7f]/.test(nodeId)) fail('invalid-node');
  if (!Array.isArray(allowedKinds)||!allowedKinds.length||allowedKinds.some(k=>!kinds.has(k))||new Set(allowedKinds).size!==allowedKinds.length) fail('invalid-kinds');
  if (typeof target!=='string'||!path.isAbsolute(target)||target!==path.normalize(target)||target.endsWith(path.sep)) fail('unsafe-root');
  // Never permit a system root, a whole home, a whole mounted volume or its parent.
  const relHome=path.relative(home,target),homeParts=relHome.split(path.sep);
  const allowedHome=!path.isAbsolute(relHome)&&!relHome.startsWith('..')&&!!recognizedMediaDirectory(homeParts[0])&&homeParts.every(safeMediaEntryName);
  const volume=/^\/(?:Volumes|mnt)\/[^/]+\/[^/]+(?:\/.*)?$/.test(target)||/^\/media\/[^/]+\/[^/]+\/[^/]+(?:\/.*)?$/.test(target);
  if (!allowedHome&&!volume) fail('unsafe-root');
  if(volume){
   const parts=target.split('/').slice(target.startsWith('/media/')?4:3);
   if(!parts.every(safeMediaEntryName))fail('excluded-path');
  }
  const s=canonicalDirectory(target,io);
  return {id:randomBytes(16).toString('hex'), cursorKey:randomBytes(32).toString('hex'), nodeId, label:label.trim(), target, kinds:allowedKinds, dev:s.dev, ino:s.ino, enrolledAt:new Date().toISOString()};
}
export function validateInventory(value,nodeId) {
  if (!value || value.schema!=='mesh.media-roots/v1'||!Array.isArray(value.roots)||value.roots.length>100) fail('invalid-root-config');
  const seen=new Set();
  for (const r of value.roots) {
    if (!r||r.nodeId!==nodeId||!idPattern.test(r.id)||seen.has(r.id)||!/^[a-f0-9]{64}$/.test(r.cursorKey)||typeof r.target!=='string'||!path.isAbsolute(r.target)||!Number.isSafeInteger(r.dev)||!Number.isSafeInteger(r.ino)||typeof r.label!=='string'||!r.label.trim()||r.label.length>80||/[\x00-\x1f\x7f]/.test(r.label)||!Array.isArray(r.kinds)||!r.kinds.length||r.kinds.some(k=>!kinds.has(k))) fail('invalid-root-config');
    seen.add(r.id);
  }
  return value;
}
function inspectDir(root, relative, io) {
  if (relative && relative.split('/').some(part=>!safeMediaEntryName(part))) fail('excluded-path');
  const target=relative?path.join(root.target,...relative.split('/')):root.target;
  const first=canonicalDirectory(root.target,io);
  if (!same(first,root)) fail('mount-identity-changed');
  const s=canonicalDirectory(target,io);
  if (s.dev!==root.dev) fail('mount-identity-changed');
  return {target,s};
}
export function publicMediaRoot(root, io=fs) {
  let availability='available';
  try { inspectDir(root,'',io); } catch(e){ availability=e.code==='mount-identity-changed'?'changed':e.code==='ENOENT'?'offline':'unavailable'; }
  return {id:root.id,nodeId:root.nodeId,label:root.label,kinds:root.kinds,availability,enrolledAt:root.enrolledAt,rootRevision:mediaRootRevision(root)};
}
function encodeCursor(root,frames) {
  const iv=randomBytes(12);
  const cipher=createCipheriv('aes-256-gcm',Buffer.from(root.cursorKey,'hex'),iv);
  cipher.setAAD(Buffer.from(root.id));
  const body=Buffer.concat([cipher.update(JSON.stringify({root:root.id,frames}),'utf8'),cipher.final()]);
  return [iv,cipher.getAuthTag(),body].map(b=>b.toString('base64url')).join('.');
}
function decodeCursor(root,token) {
  if (!token) return [{relative:'',after:null,stamp:null}];
  if (typeof token!=='string'||token.length>98304) fail('invalid-cursor');
  let payload;
  try {
    const parts=token.split('.');
    if(parts.length!==3||parts.some(p=>!p||!/^[A-Za-z0-9_-]+$/.test(p)))fail('invalid-cursor');
    const [iv,tag,body]=parts.map(p=>Buffer.from(p,'base64url'));
    if(iv.length!==12||tag.length!==16||[iv,tag,body].some((b,i)=>b.toString('base64url')!==parts[i]))fail('invalid-cursor');
    const decipher=createDecipheriv('aes-256-gcm',Buffer.from(root.cursorKey,'hex'),iv);
    decipher.setAAD(Buffer.from(root.id));decipher.setAuthTag(tag);
    payload=JSON.parse(Buffer.concat([decipher.update(body),decipher.final()]).toString());
  }catch{fail('invalid-cursor');}
  if (payload.root!==root.id||!Array.isArray(payload.frames)||payload.frames.length<1||payload.frames.length>24) fail('invalid-cursor');
  for (const [i,f] of payload.frames.entries()) {
    if (!f||typeof f.relative!=='string'||f.relative.length>2048||f.relative.split('/').some(x=>x&&!safeName(x))||(f.after!==null&&!safeName(f.after))||(f.stamp!==null&&typeof f.stamp!=='string')||(!i&&f.relative!=='')||(i&&f.relative!==[payload.frames[i-1].relative,payload.frames[i-1].after].filter(Boolean).join('/'))) fail('invalid-cursor');
  }
  return payload.frames;
}
const MAX_DIR_ENTRIES=10000, MAX_DIR_LISTS=12, MAX_VISITS=600, MAX_DEPTH=23;
function directoryEntries(dir,io) {
  const handle=io.opendirSync(dir); const names=[];let n=0;
  try {
    for(let entry;(entry=handle.readSync())!==null;) {
      if(++n>MAX_DIR_ENTRIES)fail('directory-too-large');
      if(safeMediaEntryName(entry.name)&&!entry.isSymbolicLink()) names.push(entry.name);
    }
  }finally{handle.closeSync();}
  return names.sort(compare);
}
/** No stat of unsafe names, no fs.read* calls on media. Metadata MIME is extension only.
 * The cursor encodes a bounded DFS position authenticated to the enrolled root and directory
 * revisions. A directory changed since the previous page requires rescan, never silent omission.
 */
export function browseMediaRoot(root,{limit=50,cursor=null,io=fs,recordSelection}={}) {
  if(!Number.isInteger(limit)||limit<1||limit>100)fail('invalid-limit');
  const available=publicMediaRoot(root,io);
  const output={schema:'mesh.media-inventory/v1',nodeId:root.nodeId,rootId:root.id,rootRevision:available.rootRevision,availability:available.availability,items:[],nextCursor:null,exhausted:false,mediaBytesRead:0,metadataOnly:true};
  if(available.availability!=='available')return output;
  const frames=decodeCursor(root,cursor);
  for (const frame of frames) if(frame.stamp!==null && stamp(inspectDir(root,frame.relative,io).s)!==frame.stamp)fail('stale-cursor');
  let visited=0,dirs=0;
  const cache=new Map();
  while(frames.length&&output.items.length<limit&&visited<MAX_VISITS) {
    const frame=frames.at(-1);
    let entry=cache.get(frame.relative);
    if(!entry) {
      if(dirs>=MAX_DIR_LISTS)break;
      const {target,s}=inspectDir(root,frame.relative,io);
      if(frame.stamp!==null&&frame.stamp!==stamp(s))fail('stale-cursor');
      frame.stamp=stamp(s);
      const names=directoryEntries(target,io);
      const after=inspectDir(root,frame.relative,io);
      if(stamp(after.s)!==frame.stamp)fail('directory-changed');
      entry={target,names,from:frame.after===null?0:names.findIndex(n=>compare(n,frame.after)>0)};
      if(entry.from<0)entry.from=names.length;
      cache.set(frame.relative,entry);dirs++;
    }
    if(entry.from>=entry.names.length){frames.pop();continue;}
    const name=entry.names[entry.from++];frame.after=name;visited++;
    const relative=[frame.relative,name].filter(Boolean).join('/');
    if(relative.length>2048)continue;
    const pre=inspectDir(root,frame.relative,io);
    if(stamp(pre.s)!==frame.stamp)fail('directory-changed');
    const target=path.join(entry.target,name);
    let s;try{s=io.lstatSync(target);}catch(e){if(e.code==='ENOENT')fail('directory-changed');throw e;}
    if(s.isSymbolicLink()||s.dev!==root.dev)continue;
    const post=inspectDir(root,frame.relative,io);
    if(stamp(post.s)!==frame.stamp)fail('directory-changed');
    if(s.isDirectory()){
      if(frames.length<=MAX_DEPTH)frames.push({relative,after:null,stamp:null});
      else fail('directory-too-deep');
    }else if(s.isFile()){
      const format=formats.get(path.extname(name).toLowerCase());
      if(!format||!root.kinds.includes(format[0]))continue;
      const selection=selectionRecord(root,relative,s,format);
      output.items.push({id:selection.sourceId,version:selection.version,title:name,kind:format[0],mime:format[1],bytes:s.size,modifiedAt:s.mtime.toISOString(),availability:'available'});
      if(typeof recordSelection==='function')recordSelection(Object.freeze(selection));
    }
  }
  output.exhausted=frames.length===0;
  output.nextCursor=output.exhausted?null:encodeCursor(root,frames);
  output.visitedEntries=visited;output.visitedDirectories=dirs;
  return output;
}

/** Stable root identity revision and opaque item version (not a content hash). */
export function mediaRootRevision(root) {
 return mac(root.cursorKey,JSON.stringify([root.id,root.nodeId,root.dev,root.ino,root.enrolledAt,[...root.kinds].sort()]));
}
function selectionRecord(root,relative,s,format) {
 const sourceId=createHash('sha256').update(mac(root.cursorKey,relative+'\0'+s.dev+'\0'+s.ino)).digest('hex');
 const rootRevision=mediaRootRevision(root);
 const version=mac(root.cursorKey,JSON.stringify([rootRevision,sourceId,s.dev,s.ino,s.size,s.mtimeMs,s.ctimeMs]));
 return {sourceId,version,rootRevision,rootId:root.id,nodeId:root.nodeId,relative,dev:s.dev,ino:s.ino,bytes:s.size,mtimeMs:s.mtimeMs,ctimeMs:s.ctimeMs,kind:format[0],mime:format[1]};
}
/** Host-only metadata revalidation of an exact previously recorded selection.
 * No arbitrary user path argument, no opening media, no actual transport.
 */
export function revalidateRecordedMediaSelection(root,record,{io=fs}={}) {
 if(!record||record.rootId!==root.id||record.nodeId!==root.nodeId||record.rootRevision!==mediaRootRevision(root)||typeof record.relative!=='string'||!record.relative||record.relative.length>2048||record.relative.split('/').some(p=>!safeMediaEntryName(p)))fail('selection-unavailable');
 const parts=record.relative.split('/'),name=parts.pop(),parent=parts.join('/');
 const pre=inspectDir(root,parent,io),target=path.join(pre.target,name),s=io.lstatSync(target);
 if(!s.isFile()||s.isSymbolicLink()||s.dev!==root.dev||s.nlink!==1||io.realpathSync(target)!==target)fail('selection-unavailable');
 const post=inspectDir(root,parent,io);if(stamp(post.s)!==stamp(pre.s))fail('directory-changed');
 const format=formats.get(path.extname(name).toLowerCase());if(!format||!root.kinds.includes(format[0]))fail('selection-unavailable');
 const current=selectionRecord(root,record.relative,s,format);
 if(Object.keys(current).some(k=>record[k]!==current[k]))fail('selection-changed');
 return Object.freeze(current);
}
