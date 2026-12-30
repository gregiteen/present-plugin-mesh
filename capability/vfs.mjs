/**
 * Host-free Unified Mesh VFS capability brick.
 * Unifies local workspace roots (FileSystemVfs) and remote mesh peers (MeshVfs)
 * behind an injected transport ({ exec(node, argv, options) }).
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  FileSystemVfs,
  MemoryVfs,
  VfsConflictError,
  VfsPathError,
  VFS_LOCK_DIR,
  VFS_INTENT_DIR,
  bytesHash,
  isSafeVfsPath,
  parseVfsDocument,
  serializeVfsDocument,
  listVfsDocuments,
  listVfsDocumentsUnder,
  findVfsDocument,
  findVfsDocumentByType,
  findVfsDocumentByPath,
  listVfsDocumentsAsync,
  listVfsDocumentsUnderAsync,
  findVfsDocumentByPathAsync,
} from './vfs-documents.mjs';

export {
  FileSystemVfs,
  MemoryVfs,
  VfsConflictError,
  VfsPathError,
  VFS_LOCK_DIR,
  VFS_INTENT_DIR,
  bytesHash,
  parseVfsDocument,
  serializeVfsDocument,
  listVfsDocuments,
  listVfsDocumentsUnder,
  findVfsDocument,
  findVfsDocumentByType,
  findVfsDocumentByPath,
  listVfsDocumentsAsync,
  listVfsDocumentsUnderAsync,
  findVfsDocumentByPathAsync,
};

const SAFE_SEGMENT = /^[A-Za-z0-9._-]+$/;
const IGNORED_ROOT_DIRS = new Set(['node_modules']);

function asBuffer(value) {
  return Buffer.isBuffer(value) ? value : Buffer.from(String(value ?? ''), 'utf8');
}

function validateSegment(value, label) {
  const s = String(value || '').trim();
  if (!s || s === '.' || s === '..' || !SAFE_SEGMENT.test(s)) {
    throw new VfsPathError(`Invalid VFS ${label}: '${value}'.`);
  }
  return s;
}

function validateRelPath(relPath, { allowEmpty = false } = {}) {
  const normalized = String(relPath || '').replace(/\\/g, '/').replace(/^\/+/, '').replace(/\/+$/, '');
  if (!normalized) {
    if (allowEmpty) return '';
    throw new VfsPathError('VFS path must not be empty.');
  }
  if (!isSafeVfsPath(normalized)) {
    throw new VfsPathError(`Unsafe VFS path '${relPath}'.`);
  }
  const first = normalized.split('/')[0].toLowerCase();
  if (first === VFS_LOCK_DIR || first === VFS_INTENT_DIR) {
    throw new VfsPathError(`VFS path '${relPath}' is reserved.`);
  }
  return normalized;
}

export function parseVfsUri(uri, defaults = {}) {
  if (uri && typeof uri === 'object') {
    const node = validateSegment(uri.node || defaults.node || 'local', 'node');
    const root = validateSegment(uri.root || defaults.root, 'root');
    const rel = validateRelPath(uri.path || '', { allowEmpty: true });
    return { scheme: 'vfs', node, root, path: rel };
  }
  const raw = String(uri || '').trim();
  if (!raw) throw new VfsPathError('VFS URI is required.');

  const match = raw.match(/^(vfs|mesh):\/\/([^/]+)(?:\/(.*))?$/);
  if (match) {
    const [, scheme, rawNode, rest = ''] = match;
    const node = validateSegment(rawNode, 'node');
    const parts = rest.replace(/^\/+/, '').split('/').filter(Boolean);
    if (!parts.length) {
      if (defaults.root) {
        return { scheme, node, root: validateSegment(defaults.root, 'root'), path: '' };
      }
      throw new VfsPathError(`VFS URI '${raw}' must include a root folder.`);
    }
    const root = validateSegment(parts[0], 'root');
    const rel = validateRelPath(parts.slice(1).join('/'), { allowEmpty: true });
    return { scheme, node, root, path: rel };
  }

  const parts = raw.replace(/^\/+/, '').split('/').filter(Boolean);
  if (!parts.length) throw new VfsPathError(`VFS URI '${raw}' is empty.`);
  const node = validateSegment(defaults.node || 'local', 'node');
  if (defaults.root) {
    return { scheme: 'vfs', node, root: validateSegment(defaults.root, 'root'), path: validateRelPath(parts.join('/'), { allowEmpty: true }) };
  }
  const root = validateSegment(parts[0], 'root');
  const rel = validateRelPath(parts.slice(1).join('/'), { allowEmpty: true });
  return { scheme: 'vfs', node, root, path: rel };
}

export function formatVfsUri({ node = 'local', root, path: relPath = '' }) {
  const safeNode = validateSegment(node, 'node');
  const safeRoot = validateSegment(root, 'root');
  const safePath = validateRelPath(relPath, { allowEmpty: true });
  return safePath ? `vfs://${safeNode}/${safeRoot}/${safePath}` : `vfs://${safeNode}/${safeRoot}`;
}

function buildRemoteVfsScript(encodedPayload) {
  return [
    'const fs=require("node:fs"),path=require("node:path"),crypto=require("node:crypto"),os=require("node:os");',
    `const req=JSON.parse(Buffer.from(${JSON.stringify(encodedPayload)},"base64").toString("utf8"));`,
    'const base=req.workspaceBase.startsWith("~/")?path.join(os.homedir(),req.workspaceBase.slice(2)):req.workspaceBase;',
    'const rootDir=path.resolve(base,req.root);',
    'const reserved=new Set([".ssss-locks",".ssss-intents"]);',
    'function hash(buf){return "sha256:"+crypto.createHash("sha256").update(buf).digest("hex");}',
    'function resolveTarget(rel){',
    '  if(!rel)return rootDir;',
    '  if(rel.includes("\\0")||rel.startsWith("/")||rel.split("/").some(s=>s===""||s==="."||s===".."))throw Object.assign(new Error("Unsafe VFS path"),{code:"SSSS_VFS_PATH"});',
    '  if(reserved.has(rel.split("/")[0].toLowerCase()))throw Object.assign(new Error("Reserved VFS path"),{code:"SSSS_VFS_PATH"});',
    '  const target=path.resolve(rootDir,...rel.split("/"));',
    '  if(target!==rootDir&&!target.startsWith(rootDir+path.sep))throw Object.assign(new Error("VFS path escapes root"),{code:"SSSS_VFS_PATH"});',
    '  return target;',
    '}',
    'function checkPre(cur,pre={}){',
    '  if(pre.ifAbsent&&cur)throw Object.assign(new Error("Target already exists."),{code:"SSSS_VFS_CONFLICT"});',
    '  if(pre.ifPresent&&!cur)throw Object.assign(new Error("Target does not exist."),{code:"SSSS_VFS_CONFLICT"});',
    '  if(pre.version!==undefined&&(cur?cur.version:null)!==pre.version)throw Object.assign(new Error("Version mismatch."),{code:"SSSS_VFS_CONFLICT"});',
    '}',
    'try{',
    '  const op=req.op;',
    '  if(op==="roots"){',
    '    if(!fs.existsSync(base)){process.stdout.write(JSON.stringify({ok:true,roots:[]}));return;}',
    '    const roots=fs.readdirSync(base,{withFileTypes:true}).filter(e=>e.isDirectory()&&!e.name.startsWith(".")&&e.name!=="node_modules").map(e=>e.name).sort();',
    '    process.stdout.write(JSON.stringify({ok:true,workspaceBase:base,roots}));return;',
    '  }',
    '  const target=resolveTarget(req.path||"");',
    '  if(op==="read"||op==="stat"){',
    '    if(!fs.existsSync(target)){process.stdout.write(JSON.stringify({ok:true,entry:null}));return;}',
    '    const st=fs.lstatSync(target);',
    '    if(st.isSymbolicLink()||!st.isFile())throw Object.assign(new Error("Not a regular file"),{code:"SSSS_VFS_PATH"});',
    '    const buf=fs.readFileSync(target);const h=hash(buf);',
    '    const entry=op==="stat"?{path:req.path,kind:"file",size:buf.length,hash:h,version:h}:{path:req.path,size:buf.length,hash:h,version:h,base64:buf.toString("base64")};',
    '    process.stdout.write(JSON.stringify({ok:true,entry}));return;',
    '  }',
    '  if(op==="list"){',
    '    if(!fs.existsSync(target)){process.stdout.write(JSON.stringify({ok:true,entries:[]}));return;}',
    '    const limit=Math.min(Math.max(1,Number(req.limit||200)),2000);',
    '    const out=[];const stack=[target];',
    '    while(stack.length&&out.length<limit){',
    '      const dir=stack.pop();',
    '      const stDir=fs.lstatSync(dir);',
    '      if(stDir.isFile()){const buf=fs.readFileSync(dir);const h=hash(buf);out.push({path:path.relative(rootDir,dir).split(path.sep).join("/"),kind:"file",size:buf.length,hash:h,version:h});continue;}',
    '      for(const e of fs.readdirSync(dir,{withFileTypes:true}).sort((a,b)=>a.name.localeCompare(b.name))){',
    '        if(e.name===".git"||e.name==="node_modules"||reserved.has(e.name))continue;',
    '        const full=path.join(dir,e.name);',
    '        if(e.isSymbolicLink())continue;',
    '        if(e.isDirectory())stack.push(full);',
    '        else if(e.isFile()){const buf=fs.readFileSync(full);const h=hash(buf);out.push({path:path.relative(rootDir,full).split(path.sep).join("/"),kind:"file",size:buf.length,hash:h,version:h});if(out.length>=limit)break;}',
    '      }',
    '    }',
    '    process.stdout.write(JSON.stringify({ok:true,entries:out}));return;',
    '  }',
    '  if(op==="writeAtomic"||op==="append"){',
    '    let cur=null;',
    '    if(fs.existsSync(target)){const st=fs.lstatSync(target);if(st.isSymbolicLink()||!st.isFile())throw Object.assign(new Error("Not a regular file"),{code:"SSSS_VFS_PATH"});const b=fs.readFileSync(target);const h=hash(b);cur={bytes:b,hash:h,version:h};}',
    '    checkPre(cur,req.precondition||{});',
    '    const incoming=Buffer.from(req.base64||"","base64");',
    '    const next=op==="append"&&cur?Buffer.concat([cur.bytes,incoming]):incoming;',
    '    fs.mkdirSync(path.dirname(target),{recursive:true});',
    '    const tmp=target+".vfs-tmp-"+process.pid+"-"+Date.now();',
    '    fs.writeFileSync(tmp,next);fs.renameSync(tmp,target);',
    '    const h=hash(next);',
    '    process.stdout.write(JSON.stringify({ok:true,result:{path:req.path,hash:h,version:h,size:next.length}}));return;',
    '  }',
    '  if(op==="remove"){',
    '    let cur=null;',
    '    if(fs.existsSync(target)){const st=fs.lstatSync(target);if(st.isSymbolicLink()||!st.isFile())throw Object.assign(new Error("Not a regular file"),{code:"SSSS_VFS_PATH"});const b=fs.readFileSync(target);const h=hash(b);cur={hash:h,version:h};}',
    '    checkPre(cur,req.precondition||{});',
    '    if(!cur){process.stdout.write(JSON.stringify({ok:true,result:{path:req.path,removed:false}}));return;}',
    '    fs.unlinkSync(target);',
    '    process.stdout.write(JSON.stringify({ok:true,result:{path:req.path,removed:true,previous_hash:cur.hash}}));return;',
    '  }',
    '  throw new Error("Unknown op: "+op);',
    '}catch(err){',
    '  process.stdout.write(JSON.stringify({ok:false,code:err.code||"VFS_REMOTE_ERROR",error:err.message||String(err)}));',
    '}',
  ].join('');
}

export class MeshVfs {
  constructor({ node, root, workspaceBase = '~/github', transport }) {
    this.node = validateSegment(node, 'node');
    this.root = validateSegment(root, 'root');
    this.workspaceBase = String(workspaceBase || '~/github');
    if (!transport || typeof transport.exec !== 'function') {
      throw new Error('MeshVfs requires an injected transport with an exec(node, command, options) method.');
    }
    this.transport = transport;
  }

  async #rpc(payload) {
    const encoded = Buffer.from(JSON.stringify({
      workspaceBase: this.workspaceBase,
      root: this.root,
      ...payload,
    }), 'utf8').toString('base64');

    const script = `(function(){${buildRemoteVfsScript(encoded)}})()`;
    const response = await this.transport.exec(this.node, ['node', '-e', script], {
      timeoutMs: 60000,
      payload: { workspaceBase: this.workspaceBase, root: this.root, ...payload },
    });
    let parsed = null;
    if (response && typeof response === 'object' && typeof response.ok === 'boolean' && !('stdout' in response)) {
      parsed = response;
    } else {
      const stdout = String(response?.stdout ?? '').trim();
      if (!stdout) {
        const stderr = String(response?.stderr ?? response?.error ?? '').trim();
        throw new Error(`Mesh VFS transport returned empty output on node "${this.node}"${stderr ? `: ${stderr}` : ''}.`);
      }
      try {
        parsed = JSON.parse(stdout);
      } catch {
        throw new Error(`Mesh VFS received non-JSON output on node "${this.node}": ${stdout.slice(0, 200)}`);
      }
    }
    if (!parsed.ok) {
      if (parsed.code === 'SSSS_VFS_CONFLICT') throw new VfsConflictError(parsed.error || 'VFS conflict on remote node.');
      if (parsed.code === 'SSSS_VFS_PATH') throw new VfsPathError(parsed.error || 'Unsafe VFS path on remote node.');
      throw new Error(parsed.error || `Remote VFS error on '${this.node}'.`);
    }
    return parsed;
  }

  async read(vfsPath) {
    const safePath = validateRelPath(vfsPath);
    const res = await this.#rpc({ op: 'read', path: safePath });
    if (!res.entry) return null;
    const bytes = Buffer.from(res.entry.base64, 'base64');
    return { bytes, hash: res.entry.hash, version: res.entry.version };
  }

  async stat(vfsPath) {
    const safePath = validateRelPath(vfsPath);
    const res = await this.#rpc({ op: 'stat', path: safePath });
    return res.entry || null;
  }

  async *list(prefix = '', { limit = 200 } = {}) {
    const safePrefix = validateRelPath(prefix, { allowEmpty: true });
    const res = await this.#rpc({ op: 'list', path: safePrefix, limit });
    for (const entry of res.entries || []) yield entry;
  }

  async writeAtomic(vfsPath, bytes, precondition = {}) {
    const safePath = validateRelPath(vfsPath);
    const buf = asBuffer(bytes);
    const res = await this.#rpc({
      op: 'writeAtomic',
      path: safePath,
      base64: buf.toString('base64'),
      precondition,
    });
    return res.result;
  }

  async append(vfsPath, bytes, precondition = {}) {
    const safePath = validateRelPath(vfsPath);
    const buf = asBuffer(bytes);
    const res = await this.#rpc({
      op: 'append',
      path: safePath,
      base64: buf.toString('base64'),
      precondition,
    });
    return res.result;
  }

  async remove(vfsPath, precondition = {}) {
    const safePath = validateRelPath(vfsPath);
    const res = await this.#rpc({ op: 'remove', path: safePath, precondition });
    return res.result;
  }
}

export function auditWorkspaceVfs(workspaceBase, { archivedFolders = [], includeArchived = true } = {}) {
  if (!workspaceBase || !fs.existsSync(workspaceBase)) {
    throw new VfsPathError(`Workspace base does not exist: '${workspaceBase}'.`);
  }
  const archivedSet = new Set(archivedFolders);
  const resolvedBase = path.resolve(workspaceBase);
  const folders = [];
  const counts = { total: 0, canonical: 0, delegates: 0, custom: 0, none: 0, archived: 0 };

  for (const entry of fs.readdirSync(resolvedBase, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    if (!entry.isDirectory() || entry.name.startsWith('.') || IGNORED_ROOT_DIRS.has(entry.name)) continue;
    const folderPath = path.join(resolvedBase, entry.name);
    const isArchived = archivedSet.has(entry.name);
    if (isArchived && !includeArchived) continue;

    counts.total += 1;
    if (isArchived) {
      counts.archived += 1;
      folders.push({ folder: entry.name, status: 'archived', files: [], note: 'Excluded archived workspace.' });
      continue;
    }

    const candidates = [
      'src/vfs.mjs',
      'capability/vfs.mjs',
      'capability/index.mjs',
      'capability/documents.mjs',
      'src/core/vfs-documents.mjs',
      'src/vfs-documents.mjs',
      'apps/web/lib/vfs.ts',
      'apps/web/lib/vfs-paths.ts',
    ];
    const found = candidates.filter((rel) => fs.existsSync(path.join(folderPath, rel)));

    let status = 'none';
    let note = 'Addressed via unified Mesh VFS.';
    if (entry.name === 'ssss' && found.includes('src/vfs.mjs')) {
      status = 'canonical';
      note = 'Canonical SSSS VFS contract engine.';
    } else if (found.includes('capability/vfs.mjs')) {
      status = 'canonical';
      note = 'Unified Mesh + VFS capability owner.';
    } else if (found.includes('src/core/vfs-documents.mjs') || found.includes('src/vfs-documents.mjs')) {
      status = 'delegates';
      note = 'Delegates to unified VFS document contract.';
    } else if (found.includes('apps/web/lib/vfs.ts')) {
      status = 'custom';
      note = 'Application-level VFS wrapper with SSSS projection sync.';
    }

    counts[status] += 1;
    folders.push({ folder: entry.name, status, files: found, note });
  }

  return {
    workspaceBase: resolvedBase,
    auditedAt: new Date().toISOString(),
    counts,
    folders,
  };
}

export class UnifiedVfs {
  #localCache = new Map();
  #remoteCache = new Map();

  constructor({ workspaceBase, localNode = 'local', nodes = [], transport = null, remoteWorkspaceBase = '~/github' } = {}) {
    if (!workspaceBase) throw new Error('UnifiedVfs requires workspaceBase.');
    this.workspaceBase = path.resolve(workspaceBase);
    this.localNode = localNode;
    this.nodes = Array.isArray(nodes) ? nodes : [];
    this.transport = transport;
    this.remoteWorkspaceBase = remoteWorkspaceBase;
  }

  #isLocalNode(node) {
    if (node === 'local' || node === this.localNode) return true;
    const match = this.nodes.find((n) => n.self && (n.hostname === node || n.os_hostname === node || n.ip === node || String(n.id) === String(node)));
    return Boolean(match);
  }

  listRoots({ includeHidden = false } = {}) {
    const localRoots = [];
    if (fs.existsSync(this.workspaceBase)) {
      for (const entry of fs.readdirSync(this.workspaceBase, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
        if (!entry.isDirectory()) continue;
        if (!includeHidden && entry.name.startsWith('.')) continue;
        if (IGNORED_ROOT_DIRS.has(entry.name)) continue;
        const full = path.join(this.workspaceBase, entry.name);
        localRoots.push({
          root: entry.name,
          node: 'local',
          uri: formatVfsUri({ node: 'local', root: entry.name }),
          path: full,
          isGitRepo: fs.existsSync(path.join(full, '.git')),
        });
      }
    }

    const meshNodes = this.nodes.map((n) => {
      const slug = String(n.hostname || n.os_hostname || n.ip || n.id || 'node').split('.')[0];
      return {
        id: n.id,
        title: n.title || n.hostname || n.os_hostname || n.ip,
        hostname: n.hostname || n.os_hostname || n.ip,
        osHostname: n.os_hostname || null,
        ip: n.ip || null,
        online: Boolean(n.online),
        self: Boolean(n.self),
        accessState: n.access_state || 'unknown',
        uriPrefix: `vfs://${slug}/`,
      };
    });

    return {
      workspaceBase: this.workspaceBase,
      localCount: localRoots.length,
      meshNodeCount: meshNodes.length,
      localRoots,
      meshNodes,
    };
  }

  resolveAdapter(uriOrTarget, defaults = {}) {
    const parsed = parseVfsUri(uriOrTarget, defaults);
    if (this.#isLocalNode(parsed.node)) {
      const rootDir = path.resolve(this.workspaceBase, parsed.root);
      if (!rootDir.startsWith(`${this.workspaceBase}${path.sep}`)) {
        throw new VfsPathError(`Root '${parsed.root}' escapes workspaceBase.`);
      }
      if (!fs.existsSync(rootDir)) {
        throw new VfsPathError(`Local VFS root '${parsed.root}' does not exist under '${this.workspaceBase}'.`);
      }
      let adapter = this.#localCache.get(rootDir);
      if (!adapter) {
        adapter = new FileSystemVfs(rootDir, { createRoot: false });
        this.#localCache.set(rootDir, adapter);
      }
      return { adapter, parsed, locality: 'local' };
    }

    if (!this.transport) {
      throw new Error(`Cannot reach remote node '${parsed.node}': no mesh transport configured.`);
    }
    const key = `${parsed.node}::${parsed.root}`;
    let adapter = this.#remoteCache.get(key);
    if (!adapter) {
      adapter = new MeshVfs({
        node: parsed.node,
        root: parsed.root,
        workspaceBase: this.remoteWorkspaceBase,
        transport: this.transport,
      });
      this.#remoteCache.set(key, adapter);
    }
    return { adapter, parsed, locality: 'mesh' };
  }

  async read(uri, defaults = {}) {
    const { adapter, parsed, locality } = this.resolveAdapter(uri, defaults);
    if (!parsed.path) throw new VfsPathError(`Read requires a file path in '${formatVfsUri(parsed)}'.`);
    const result = await adapter.read(parsed.path);
    if (!result) return null;
    return {
      ...result,
      uri: formatVfsUri(parsed),
      node: parsed.node,
      root: parsed.root,
      path: parsed.path,
      locality,
    };
  }

  async stat(uri, defaults = {}) {
    const { adapter, parsed, locality } = this.resolveAdapter(uri, defaults);
    if (!parsed.path) throw new VfsPathError(`Stat requires a file path in '${formatVfsUri(parsed)}'.`);
    const result = await adapter.stat(parsed.path);
    if (!result) return null;
    return {
      ...result,
      uri: formatVfsUri(parsed),
      node: parsed.node,
      root: parsed.root,
      locality,
    };
  }

  async list(uri, { limit = 200, defaults = {} } = {}) {
    const { adapter, parsed, locality } = this.resolveAdapter(uri, defaults);
    const maxItems = Math.min(Math.max(1, Number(limit) || 200), 2000);
    const entries = [];
    for await (const entry of adapter.list(parsed.path, { limit: maxItems })) {
      entries.push({
        ...entry,
        uri: formatVfsUri({ node: parsed.node, root: parsed.root, path: entry.path }),
        node: parsed.node,
        root: parsed.root,
        locality,
      });
      if (entries.length >= maxItems) break;
    }
    return {
      uri: formatVfsUri(parsed),
      node: parsed.node,
      root: parsed.root,
      prefix: parsed.path,
      locality,
      count: entries.length,
      truncated: entries.length >= maxItems,
      entries,
    };
  }

  async writeAtomic(uri, bytes, precondition = {}, defaults = {}) {
    const { adapter, parsed, locality } = this.resolveAdapter(uri, defaults);
    if (!parsed.path) throw new VfsPathError(`Write requires a file path in '${formatVfsUri(parsed)}'.`);
    const result = await adapter.writeAtomic(parsed.path, bytes, precondition);
    return { ...result, uri: formatVfsUri(parsed), node: parsed.node, root: parsed.root, locality };
  }

  async append(uri, bytes, precondition = {}, defaults = {}) {
    const { adapter, parsed, locality } = this.resolveAdapter(uri, defaults);
    if (!parsed.path) throw new VfsPathError(`Append requires a file path in '${formatVfsUri(parsed)}'.`);
    const result = await adapter.append(parsed.path, bytes, precondition);
    return { ...result, uri: formatVfsUri(parsed), node: parsed.node, root: parsed.root, locality };
  }

  async remove(uri, precondition = {}, defaults = {}) {
    const { adapter, parsed, locality } = this.resolveAdapter(uri, defaults);
    if (!parsed.path) throw new VfsPathError(`Remove requires a file path in '${formatVfsUri(parsed)}'.`);
    const result = await adapter.remove(parsed.path, precondition);
    return { ...result, uri: formatVfsUri(parsed), node: parsed.node, root: parsed.root, locality };
  }

  async copy(sourceUri, targetUri, precondition = {}) {
    const source = await this.read(sourceUri);
    if (!source) throw new VfsPathError(`Source VFS file not found: '${sourceUri}'.`);
    const written = await this.writeAtomic(targetUri, source.bytes, precondition);
    if (written.hash !== source.hash) {
      throw new Error(`SHA-256 verification failed after copy: expected ${source.hash}, got ${written.hash}.`);
    }
    return {
      sourceUri: source.uri,
      targetUri: written.uri,
      size: written.size,
      hash: written.hash,
      verified: true,
    };
  }

  async sync(sourceUri, targetUri, { dryRun = false, limit = 500 } = {}) {
    const srcParsed = parseVfsUri(sourceUri);
    const dstParsed = parseVfsUri(targetUri);
    const srcList = await this.list(srcParsed, { limit });
    const dstList = await this.list(dstParsed, { limit });

    const stripPrefix = (p, prefix) => (prefix && p.startsWith(`${prefix}/`) ? p.slice(prefix.length + 1) : p);
    const dstByRel = new Map();
    for (const entry of dstList.entries) {
      dstByRel.set(stripPrefix(entry.path, dstParsed.path), entry);
    }

    const copied = [];
    const unchanged = [];
    for (const entry of srcList.entries) {
      const rel = stripPrefix(entry.path, srcParsed.path);
      const targetPath = dstParsed.path ? `${dstParsed.path}/${rel}` : rel;
      const targetFileUri = formatVfsUri({ node: dstParsed.node, root: dstParsed.root, path: targetPath });
      const existing = dstByRel.get(rel);
      if (existing && existing.hash === entry.hash) {
        unchanged.push({ path: rel, hash: entry.hash });
        continue;
      }
      if (dryRun) {
        copied.push({ path: rel, targetUri: targetFileUri, hash: entry.hash, action: existing ? 'would-update' : 'would-create' });
      } else {
        const res = await this.copy(entry.uri, targetFileUri);
        copied.push({ path: rel, targetUri: res.targetUri, hash: res.hash, action: existing ? 'updated' : 'created' });
      }
    }

    return {
      sourceUri: formatVfsUri(srcParsed),
      targetUri: formatVfsUri(dstParsed),
      dryRun: Boolean(dryRun),
      copiedCount: copied.length,
      unchangedCount: unchanged.length,
      copied,
      unchanged,
    };
  }
}

export function createVfs(options) {
  return new UnifiedVfs(options);
}
