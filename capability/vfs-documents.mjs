/**
 * Host-free SSSS VFS primitives and Markdown frontmatter document helpers.
 * Uses only Node.js built-ins so standalone applications can vendor capability/ directly.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const VFS_LOCK_DIR = '.ssss-locks';
export const VFS_INTENT_DIR = '.ssss-intents';

export class VfsPathError extends Error {
  constructor(message) {
    super(message);
    this.name = 'VfsPathError';
    this.code = 'SSSS_VFS_PATH';
  }
}

export class VfsConflictError extends Error {
  constructor(message) {
    super(message);
    this.name = 'VfsConflictError';
    this.code = 'SSSS_VFS_CONFLICT';
  }
}

export function bytesHash(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input ?? ''), 'utf8');
  return `sha256:${crypto.createHash('sha256').update(buf).digest('hex')}`;
}

export function isSafeVfsPath(relPath) {
  if (typeof relPath !== 'string') return false;
  const trimmed = relPath.trim();
  if (!trimmed || trimmed.includes('\0') || trimmed.startsWith('/') || trimmed.includes('\\')) return false;
  const parts = trimmed.split('/');
  return parts.every((seg) => seg.length > 0 && seg !== '.' && seg !== '..');
}

function normalizePrefix(value) {
  return String(value || '').split(path.sep).join('/').replace(/^\/+/, '').replace(/\/+$/, '');
}

function checkPrecondition(current, precondition = {}) {
  if (precondition.ifAbsent && current) {
    throw new VfsConflictError('Target already exists.');
  }
  if (precondition.ifPresent && !current) {
    throw new VfsConflictError('Target does not exist.');
  }
  if (precondition.version !== undefined && (current ? current.version : null) !== precondition.version) {
    throw new VfsConflictError('Version precondition mismatch.');
  }
}

export class MemoryVfs {
  #files = new Map();

  #norm(vfsPath, { allowEmpty = false } = {}) {
    const clean = normalizePrefix(vfsPath);
    if (!clean) {
      if (allowEmpty) return '';
      throw new VfsPathError('VFS path must not be empty.');
    }
    if (!isSafeVfsPath(clean)) throw new VfsPathError(`Unsafe VFS path '${vfsPath}'.`);
    const first = clean.split('/')[0].toLowerCase();
    if (first === VFS_LOCK_DIR || first === VFS_INTENT_DIR) {
      throw new VfsPathError(`Reserved VFS path '${vfsPath}'.`);
    }
    return clean;
  }

  async read(vfsPath) {
    const key = this.#norm(vfsPath);
    const cur = this.#files.get(key);
    if (!cur) return null;
    return { bytes: Buffer.from(cur.bytes), hash: cur.hash, version: cur.hash };
  }

  async stat(vfsPath) {
    const key = this.#norm(vfsPath);
    const cur = this.#files.get(key);
    if (!cur) return null;
    return { path: key, kind: 'file', size: cur.bytes.length, hash: cur.hash, version: cur.hash };
  }

  async *list(prefix = '', { limit = 200 } = {}) {
    const norm = this.#norm(prefix, { allowEmpty: true });
    let count = 0;
    for (const key of [...this.#files.keys()].sort()) {
      if (norm && key !== norm && !key.startsWith(`${norm}/`)) continue;
      const cur = this.#files.get(key);
      yield { path: key, kind: 'file', size: cur.bytes.length, hash: cur.hash, version: cur.hash };
      count += 1;
      if (count >= limit) break;
    }
  }

  async writeAtomic(vfsPath, bytes, precondition = {}) {
    const key = this.#norm(vfsPath);
    const cur = this.#files.get(key) || null;
    checkPrecondition(cur ? { version: cur.hash } : null, precondition);
    const buf = Buffer.isBuffer(bytes) ? Buffer.from(bytes) : Buffer.from(String(bytes ?? ''), 'utf8');
    const hash = bytesHash(buf);
    this.#files.set(key, { bytes: buf, hash });
    return { path: key, size: buf.length, hash, version: hash };
  }

  async append(vfsPath, bytes, precondition = {}) {
    const key = this.#norm(vfsPath);
    const cur = this.#files.get(key) || null;
    checkPrecondition(cur ? { version: cur.hash } : null, precondition);
    const add = Buffer.isBuffer(bytes) ? bytes : Buffer.from(String(bytes ?? ''), 'utf8');
    const next = cur ? Buffer.concat([cur.bytes, add]) : Buffer.from(add);
    const hash = bytesHash(next);
    this.#files.set(key, { bytes: next, hash });
    return { path: key, size: next.length, hash, version: hash };
  }

  async remove(vfsPath, precondition = {}) {
    const key = this.#norm(vfsPath);
    const cur = this.#files.get(key) || null;
    checkPrecondition(cur ? { version: cur.hash } : null, precondition);
    if (!cur) return { path: key, removed: false };
    this.#files.delete(key);
    return { path: key, removed: true, previous_hash: cur.hash };
  }
}

export class FileSystemVfs {
  constructor(rootDir, { createRoot = false } = {}) {
    if (!rootDir || typeof rootDir !== 'string') throw new VfsPathError('FileSystemVfs requires rootDir.');
    this.rootDir = path.resolve(rootDir);
    if (createRoot && !fs.existsSync(this.rootDir)) {
      fs.mkdirSync(this.rootDir, { recursive: true });
    }
  }

  #resolve(relPath, { allowEmpty = false } = {}) {
    const norm = normalizePrefix(relPath);
    if (!norm) {
      if (allowEmpty) return { norm: '', abs: this.rootDir };
      throw new VfsPathError('VFS path must not be empty.');
    }
    if (!isSafeVfsPath(norm)) throw new VfsPathError(`Unsafe VFS path '${relPath}'.`);
    const first = norm.split('/')[0].toLowerCase();
    if (first === VFS_LOCK_DIR || first === VFS_INTENT_DIR) {
      throw new VfsPathError(`Reserved VFS path '${relPath}'.`);
    }
    const abs = path.resolve(this.rootDir, ...norm.split('/'));
    if (abs !== this.rootDir && !abs.startsWith(`${this.rootDir}${path.sep}`)) {
      throw new VfsPathError(`VFS path '${relPath}' escapes root.`);
    }
    return { norm, abs };
  }

  async read(vfsPath) {
    const { abs } = this.#resolve(vfsPath);
    if (!fs.existsSync(abs)) return null;
    const st = fs.lstatSync(abs);
    if (st.isSymbolicLink() || !st.isFile()) throw new VfsPathError(`Not a regular file: '${vfsPath}'.`);
    const bytes = fs.readFileSync(abs);
    const hash = bytesHash(bytes);
    return { bytes, hash, version: hash };
  }

  async stat(vfsPath) {
    const { norm, abs } = this.#resolve(vfsPath);
    if (!fs.existsSync(abs)) return null;
    const st = fs.lstatSync(abs);
    if (st.isSymbolicLink() || !st.isFile()) throw new VfsPathError(`Not a regular file: '${vfsPath}'.`);
    const bytes = fs.readFileSync(abs);
    const hash = bytesHash(bytes);
    return { path: norm, kind: 'file', size: bytes.length, hash, version: hash };
  }

  async *list(prefix = '', { limit = 200 } = {}) {
    const { abs } = this.#resolve(prefix, { allowEmpty: true });
    if (!fs.existsSync(abs)) return;
    const max = Math.min(Math.max(1, Number(limit) || 200), 2000);
    let count = 0;
    const stack = [abs];
    while (stack.length > 0 && count < max) {
      const cur = stack.pop();
      const st = fs.lstatSync(cur);
      if (st.isSymbolicLink()) continue;
      if (st.isFile()) {
        const bytes = fs.readFileSync(cur);
        const hash = bytesHash(bytes);
        const rel = path.relative(this.rootDir, cur).split(path.sep).join('/');
        yield { path: rel, kind: 'file', size: bytes.length, hash, version: hash };
        count += 1;
        continue;
      }
      const entries = fs.readdirSync(cur, { withFileTypes: true }).sort((a, b) => b.name.localeCompare(a.name));
      for (const entry of entries) {
        if (entry.name === '.git' || entry.name === 'node_modules' || entry.name === VFS_LOCK_DIR || entry.name === VFS_INTENT_DIR) continue;
        if (entry.isSymbolicLink()) continue;
        stack.push(path.join(cur, entry.name));
      }
    }
  }

  async writeAtomic(vfsPath, bytes, precondition = {}) {
    const { norm, abs } = this.#resolve(vfsPath);
    const current = await this.read(norm);
    checkPrecondition(current, precondition);
    const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(String(bytes ?? ''), 'utf8');
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    const tmp = `${abs}.vfs-tmp-${process.pid}-${Date.now()}`;
    fs.writeFileSync(tmp, buf);
    fs.renameSync(tmp, abs);
    const hash = bytesHash(buf);
    return { path: norm, size: buf.length, hash, version: hash };
  }

  async append(vfsPath, bytes, precondition = {}) {
    const { norm } = this.#resolve(vfsPath);
    const current = await this.read(norm);
    checkPrecondition(current, precondition);
    const incoming = Buffer.isBuffer(bytes) ? bytes : Buffer.from(String(bytes ?? ''), 'utf8');
    const next = current ? Buffer.concat([current.bytes, incoming]) : incoming;
    return this.writeAtomic(norm, next);
  }

  async remove(vfsPath, precondition = {}) {
    const { norm, abs } = this.#resolve(vfsPath);
    const current = await this.read(norm);
    checkPrecondition(current, precondition);
    if (!current) return { path: norm, removed: false };
    fs.unlinkSync(abs);
    return { path: norm, removed: true, previous_hash: current.hash };
  }
}

function parseScalar(raw) {
  const s = raw.trim();
  if (!s || s === 'null' || s === '~') return null;
  if (s === 'true') return true;
  if (s === 'false') return false;
  if (s === '[]') return [];
  if (s === '{}') return {};
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    if (s.startsWith('"')) {
      try { return JSON.parse(s); } catch { return s.slice(1, -1); }
    }
    return s.slice(1, -1).replace(/''/g, "'");
  }
  if ((s.startsWith('[') && s.endsWith(']')) || (s.startsWith('{') && s.endsWith('}'))) {
    try { return JSON.parse(s); } catch {}
  }
  if (/^-?(?:0|[1-9]\d*)(?:\.\d+)?$/.test(s)) return Number(s);
  return s;
}

function parseFrontmatterBlock(yamlText) {
  const data = {};
  const lines = yamlText.split(/\r?\n/);
  let currentListKey = null;
  for (const line of lines) {
    if (!line.trim() || line.trim().startsWith('#')) continue;
    const listMatch = line.match(/^\s+-\s+(.*)$/);
    if (listMatch && currentListKey) {
      data[currentListKey].push(parseScalar(listMatch[1]));
      continue;
    }
    currentListKey = null;
    const kv = line.match(/^([A-Za-z0-9_.-]+)\s*:\s*(.*)$/);
    if (!kv) continue;
    const [, key, rest] = kv;
    if (!rest.trim()) {
      data[key] = [];
      currentListKey = key;
    } else {
      data[key] = parseScalar(rest);
    }
  }
  return data;
}

export function parseVfsDocument(content, vfsPath) {
  const raw = String(content ?? '');
  const match = raw.match(/^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)([\s\S]*)$/);
  const data = match ? parseFrontmatterBlock(match[1]) : {};
  const body = (match ? match[2] : raw).trim();
  return {
    ...data,
    frontmatter: data,
    body,
    vfs_path: normalizePrefix(vfsPath),
  };
}

export function serializeVfsDocument(frontmatter = {}, body = '') {
  const entries = Object.entries(frontmatter || {});
  const yamlLines = entries.map(([k, v]) => `${k}: ${JSON.stringify(v ?? null)}`);
  const textBody = String(body ?? '').trim();
  return `---\n${yamlLines.join('\n')}\n---\n${textBody ? `\n${textBody}\n` : ''}`;
}

function resolveLocalPath(vfsPath, vaultRoot) {
  const normalized = normalizePrefix(vfsPath);
  if (normalized && !isSafeVfsPath(normalized)) return null;
  const resolvedRoot = path.resolve(vaultRoot);
  const resolvedPath = normalized ? path.resolve(resolvedRoot, normalized) : resolvedRoot;
  if (resolvedPath !== resolvedRoot && !resolvedPath.startsWith(`${resolvedRoot}${path.sep}`)) return null;
  return { normalized, resolvedPath };
}

function walkLocalMarkdown(root, current = root, output = []) {
  if (!fs.existsSync(current)) return output;
  for (const entry of fs.readdirSync(current, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    if (entry.name.startsWith('.')) continue;
    const fullPath = path.join(current, entry.name);
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) walkLocalMarkdown(root, fullPath, output);
    else if (entry.isFile() && entry.name.endsWith('.md')) output.push(fullPath);
  }
  return output;
}

function parseLocalFile(filePath, vaultRoot) {
  try {
    const raw = fs.readFileSync(filePath, 'utf8');
    const rel = path.relative(vaultRoot, filePath).split(path.sep).join('/');
    return parseVfsDocument(raw, rel);
  } catch {
    return null;
  }
}

export function listVfsDocuments(vaultRoot) {
  if (!vaultRoot || typeof vaultRoot !== 'string') {
    throw new VfsPathError('listVfsDocuments requires a local vaultRoot string.');
  }
  return walkLocalMarkdown(vaultRoot).map((f) => parseLocalFile(f, vaultRoot)).filter(Boolean);
}

export function listVfsDocumentsUnder(vfsPrefix, vaultRoot) {
  if (!vaultRoot || typeof vaultRoot !== 'string') {
    throw new VfsPathError('listVfsDocumentsUnder requires a local vaultRoot string.');
  }
  const target = resolveLocalPath(vfsPrefix, vaultRoot);
  if (!target || !fs.existsSync(target.resolvedPath)) return [];
  const stat = fs.lstatSync(target.resolvedPath);
  if (stat.isSymbolicLink()) return [];
  if (stat.isFile()) {
    if (!target.normalized.endsWith('.md')) return [];
    const doc = parseLocalFile(target.resolvedPath, vaultRoot);
    return doc ? [doc] : [];
  }
  return walkLocalMarkdown(vaultRoot, target.resolvedPath, []).map((f) => parseLocalFile(f, vaultRoot)).filter(Boolean);
}

export function findVfsDocument(predicate, vaultRoot) {
  return listVfsDocuments(vaultRoot).find(predicate) || null;
}

export function findVfsDocumentByType(type, vaultRoot) {
  return findVfsDocument((doc) => doc.type === type, vaultRoot);
}

export function findVfsDocumentByPath(vfsPath, vaultRoot) {
  if (!vaultRoot || typeof vaultRoot !== 'string') {
    throw new VfsPathError('findVfsDocumentByPath requires a local vaultRoot string.');
  }
  const target = resolveLocalPath(vfsPath, vaultRoot);
  if (!target || !target.normalized.endsWith('.md') || !fs.existsSync(target.resolvedPath)) return null;
  const stat = fs.lstatSync(target.resolvedPath);
  if (stat.isSymbolicLink() || !stat.isFile()) return null;
  return parseLocalFile(target.resolvedPath, vaultRoot);
}

export async function listVfsDocumentsAsync(vfs, prefix = '') {
  const normalized = normalizePrefix(prefix);
  if (normalized && !isSafeVfsPath(normalized)) {
    throw new VfsPathError(`Unsafe VFS prefix '${prefix}'.`);
  }
  const docs = [];
  for await (const entry of vfs.list(normalized)) {
    if (!entry?.path || !entry.path.endsWith('.md')) continue;
    const file = await vfs.read(entry.path);
    if (!file) continue;
    const doc = parseVfsDocument(file.bytes.toString('utf8'), entry.path);
    if (doc) docs.push({ ...doc, hash: file.hash, version: file.version, size: file.bytes.length });
  }
  return docs;
}

export async function listVfsDocumentsUnderAsync(vfsPrefix, vfs) {
  return listVfsDocumentsAsync(vfs, vfsPrefix);
}

export async function findVfsDocumentByPathAsync(vfsPath, vfs) {
  const normalized = normalizePrefix(vfsPath);
  if (!normalized || !normalized.endsWith('.md') || !isSafeVfsPath(normalized)) return null;
  const file = await vfs.read(normalized);
  if (!file) return null;
  const doc = parseVfsDocument(file.bytes.toString('utf8'), normalized);
  return doc ? { ...doc, hash: file.hash, version: file.version, size: file.bytes.length } : null;
}
