/**
 * Unified Mesh VFS CLI (`present mesh vfs <subcommand> [options]`).
 * Uses in-process Mesh discovery and SSH execution (`src/core/mesh.mjs`).
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  createVfs,
  parseVfsUri,
  formatVfsUri,
  auditWorkspaceVfs,
  listVfsDocumentsAsync,
  findVfsDocumentByPathAsync,
} from '../../capability/index.mjs';
import { ensureMeshStatus, listEnrichedMeshNodes, meshVaultRoot, execMeshCommand } from '../core/mesh.mjs';
import { resolveNodeAccess } from '../core/mesh-access.mjs';
import { remoteCommandLine } from './mesh.mjs';

const DEFAULT_WORKSPACE_BASE = path.join(os.homedir(), 'github');

const VALUE_FLAGS = new Set([
  'workspace-base',
  'remote-workspace-base',
  'uri',
  'node',
  'root',
  'path',
  'prefix',
  'limit',
  'encoding',
  'content',
  'from-file',
  'version',
  'from',
  'to',
  'type',
]);

function parseFlags(argv) {
  const flags = {};
  const positional = [];
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--') {
      positional.push(...argv.slice(i + 1));
      break;
    }
    if (token.startsWith('--')) {
      const eq = token.indexOf('=');
      if (eq > 2) {
        flags[token.slice(2, eq)] = token.slice(eq + 1);
      } else {
        const key = token.slice(2);
        const next = argv[i + 1];
        if (next !== undefined && (VALUE_FLAGS.has(key) || !next.startsWith('--'))) {
          flags[key] = next;
          i += 1;
        } else {
          flags[key] = true;
        }
      }
    } else if (token === '-h') {
      flags.help = true;
    } else {
      positional.push(token);
    }
  }
  return { flags, positional };
}

function expandHome(p) {
  if (!p) return DEFAULT_WORKSPACE_BASE;
  if (p === '~') return os.homedir();
  if (p.startsWith('~/')) return path.join(os.homedir(), p.slice(2));
  return path.resolve(p);
}

function resolveTargetUri(flags, positional) {
  if (flags.uri) return String(flags.uri);
  if (positional[0]) return String(positional[0]);
  if (flags.root) {
    return formatVfsUri({
      node: flags.node || 'local',
      root: String(flags.root),
      path: String(flags.path || flags.prefix || ''),
    });
  }
  return null;
}

function readPrecondition(flags) {
  const pre = {};
  if (flags['if-absent']) pre.ifAbsent = true;
  if (flags['if-present']) pre.ifPresent = true;
  if (flags.version) pre.version = String(flags.version);
  return pre;
}

function emit(payload, json, textFormatter) {
  if (json) {
    console.log(JSON.stringify(payload));
  } else {
    console.log(textFormatter(payload));
  }
}

function createInProcessMeshTransport({ vaultRoot } = {}) {
  return {
    async exec(node, argv, { timeoutMs = 60000 } = {}) {
      const cmd = remoteCommandLine(argv);
      const res = await execMeshCommand(node, cmd, { vaultRoot, timeoutMs });
      if (typeof res.exitCode === 'number' && res.exitCode !== 0 && !res.stdout) {
        throw new Error(res.stderr || `mesh exec exited with code ${res.exitCode}`);
      }
      return { stdout: res.stdout || '', stderr: res.stderr || '' };
    },
  };
}

async function buildVfs(flags, { withMesh = true } = {}) {
  const workspaceBase = expandHome(flags['workspace-base']);
  let nodes = [];
  let meshError = null;
  const vaultRoot = meshVaultRoot();
  if (withMesh) {
    try {
      await ensureMeshStatus();
      nodes = listEnrichedMeshNodes(vaultRoot).map((n) => ({
        ...n,
        access_state: resolveNodeAccess(n).complete ? 'configured' : 'not-configured',
      }));
    } catch (err) {
      meshError = err?.message || 'Unable to inspect mesh nodes.';
    }
  }
  const transport = withMesh ? createInProcessMeshTransport({ vaultRoot }) : null;
  const vfs = createVfs({
    workspaceBase,
    nodes,
    transport,
    remoteWorkspaceBase: flags['remote-workspace-base'] || '~/github',
  });
  return { vfs, workspaceBase, nodes, meshError };
}

export function printVfsHelp() {
  console.log(`Present Mesh VFS v0.4.0 — Unified Virtual File System across mesh nodes and workspaces

Usage: present mesh vfs <subcommand> [options]

Subcommands:
  status   Show Mesh VFS health, local roots, mesh nodes, and audit summary
  roots    List unified VFS roots across local folders and enrolled mesh nodes
  list     List files under a VFS URI (--uri vfs://<node>/<root>[/<prefix>])
  stat     Inspect file size and SHA-256 version at a VFS URI
  read     Read file content and SHA-256 version from a VFS URI
  write    Atomically write a file with optional version preconditions
  append   Atomically append content to a file at a VFS URI
  remove   Remove a file at a VFS URI with optional version precondition
  copy     Copy a file between any two VFS URIs with SHA-256 verification
  sync     Hash-verified directory sync between two VFS URIs (--dry-run supported)
  docs     Query SSSS Markdown documents under a VFS root or prefix
  audit    Audit VFS unification status across all folders in the workspace base

Options:
  --workspace-base <dir>   Local workspace base directory (default: ~/github)
  --json                   Machine-readable JSON output
  --help, -h               Show this help`);
}

export async function vfsCli(args = []) {
  const sub = args[0] && !args[0].startsWith('-') ? args[0] : 'status';
  const subArgs = args[0] === sub ? args.slice(1) : args;
  const { flags, positional } = parseFlags(subArgs);
  const json = Boolean(flags.json);

  if (flags.help || sub === 'help') {
    printVfsHelp();
    return;
  }

  try {
    if (sub === 'status') {
      const { vfs, workspaceBase, nodes, meshError } = await buildVfs(flags, { withMesh: true });
      const roots = vfs.listRoots();
      const audit = fs.existsSync(workspaceBase)
        ? auditWorkspaceVfs(workspaceBase)
        : { counts: { total: 0, canonical: 0, delegates: 0, custom: 0, none: 0, archived: 0 } };
      const onlineNodes = nodes.filter((n) => n.online).length;
      const configuredNodes = nodes.filter((n) => n.access_state === 'configured').length;
      const payload = {
        ok: true,
        plugin: 'mesh',
        subsystem: 'vfs',
        version: '0.4.0',
        workspaceBase,
        localRoots: roots.localCount,
        meshNodes: nodes.length,
        onlineNodes,
        configuredNodes,
        meshError,
        auditCounts: audit.counts,
        implemented: ['status', 'roots', 'list', 'stat', 'read', 'write', 'append', 'remove', 'copy', 'sync', 'docs', 'audit'],
        checkedAt: new Date().toISOString(),
      };
      emit(payload, json, (p) =>
        `Mesh VFS v${p.version} — ${p.localRoots} local roots in ${p.workspaceBase}, ${p.onlineNodes}/${p.meshNodes} mesh nodes online (${p.configuredNodes} configured).`
      );
      return;
    }

    if (sub === 'roots') {
      const { vfs, meshError } = await buildVfs(flags, { withMesh: true });
      const result = vfs.listRoots({ includeHidden: Boolean(flags['include-hidden']) });
      const payload = { ok: true, ...result, meshError, checkedAt: new Date().toISOString() };
      emit(payload, json, (p) => {
        const lines = [
          `Workspace Base: ${p.workspaceBase} (${p.localCount} local roots, ${p.meshNodeCount} mesh nodes)`,
          ...p.localRoots.slice(0, 30).map((r) => `  ${r.uri}`),
        ];
        if (p.localRoots.length > 30) lines.push(`  ... and ${p.localRoots.length - 30} more local roots`);
        if (p.meshNodes.length) {
          lines.push('Mesh Nodes:');
          for (const n of p.meshNodes) {
            lines.push(`  ${n.uriPrefix} (${n.title || n.hostname}, ${n.online ? 'online' : 'offline'}, access=${n.accessState})`);
          }
        }
        return lines.join('\n');
      });
      return;
    }

    if (sub === 'list') {
      const uri = resolveTargetUri(flags, positional);
      if (!uri) throw new Error('list requires --uri <vfs://node/root[/prefix]> or --root <folder>.');
      const parsed = parseVfsUri(uri);
      const { vfs } = await buildVfs(flags, { withMesh: parsed.node !== 'local' });
      const result = await vfs.list(uri, { limit: flags.limit ? Number(flags.limit) : 200 });
      const payload = { ok: true, ...result };
      emit(payload, json, (p) =>
        `${p.uri} (${p.count} files${p.truncated ? ', truncated' : ''})\n` +
        p.entries.map((e) => `  ${e.path}  ${e.size}B  ${e.hash.slice(0, 19)}`).join('\n')
      );
      return;
    }

    if (sub === 'stat') {
      const uri = resolveTargetUri(flags, positional);
      if (!uri) throw new Error('stat requires --uri <vfs://node/root/path>.');
      const parsed = parseVfsUri(uri);
      const { vfs } = await buildVfs(flags, { withMesh: parsed.node !== 'local' });
      const entry = await vfs.stat(uri);
      if (!entry) throw new Error(`VFS path not found: ${uri}`);
      const payload = { ok: true, entry };
      emit(payload, json, (p) => `${p.entry.uri}  ${p.entry.size}B  ${p.entry.hash}`);
      return;
    }

    if (sub === 'read') {
      const uri = resolveTargetUri(flags, positional);
      if (!uri) throw new Error('read requires --uri <vfs://node/root/path>.');
      const encoding = flags.encoding === 'base64' ? 'base64' : 'utf8';
      const parsed = parseVfsUri(uri);
      const { vfs } = await buildVfs(flags, { withMesh: parsed.node !== 'local' });
      const file = await vfs.read(uri);
      if (!file) throw new Error(`VFS file not found: ${uri}`);
      const content = file.bytes.toString(encoding);
      const payload = {
        ok: true,
        uri: file.uri,
        node: file.node,
        root: file.root,
        path: file.path,
        locality: file.locality,
        size: file.bytes.length,
        hash: file.hash,
        version: file.version,
        encoding,
        content,
      };
      emit(payload, json, (p) => p.content);
      return;
    }

    if (sub === 'write') {
      const uri = resolveTargetUri(flags, positional);
      if (!uri) throw new Error('write requires --uri <vfs://node/root/path>.');
      let bytes;
      if (flags['from-file']) {
        bytes = fs.readFileSync(path.resolve(String(flags['from-file'])));
      } else if (flags.content !== undefined) {
        bytes = Buffer.from(String(flags.content), 'utf8');
      } else {
        throw new Error('write requires --content <text> or --from-file <local-path>.');
      }
      const parsed = parseVfsUri(uri);
      const { vfs } = await buildVfs(flags, { withMesh: parsed.node !== 'local' });
      const result = await vfs.writeAtomic(uri, bytes, readPrecondition(flags));
      const payload = { ok: true, result };
      emit(payload, json, (p) => `Wrote ${p.result.uri} (${p.result.size}B, ${p.result.hash})`);
      return;
    }

    if (sub === 'append') {
      const uri = resolveTargetUri(flags, positional);
      if (!uri) throw new Error('append requires --uri <vfs://node/root/path>.');
      if (flags.content === undefined) throw new Error('append requires --content <text>.');
      const parsed = parseVfsUri(uri);
      const { vfs } = await buildVfs(flags, { withMesh: parsed.node !== 'local' });
      const result = await vfs.append(uri, Buffer.from(String(flags.content), 'utf8'), readPrecondition(flags));
      const payload = { ok: true, result };
      emit(payload, json, (p) => `Appended ${p.result.uri} (${p.result.size}B, ${p.result.hash})`);
      return;
    }

    if (sub === 'remove') {
      const uri = resolveTargetUri(flags, positional);
      if (!uri) throw new Error('remove requires --uri <vfs://node/root/path>.');
      const parsed = parseVfsUri(uri);
      const { vfs } = await buildVfs(flags, { withMesh: parsed.node !== 'local' });
      const result = await vfs.remove(uri, readPrecondition(flags));
      const payload = { ok: true, result };
      emit(payload, json, (p) => (p.result.removed ? `Removed ${p.result.uri}` : `Not present: ${p.result.uri}`));
      return;
    }

    if (sub === 'copy') {
      const from = flags.from || positional[0];
      const to = flags.to || positional[1];
      if (!from || !to) throw new Error('copy requires --from <uri> and --to <uri>.');
      const needsMesh = parseVfsUri(from).node !== 'local' || parseVfsUri(to).node !== 'local';
      const { vfs } = await buildVfs(flags, { withMesh: needsMesh });
      const result = await vfs.copy(String(from), String(to), readPrecondition(flags));
      const payload = { ok: true, result };
      emit(payload, json, (p) => `Copied ${p.result.sourceUri} -> ${p.result.targetUri} (${p.result.size}B, verified=${p.result.verified})`);
      return;
    }

    if (sub === 'sync') {
      const from = flags.from || positional[0];
      const to = flags.to || positional[1];
      if (!from || !to) throw new Error('sync requires --from <uri> and --to <uri>.');
      const needsMesh = parseVfsUri(from).node !== 'local' || parseVfsUri(to).node !== 'local';
      const { vfs } = await buildVfs(flags, { withMesh: needsMesh });
      const result = await vfs.sync(String(from), String(to), {
        dryRun: Boolean(flags['dry-run']),
        limit: flags.limit ? Number(flags.limit) : 500,
      });
      const payload = { ok: true, ...result };
      emit(payload, json, (p) =>
        `Sync${p.dryRun ? ' (dry-run)' : ''}: ${p.sourceUri} -> ${p.targetUri} (${p.copiedCount} copied, ${p.unchangedCount} unchanged)`
      );
      return;
    }

    if (sub === 'docs') {
      const uri = resolveTargetUri(flags, positional);
      if (!uri) throw new Error('docs requires --uri <vfs://node/root[/prefix]> or --root <folder>.');
      const parsed = parseVfsUri(uri);
      const { vfs } = await buildVfs(flags, { withMesh: parsed.node !== 'local' });
      const { adapter } = vfs.resolveAdapter(parsed);
      let docs;
      if (flags.path) {
        const doc = await findVfsDocumentByPathAsync(String(flags.path), adapter);
        docs = doc ? [doc] : [];
      } else {
        docs = await listVfsDocumentsAsync(adapter, parsed.path);
        if (flags.type) docs = docs.filter((d) => d.type === String(flags.type));
      }
      const payload = {
        ok: true,
        uri: formatVfsUri(parsed),
        count: docs.length,
        documents: docs.map((d) => ({
          vfs_path: d.vfs_path,
          type: d.type || null,
          title: d.title || null,
          hash: d.hash || null,
          size: d.size ?? null,
        })),
      };
      emit(payload, json, (p) =>
        `${p.uri}: ${p.count} SSSS documents\n` +
        p.documents.map((d) => `  ${d.vfs_path}  [${d.type || 'untyped'}]  ${d.title || ''}`).join('\n')
      );
      return;
    }

    if (sub === 'audit') {
      const workspaceBase = expandHome(flags['workspace-base']);
      const report = auditWorkspaceVfs(workspaceBase, { includeArchived: !flags['active-only'] });
      const payload = { ok: true, ...report };
      emit(payload, json, (p) => {
        const lines = [
          `VFS Workspace Audit (${p.workspaceBase})`,
          `Total: ${p.counts.total} | Canonical: ${p.counts.canonical} | Delegates: ${p.counts.delegates} | Custom: ${p.counts.custom} | None: ${p.counts.none} | Archived: ${p.counts.archived}`,
        ];
        for (const f of p.folders.filter((item) => item.status !== 'none')) {
          lines.push(`  [${f.status}] ${f.folder} — ${f.note}`);
        }
        return lines.join('\n');
      });
      return;
    }

    console.error(`Mesh VFS: unknown subcommand "${sub}". Run 'present mesh vfs --help' for available subcommands.`);
    process.exitCode = 2;
  } catch (err) {
    const message = err?.message || String(err);
    if (json) {
      console.error(JSON.stringify({ ok: false, error: message, code: err?.code || 'VFS_ERROR' }));
    } else {
      console.error(`Mesh VFS error: ${message}`);
    }
    process.exitCode = 1;
  }
}

export default vfsCli;
