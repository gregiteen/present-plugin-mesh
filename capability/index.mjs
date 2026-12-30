/**
 * Mesh control-server and Unified VFS capability: host-free and pure Node built-ins.
 *
 * A project that vendors this brick provisions, updates and administers its
 * own Headscale control server and addresses cross-node VFS files/SSSS documents
 * with zero runtime host coupling.
 */
import {
  meshTargetOf,
  sshExec,
  provisionHeadscale,
  updateHeadscale,
  installConsole,
  updateConsole,
} from './control-server.mjs';

export { meshTargetOf, sshExec, shellQuote, patchConfig, parseChecksum, consoleConfig } from './control-server.mjs';
export { createHeadscaleApi, buildMeshSshPolicy, assertSecureControlUrl, normalizeControlUrl } from './headscale-api.mjs';
export {
  createVfs,
  UnifiedVfs,
  MeshVfs,
  FileSystemVfs,
  MemoryVfs,
  VfsConflictError,
  VfsPathError,
  bytesHash,
  parseVfsUri,
  formatVfsUri,
  auditWorkspaceVfs,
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
} from './vfs.mjs';

/**
 * Bind the control-server lifecycle to one host.
 */
export function createControlServer({ target, exec, ...deps } = {}) {
  const resolved = meshTargetOf({ name: target?.name, ssh: { host: target?.host, user: target?.user, port: target?.port }, domain: target?.domain });
  if (!resolved) throw new Error('A control-server target needs a valid SSH host, SSH user and a public domain pointing at that host');
  const run = exec || sshExec(resolved);
  const shared = Object.fromEntries(Object.entries(deps).filter(([, v]) => v !== undefined));
  return {
    target: resolved,
    provision: (opts = {}) => provisionHeadscale(resolved, { ...shared, ...opts, exec: run }),
    update: (opts = {}) => updateHeadscale(resolved, { ...shared, ...opts, exec: run }),
    installConsole: (opts = {}) => installConsole(resolved, { ...shared, ...opts, exec: run }),
    updateConsole: (opts = {}) => updateConsole(resolved, { ...shared, ...opts, exec: run }),
  };
}
