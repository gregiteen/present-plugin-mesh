import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const manifest = JSON.parse(fs.readFileSync(path.join(root, 'plugin.json'), 'utf8'));

test('manifest identifies the plugin', () => {
  assert.equal(manifest.id, "mesh");
  assert.match(manifest.version, /^[0-9]+\.[0-9]+\.[0-9]+/);
  assert.equal(manifest.license, 'MIT');
});

test('every file the manifest references exists', () => {
  const refs = [manifest.cli?.handler, manifest.compile?.generator, manifest.ui?.design_tokens, ...(manifest.skills || []).map((s) => s.path), ...(manifest.ui?.elements || []).map((e) => e.module)].filter(Boolean);
  for (const ref of refs) assert.ok(fs.existsSync(path.join(root, ref)), `missing ${ref}`);
});

test('mesh capabilities reference actual declared operations and runtime owners', () => {
  assert.equal(manifest.mesh.version, 1);
  const operations = new Set(manifest.cli.subcommands.map(row => row.name));
  for (const capability of manifest.mesh.provides) {
    assert.ok(operations.has(capability.operation), capability.id);
    assert.ok(manifest.runtime.modules[capability.runtime], capability.runtime);
  }
  for (const endpoint of manifest.mesh.endpoints) {
    const file = manifest.runtime.modules[endpoint.runtime];
    assert.ok(file && fs.existsSync(path.join(root, file)));
    assert.match(endpoint.path, /^\/api\/mesh\//);
    assert.equal(endpoint.authentication, 'mesh peer');
  }
  assert.equal(new Set(manifest.mesh.integrations.map(row => row.id)).size, manifest.mesh.integrations.length);
});

// From a terminal, core attaches an interactive command to it with no runner timeout; a remote
// shell or sign-in under the 30 s default was killed and its output held until the end.
test('ssh is an interactive terminal session; scripted operations stay bounded', () => {
  const operations = new Map(manifest.cli.subcommands.map(row => [row.name, row]));
  assert.equal(operations.get('ssh').interactive, true);
  assert.equal(operations.get('ssh').timeout_ms, undefined);
  const interactive = new Set(['ssh','media-root-enroll','media-root-revoke','media-root-enroll-batch','media-volume-enroll-batch','media-volume-revoke']);
  for (const [name,row] of operations) assert.equal(row.interactive===true,interactive.has(name),name);
  assert.equal(operations.get('media-browse').effect,'read');
  assert.equal(operations.get('media-roots').effect,'read');
  assert.equal(operations.get('media-root-discover').effect,'read');
  const batch=operations.get('media-root-enroll-batch');
  assert.equal(batch.effect,'write');
  assert.equal(batch.terminal_only,true);
  assert.equal(batch.sensitive_output,true);
  assert.equal(batch.timeout_ms,undefined);
  assert.deepEqual(batch.args,[]);
  assert.ok(!manifest.native_home_reads.includes(batch.name));
  for(const n of ['media-volume-discover','media-volume-roots','media-volume-browse','media-volume-enroll-batch','media-volume-revoke']){
    const op=operations.get(n);assert.equal(op.terminal_only,true);assert.equal(op.sensitive_output,true);assert.ok(!manifest.native_home_reads.includes(n));
  }
});

test('package, manifest, lockfile root metadata and skill versions match', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  const lock = JSON.parse(fs.readFileSync(path.join(root, 'package-lock.json'), 'utf8'));
  const skill = fs.readFileSync(path.join(root, 'skills/mesh/SKILL.md'), 'utf8');
  assert.equal(manifest.version, pkg.version);
  assert.equal(lock.version, pkg.version);
  assert.equal(lock.packages[''].version, pkg.version);
  assert.equal(skill.match(/^version:\s*(\S+)\s*$/m)?.[1], pkg.version);
});

test('leader status and pin have distinct effects, and enrollment output is terminal text', () => {
  const operations = new Map(manifest.cli.subcommands.map(row => [row.name, row]));
  assert.equal(operations.get('leader').effect, 'read');
  assert.equal(operations.get('leader-pin').effect, 'write');
  assert.equal(operations.get('preauthkey').output, 'text');
  assert.equal(operations.get('preauthkey').sensitive_output, true);
  assert.equal(operations.get('token-status').effect, 'read');
  assert.equal(operations.get('token').effect, 'write');
});

test('all 11 media metadata subcommands print Usage on --help without executing runtime handlers', async () => {
  const saved = process.env.TR_PACKAGE_ROOT;
  process.env.TR_PACKAGE_ROOT ||= path.resolve(root, '..', 'total-recall');
  try {
    const { run } = await import('../cli.mjs');
    const subs = [
      'media-volume-discover',
      'media-volume-enroll-batch',
      'media-volume-roots',
      'media-volume-browse',
      'media-volume-revoke',
      'media-roots',
      'media-browse',
      'media-root-discover',
      'media-root-enroll-batch',
      'media-root-enroll',
      'media-root-revoke',
    ];
    for (const sub of subs) {
      const lines = [];
      const origLog = console.log;
      console.log = (...args) => lines.push(args.join(' '));
      try {
        await run(['node', 'present', 'mesh', sub, '--help']);
      } finally {
        console.log = origLog;
      }
      assert.equal(lines.length, 1, `${sub} --help line count`);
      assert.match(lines[0], /^Usage: present mesh /, `${sub} --help Usage prefix`);
    }
  } finally {
    if (saved === undefined) delete process.env.TR_PACKAGE_ROOT;
    else process.env.TR_PACKAGE_ROOT = saved;
  }
});

