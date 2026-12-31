import { describe, it, expect, vi, beforeEach } from 'vitest';
import request from 'supertest';
import express from 'express';
import meshPresenceRouter from './mesh-presence.mjs';

vi.mock('../../core/mesh-auth.mjs', () => ({ getMeshSyncAuthorization: async () => 'Bearer auth-fixture', requireMeshSyncAuth: (_req, _res, next) => next() }));

vi.mock('../auth.mjs', () => ({
  requireAuth: (req, res, next) => next(),
  requireScope: () => (req, res, next) => next(),
  requireAuthOrLocal: (req, res, next) => next(),
}));

vi.mock('../../core/mesh-activity.mjs', () => ({
  getLocalPresence: vi.fn().mockReturnValue({
    node_id: 'local-macbook',
    mesh_ip: '100.64.0.6',
    user_active: true,
    idle_seconds: 5,
    last_interaction: Date.now() - 5000,
    active_surface: 'antigravity',
    timestamp: new Date().toISOString()
  }),
  resolveActiveDevice: vi.fn((records) => {
    if (!records || records.length === 0) return { node_id: 'local', user_active: true };
    const active = records.filter(r => r && r.user_active);
    return active[0] || records[0];
  })
}));

vi.mock('../../core/mesh.mjs', () => ({
  ensureMeshStatus: vi.fn().mockResolvedValue(null),
  meshVaultRoot: () => '/fixture/vault',
  listEnrichedMeshNodes: vi.fn().mockReturnValue([{ hostname: 'remote-mini', ip: '100.64.0.2', online: true, brain_port: 3900 }]),
  getMeshPeers: vi.fn().mockReturnValue([
    { hostname: 'remote-mini', ip: '100.64.0.2', online: true }
  ]),
  resolveMeshNode: vi.fn().mockResolvedValue({ hostname: 'remote-mini', ip: '100.64.0.2', online: true }),
  isSelfNode: vi.fn().mockReturnValue(false),
  execMeshCommand: vi.fn().mockResolvedValue({
    node: 'remote-mini',
    success: true,
    stdout: 'task executed',
    stderr: '',
    exitCode: 0
  })
}));

vi.mock('../../core/throttled-fetch.mjs', () => ({
  throttledFetch: vi.fn().mockResolvedValue({
    ok: true,
    status: 200,
    json: async () => ({
      node_id: 'remote-mini',
      mesh_ip: '100.64.0.2',
      user_active: false,
      idle_seconds: 600,
      active_surface: 'terminal'
    })
  })
}));

describe('mesh-presence router', () => {
  let app;
  let authContext;

  beforeEach(() => {
    vi.clearAllMocks();
    vi.stubGlobal('fetch', vi.fn(async () => ({ ok: true, json: async () => ({ node_id: 'remote-mini', mesh_ip: '100.64.0.2', timestamp: new Date().toISOString(), user_active: false }) })));
    app = express();
    authContext = null;
    app.use((req, _res, next) => { req.auth = authContext; next(); });
    app.use(express.json());
    app.use(meshPresenceRouter);
  });

  it('operator presence uses verified Auth context, explicit opt-in and no caller spoofing', async () => {
    authContext = {type:'dashboard_session', profile_principal:'fixture-profile'};
    let res = await request(app).get('/api/mesh/operator-presence?device_id=device-fake&session_host=mini').set('X-Present-Operator-Presence','opt-in').set('X-Device-ID','device-fake');
    expect(res.body.state).toBe('unknown');
    expect(res.body.client).toBeNull();
    expect(res.body.session_host).toBeNull();
    expect(res.headers['cache-control']).toBe('private, no-store');
    authContext = {type:'pat', profile_principal:'fixture-profile', device_id:'device-verified'};
    res = await request(app).get('/api/mesh/operator-presence?device_id=device-fake');
    expect(res.body.client).toBeNull();
    res = await request(app).get('/api/mesh/operator-presence?device_id=device-fake').set('X-Present-Operator-Presence','opt-in');
    expect(res.body.client).toEqual({ device_id:'device-verified', evidence:'auth-paired-device' });
    expect(res.body.routing_allowed).toBe(false);
    expect(res.body.session_host).toBeNull();
    expect(JSON.stringify(res.body)).not.toContain('fixture-profile');
  });

  it('GET /api/mesh/presence returns presence records and resolves active device', async () => {
    const res = await request(app).get('/api/mesh/presence');
    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
    expect(res.body.local.node_id).toBe('local-macbook');
    expect(res.body.active_device.node_id).toBe('local-macbook');
    expect(res.body.active_device.active_surface).toBe('antigravity');
    expect(res.body.peers).toHaveLength(1);
    expect(res.body.peers[0].node_id).toBe('remote-mini');
    expect(fetch).toHaveBeenCalledWith('http://100.64.0.2:3900/api/mesh/presence/local', expect.any(Object));
  });

  it('GET /api/mesh/presence/local returns lightweight local record', async () => {
    const res = await request(app).get('/api/mesh/presence/local');
    expect(res.status).toBe(200);
    expect(res.body.node_id).toBe('local-macbook');
    expect(res.body.user_active).toBe(true);
  });

  it('POST /api/mesh/presence/resolve determines active device from provided records', async () => {
    const res = await request(app)
      .post('/api/mesh/presence/resolve')
      .send({
        presence_records: [
          { node_id: 'box-a', user_active: false },
          { node_id: 'box-b', user_active: true }
        ]
      });

    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
    expect(res.body.active_device.node_id).toBe('box-b');
  });

  it('POST /api/mesh/dispatch dynamically routes to local or remote node', async () => {
    const localRes = await request(app)
      .post('/api/mesh/dispatch')
      .send({ notification: 'Build complete' });

    expect(localRes.status).toBe(400);
    expect(localRes.body.dispatched).toBe(false);

    const remoteRes = await request(app)
      .post('/api/mesh/dispatch')
      .send({ target: 'remote-mini', command: 'cargo test' });

    expect(remoteRes.status).toBe(200);
    expect(remoteRes.body.dispatched).toBe(true);
    expect(remoteRes.body.is_local).toBe(false);
    expect(remoteRes.body.command_result.success).toBe(true);
  });
});
