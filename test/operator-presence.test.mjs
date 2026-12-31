import test from 'node:test';
import assert from 'node:assert/strict';
import { buildOperatorPresence, isFreshOperatorPresence } from '../src/core/operator-presence.mjs';
const now = Date.parse('2026-12-31T12:00:00Z');
const device = (id='device-phone', profile='profile-fixture') => ({ type: 'pat', device_id: id, profile_principal: profile });
const receipt = input => buildOperatorPresence({ now, ...input });
test('only explicitly opted-in paired profile receives a current request device', () => {
  const r = receipt({ auth: device(), optIn:true, observationHost:'cloud' });
  assert.equal(r.state, 'verified-requesting-device');
  assert.equal(r.client.device_id,'device-phone');
  assert.equal(r.observation_host.node_id,'cloud');
  assert.equal(r.session_host,null);
  assert.equal(r.operator_activity,'unknown');
  assert.equal(r.physical_location,'unknown');
  assert.equal(r.routing_allowed,false);
  assert.equal(r.suggested_receiver,null);
  assert.equal(r.retention,'request-only');
  assert.equal(r.reason,'paired-opt-in-request');
  assert.ok(!JSON.stringify(r).includes('profile-fixture'));
});
test('CLI, dashboard, unpaired PAT, local and no explicit opt-in remain unknown', () => {
  const auths = [null, {type:'dashboard_session', profile_principal:'profile-fixture'}, {type:'pat',profile_principal:'profile-fixture'}, { ...device(), local:true }, {type:'pat',device_id:'device-unknown'}, { ...device(), device_id:'spoofed' }];
  for(const auth of auths) assert.equal(receipt({auth,optIn:true}).state,'unknown');
  assert.equal(receipt({auth:device()}).state,'unknown');
});
test('independent requests from two devices do not overwrite or disclose each other', () => {
  const a=receipt({auth:device(), optIn:true});
  const b=receipt({auth:device('device-laptop'), optIn:true});
  assert.equal(a.client.device_id,'device-phone');
  assert.equal(b.client.device_id,'device-laptop');
  assert.equal(receipt({auth:null,optIn:true}).client,null);
  assert.ok(!JSON.stringify(b).includes('device-phone'));
});
test('remote screen-share host is distinct from client and receipt execution host', () => {
  const session={source:'verified-session-adapter',device_id:'device-phone',profile_principal:'profile-fixture',host_id:'mini',mode:'remote',observed_at:new Date(now-1000).toISOString()};
  const r=receipt({auth:device(),optIn:true,observationHost:'cloud',session});
  assert.deepEqual(r.session_host,{node_id:'mini',mode:'remote',evidence:'verified-session-adapter'});
  assert.equal(r.client.device_id,'device-phone');
  assert.equal(r.observation_host.node_id,'cloud');
  assert.equal(r.physical_location,'unknown');
  for(const changed of [{...session,profile_principal:'other'},{...session,device_id:'device-other'},{...session,source:'client-claimed'},{...session,observed_at:new Date(now-60_001).toISOString()},{...session,observed_at:new Date(now+1).toISOString()}]){
    assert.equal(receipt({auth:device(),optIn:true,session:changed}).session_host,null);
  }
});
test('receipt expiry and future timestamps reject stale/fabricated TTL',()=>{
  const r=receipt({auth:device(),optIn:true});
  assert.equal(isFreshOperatorPresence(r,now),true);
  assert.equal(isFreshOperatorPresence(r,now+59_999),true);
  assert.equal(isFreshOperatorPresence(r,now+60_000),false);
  assert.equal(isFreshOperatorPresence(r,now-1),false);
  assert.equal(isFreshOperatorPresence({...r,expires_at:new Date(now+60001).toISOString()},now),false);
});
