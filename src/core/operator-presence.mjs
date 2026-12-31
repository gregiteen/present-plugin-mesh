/**
 * Read-only request receipt. Only verified Auth middleware context can bind the
 * requesting client. No browser identifiers, IP/UA inference or durable history.
 */
export const OPERATOR_PRESENCE_TTL_MS = 60_000;
const idPattern = /^device-[A-Za-z0-9_-]{1,240}$/;
const validText = value => typeof value === 'string' && value.length > 0 && value.length <= 253 && !/[\u0000-\u001f]/.test(value);

export function buildOperatorPresence({ auth = null, optIn = false, observationHost = null, session = null, now = Date.now() } = {}) {
  const paired = optIn === true && auth?.type === 'pat' && auth.local !== true &&
    idPattern.test(auth.device_id || '') && validText(auth.profile_principal);
  // Session host is an optional trusted adapter input, not caller claims. No
  // installed adapter currently supplies this evidence.
  const sessionAge = now - Date.parse(session?.observed_at);
  const trustedSession = session?.source === 'verified-session-adapter' &&
    session?.profile_principal === auth?.profile_principal && paired &&
    session?.device_id === auth.device_id && validText(session.host_id) &&
    sessionAge >= 0 && sessionAge <= OPERATOR_PRESENCE_TTL_MS;
  return {
    schema: 'mesh.operator-presence/v1',
    state: paired ? 'verified-requesting-device' : 'unknown',
    reason: paired ? 'paired-opt-in-request' : optIn ? 'no-verified-paired-profile' : 'no-opt-in',
    observed_at: new Date(now).toISOString(),
    expires_at: new Date(now + OPERATOR_PRESENCE_TTL_MS).toISOString(),
    client: paired ? { device_id: auth.device_id, evidence: 'auth-paired-device' } : null,
    observation_host: validText(observationHost) ? { node_id: observationHost, evidence: 'receipt-execution-host' } : null,
    session_host: trustedSession ? { node_id: session.host_id, evidence: session.source,
      mode: session.mode === 'remote' ? 'remote' : 'unknown' } : null,
    operator_activity: 'unknown',
    physical_location: 'unknown',
    suggested_receiver: null,
    routing_allowed: false,
    retention: 'request-only'
  };
}

export function isFreshOperatorPresence(receipt, now = Date.now()) {
  if (receipt?.schema !== 'mesh.operator-presence/v1') return false;
  const time = Date.parse(receipt.observed_at), expiry = Date.parse(receipt.expires_at);
  return Number.isFinite(time) && Number.isFinite(expiry) && time <= now &&
    expiry === time + OPERATOR_PRESENCE_TTL_MS && now < expiry;
}
