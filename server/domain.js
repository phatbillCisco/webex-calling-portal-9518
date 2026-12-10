import crypto from 'node:crypto';
import net from 'node:net';

export const WEBEX_ORIGIN = 'https://webexapis.com';
export const WEBHOOK_NAME = 'Webex Calling Status Portal';
export const WEBHOOK_PATH = '/api/webhooks/webex';

export const PSTN_LABELS = {
  LOCAL_GATEWAY: 'Premises (Local Gateway)',
  NON_INTEGRATED_CCP: 'Cloud Connected PSTN (non-integrated)',
  INTEGRATED_CCP: 'Cloud Connected PSTN (integrated)',
  CISCO_PSTN: 'Cisco Calling Plan',
};

export const ACTIVE_STATES = new Set(['connecting', 'alerting', 'connected', 'held', 'remoteHeld']);

const CALL_TYPES = new Set(['location', 'organization', 'external', 'emergency', 'repair', 'other']);
const PERSONALITIES = new Set(['originator', 'terminator', 'clickToDial']);
const ACTOR_TYPES = new Set(['PEOPLE', 'PLACE', 'VIRTUAL_LINE']);
const SECRET_RE = /^[\x21-\x7E]{8,8000}$/;
const INTEREST_RE = /^[A-Za-z][A-Za-z0-9 _-]{0,40}$/;

const STATE_LIMIT_MS = {
  connecting: 15 * 60 * 1000,
  alerting: 15 * 60 * 1000,
  held: 8 * 60 * 60 * 1000,
  remoteHeld: 8 * 60 * 60 * 1000,
  connected: 12 * 60 * 60 * 1000,
};

const STATE_LABELS = {
  connecting: 'Connecting',
  alerting: 'Ringing',
  connected: 'Connected',
  held: 'On hold',
  remoteHeld: 'Remote hold',
};

const CALL_TYPE_LABELS = {
  external: 'External',
  emergency: 'Emergency',
  location: 'Same location',
  organization: 'Organization',
  repair: 'Repair',
  other: 'Other',
};

export function safeEqualString(left, right) {
  if (typeof left !== 'string' || typeof right !== 'string') return false;
  const a = Buffer.from(left);
  const b = Buffer.from(right);
  if (a.length === 0 || a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function isAllowedWebexUrl(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  if (url.protocol !== 'https:' || url.username || url.password) return false;
  if (url.hostname !== 'webexapis.com') return false;
  if (url.port && url.port !== '443') return false;
  return url.pathname === '/v1/access_token' || url.pathname.startsWith('/v1/');
}

function blockedIp(hostname) {
  const host = hostname.toLowerCase();
  const kind = net.isIP(host);
  if (kind === 4) return isPrivateV4(host);
  if (kind === 6) return isPrivateV6(host);
  return false;
}

function isPrivateV4(host) {
  const parts = host.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b, c] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 198 && (b === 18 || b === 19 || b === 51)) return true;
  if (a >= 224) return true;
  return false;
}

function isPrivateV6(host) {
  const lower = host.toLowerCase();
  if (lower === '::' || lower === '::1') return true;
  const dotted = lower.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (dotted) return isPrivateV4(dotted[1]);
  if (/^fe[89ab]/.test(lower)) return true;
  if (/^f[cd]/.test(lower)) return true;
  if (lower.startsWith('ff')) return true;
  return false;
}

function isBlockedWebhookHost(hostname) {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!host || host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) {
    return true;
  }
  if (host === 'webexapis.com' || host.endsWith('.webexapis.com')) return true;
  return blockedIp(host);
}

export function normalizePublicBaseUrl(value) {
  let url;
  try {
    url = new URL(String(value ?? '').trim());
  } catch {
    return { ok: false, error: 'Enter a public https URL for webhooks.' };
  }
  if (url.protocol !== 'https:') return { ok: false, error: 'The webhook URL must start with https://.' };
  if (url.username || url.password) return { ok: false, error: 'The webhook URL cannot include a username or password.' };
  if (isBlockedWebhookHost(url.hostname)) {
    return { ok: false, error: 'Use the public https address of your tunnel, not a local or private host.' };
  }
  if (url.pathname === WEBHOOK_PATH) url.pathname = '/';
  if (url.pathname !== '/' && url.pathname !== '') {
    return { ok: false, error: 'Paste only the tunnel origin, such as https://your-name.trycloudflare.com.' };
  }
  if (url.origin.length > 300) return { ok: false, error: 'That webhook URL is too long.' };
  return { ok: true, value: url.origin };
}

export function nextPage(linkHeader, json) {
  const fromHeader = nextLink(linkHeader);
  if (fromHeader) return fromHeader;
  const candidate = json && typeof json === 'object' ? json.paging?.next || json.next : '';
  if (typeof candidate !== 'string' || !candidate) return '';
  return acceptWebexUrl(candidate);
}

function nextLink(linkHeader) {
  if (typeof linkHeader !== 'string' || linkHeader.length > 4000) return '';
  for (const part of linkHeader.split(',')) {
    if (!/rel="?next"?/i.test(part)) continue;
    const match = part.match(/<([^>]+)>/);
    if (!match) continue;
    const accepted = acceptWebexUrl(match[1].trim());
    if (accepted) return accepted;
  }
  return '';
}

function acceptWebexUrl(raw) {
  let absolute;
  try {
    absolute = new URL(raw, WEBEX_ORIGIN).href;
  } catch {
    return '';
  }
  return isAllowedWebexUrl(absolute) ? absolute : '';
}

export function mergeCredentials(current, input) {
  const base = current && typeof current === 'object' ? current : {};
  const next = {
    clientId: typeof base.clientId === 'string' ? base.clientId : '',
    clientSecret: typeof base.clientSecret === 'string' ? base.clientSecret : '',
    refreshToken: typeof base.refreshToken === 'string' ? base.refreshToken : '',
    accessToken: typeof base.accessToken === 'string' ? base.accessToken : '',
    accessExpiresAt: Number.isFinite(base.accessExpiresAt) ? base.accessExpiresAt : null,
    publicBaseUrl: typeof base.publicBaseUrl === 'string' ? base.publicBaseUrl : '',
    pollSeconds: base.pollSeconds === 60 ? 60 : 0,
  };
  if (!input || typeof input !== 'object' || Array.isArray(input)) return next;
  const replace = (field) => {
    if (typeof input[field] !== 'string') return;
    const trimmed = input[field].trim();
    if (trimmed) next[field] = trimmed;
  };
  replace('clientId');
  replace('clientSecret');
  replace('refreshToken');
  replace('accessToken');
  if (typeof input.publicBaseUrl === 'string') next.publicBaseUrl = input.publicBaseUrl.trim();
  if (input.poll === true) next.pollSeconds = 60;
  if (input.poll === false) next.pollSeconds = 0;
  return next;
}

export function validateCredentials(creds) {
  const trio = Boolean(creds.clientId || creds.clientSecret || creds.refreshToken);
  if (trio) {
    if (!SECRET_RE.test(creds.clientId || '')) return 'Enter the Service App client ID.';
    if (!SECRET_RE.test(creds.clientSecret || '')) return 'Enter the Service App client secret.';
    if (!SECRET_RE.test(creds.refreshToken || '')) return 'Enter the Service App refresh token.';
  } else if (!SECRET_RE.test(creds.accessToken || '')) {
    return 'Enter the Service App client ID, client secret, and refresh token.';
  }
  if (creds.publicBaseUrl) {
    const url = normalizePublicBaseUrl(creds.publicBaseUrl);
    if (!url.ok) return url.error;
    creds.publicBaseUrl = url.value;
  }
  return '';
}

export function safeWebexMessage(parsed, status) {
  const raw = parsed && typeof parsed.message === 'string' ? parsed.message : '';
  const message = raw.replace(/[\r\n]/g, ' ').trim().slice(0, 240);
  if (!message || /bearer|access_token|refresh_token|client_secret|authorization/i.test(message)) {
    return `Webex returned status ${status}.`;
  }
  const tracking = parsed && typeof parsed.trackingId === 'string' && /^[A-Za-z0-9_-]{1,80}$/.test(parsed.trackingId)
    ? ` (${parsed.trackingId})`
    : '';
  return `${message}${tracking}`;
}

/**
 * Webex signs webhook bodies with HMAC-SHA1 in the X-Spark-Signature header.
 * SHA-1 is not used for anything else. The algorithm is fixed by Webex.
 */
export function verifyWebexSignature(rawBody, signature, secret) {
  if (!Buffer.isBuffer(rawBody) || typeof secret !== 'string' || secret.length === 0) return false;
  if (typeof signature !== 'string') return false;
  const provided = signature.trim().toLowerCase();
  if (!/^[0-9a-f]{40}$/.test(provided)) return false;
  const expected = crypto.createHmac('sha1', secret).update(rawBody).digest('hex');
  return safeEqualString(provided, expected);
}

export function parseWebhook(body, now) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return { action: 'ignore' };
  if (body.resource !== 'telephony_calls') return { action: 'ignore' };
  if (body.event !== 'created' && body.event !== 'updated' && body.event !== 'deleted') return { action: 'ignore' };
  const data = body.data;
  if (!data || typeof data !== 'object' || Array.isArray(data)) return { action: 'ignore' };
  const callId = boundId(data.callId);
  if (!callId) return { action: 'ignore' };
  const state = typeof data.state === 'string' ? data.state : '';
  if (body.event === 'deleted' || state === 'disconnected' || data.eventType === 'disconnected') {
    return { action: 'remove', callId };
  }
  if (!ACTIVE_STATES.has(state)) return { action: 'remove', callId };
  return {
    action: 'upsert',
    call: {
      callId,
      callSessionId: boundId(data.callSessionId) || callId,
      actorId: boundId(body.actorId),
      actorType: ACTOR_TYPES.has(data.actorType) ? data.actorType : '',
      actorName: '',
      actorExtension: '',
      locationId: '',
      state,
      personality: PERSONALITIES.has(data.personality) ? data.personality : '',
      remoteParty: readParty(data.remoteParty),
      created: boundTime(data.created),
      updatedAt: now,
      source: 'webhook',
    },
  };
}

export function callFromApi(item, member, now) {
  if (!item || typeof item !== 'object' || Array.isArray(item)) return null;
  const callId = boundId(item.id);
  if (!callId) return null;
  const state = typeof item.state === 'string' ? item.state : '';
  if (!ACTIVE_STATES.has(state)) return null;
  return {
    callId,
    callSessionId: boundId(item.callSessionId) || callId,
    actorId: member.id,
    actorType: member.actorType || '',
    actorName: member.name || '',
    actorExtension: member.extension || '',
    locationId: member.locationId || '',
    state,
    personality: PERSONALITIES.has(item.personality) ? item.personality : '',
    remoteParty: readParty(item.remoteParty),
    created: boundTime(item.created),
    updatedAt: now,
    source: 'api',
  };
}

export function pruneCalls(calls, now) {
  let removed = 0;
  for (const [id, call] of calls) {
    const limit = STATE_LIMIT_MS[call.state];
    if (!limit || !Number.isFinite(call.updatedAt) || now - call.updatedAt > limit) {
      calls.delete(id);
      removed += 1;
    }
  }
  return removed;
}

export function mergeInterests(existing) {
  const out = [];
  const seen = new Set();
  const list = Array.isArray(existing) ? existing : [];
  for (const item of list) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const actor = typeof item.actor === 'string' ? item.actor : '';
    const resource = typeof item.resource === 'string' ? item.resource : '';
    if ((actor && resource) || (!actor && !resource)) continue;
    if (actor && INTEREST_RE.test(actor)) pushInterest(out, seen, { actor });
    else if (resource && INTEREST_RE.test(resource)) pushInterest(out, seen, { resource });
  }
  pushInterest(out, seen, { actor: 'Workspaces' });
  pushInterest(out, seen, { actor: 'Virtual Lines' });
  return out;
}

function pushInterest(out, seen, interest) {
  const key = interest.actor ? `a:${interest.actor}` : `r:${interest.resource}`;
  if (seen.has(key)) return;
  seen.add(key);
  out.push(interest);
}

export function describePstn(location) {
  const type = location?.pstnConnectionType || '';
  if (!type) return { title: 'Not configured', detail: '' };
  const title = PSTN_LABELS[type] || 'Unknown PSTN method';
  const bits = [];
  const display = clip(location.pstnDisplayName, 80);
  if (display && display.toLowerCase() !== title.toLowerCase() && !title.toLowerCase().includes(display.toLowerCase())) {
    bits.push(display);
  }
  if (location.routeType === 'TRUNK') bits.push('Trunk');
  if (location.routeType === 'ROUTE_GROUP') bits.push('Route group');
  return { title, detail: bits.join(' · ') };
}

export function summarize(locations, calls) {
  const list = Array.isArray(calls) ? calls : [...calls.values()];
  const locById = new Map(locations.map((location) => [location.id, location]));
  const groups = new Map();
  for (const call of list) {
    if (!call || !ACTIVE_STATES.has(call.state)) continue;
    const locationId = typeof call.locationId === 'string' ? call.locationId : '';
    const sessionId = call.callSessionId || call.callId;
    const key = `${locationId}\0${sessionId}`;
    const bucket = groups.get(key);
    if (bucket) bucket.push(call);
    else groups.set(key, [call]);
  }

  const counts = new Map(locations.map((location) => [location.id, emptyCounts()]));
  const orgRank = new Map();
  const callRows = [];
  for (const [key, legs] of groups) {
    const splitAt = key.indexOf('\0');
    const locationId = key.slice(0, splitAt);
    const sessionId = key.slice(splitAt + 1);
    const kind = classify(legs);
    if (!counts.has(locationId)) counts.set(locationId, emptyCounts());
    const bucket = counts.get(locationId);
    bucket.active += 1;
    if (kind === 'emergency') {
      bucket.onPstn += 1;
      bucket.emergency += 1;
    } else if (kind === 'pstn') bucket.onPstn += 1;
    else if (kind === 'onNet') bucket.onNet += 1;
    else bucket.other += 1;
    const rank = kind === 'emergency' ? 4 : kind === 'pstn' ? 3 : kind === 'onNet' ? 2 : 1;
    orgRank.set(sessionId, Math.max(orgRank.get(sessionId) || 0, rank));
    callRows.push(sessionRow(locationId, sessionId, legs, kind, locById.get(locationId)));
  }

  const rows = locations.map((location) => locationRow(location, counts.get(location.id) || emptyCounts()));
  const unassigned = counts.get('');
  if (unassigned?.active) rows.push(locationRow({ id: '', name: 'Unassigned' }, unassigned));
  rows.sort((a, b) => b.active - a.active || a.name.localeCompare(b.name));
  callRows.sort((a, b) => String(b.created).localeCompare(String(a.created)) || a.locationName.localeCompare(b.locationName));

  const totals = { sessions: orgRank.size, onPstn: 0, onNet: 0, emergency: 0, other: 0, appearances: rows.reduce((sum, row) => sum + row.active, 0) };
  for (const rank of orgRank.values()) {
    if (rank === 4) {
      totals.onPstn += 1;
      totals.emergency += 1;
    } else if (rank === 3) totals.onPstn += 1;
    else if (rank === 2) totals.onNet += 1;
    else totals.other += 1;
  }
  return { locations: rows, calls: callRows, totals };
}

export function sampleData(now) {
  const created = new Date(now - 5 * 60 * 1000).toISOString();
  const locations = [
    { id: 'loc-anc', name: 'Anchorage', pstnConnectionType: 'CISCO_PSTN', pstnDisplayName: 'Cisco Calling Plan', routeType: '' },
    { id: 'loc-jnu', name: 'Juneau', pstnConnectionType: 'LOCAL_GATEWAY', pstnDisplayName: 'Premises-based PSTN', routeType: 'TRUNK' },
    { id: 'loc-sit', name: 'Sitka', pstnConnectionType: 'INTEGRATED_CCP', pstnDisplayName: 'Example Carrier', routeType: '' },
  ];
  const calls = [
    leg('call-a1', 'session-a1', 'loc-anc', 'Alice Chen', '4101', 'PEOPLE', 'originator', 'connected', 'external', 'Pharmacy', '+19075550101', created, now),
    leg('call-a2', 'session-a2', 'loc-anc', 'Dana Ruiz', '4102', 'PEOPLE', 'terminator', 'alerting', 'external', 'City Clinic', '+19075550144', created, now),
    leg('call-j1', 'session-j1', 'loc-jnu', 'Front Desk', '2001', 'PLACE', 'originator', 'connected', 'emergency', 'Emergency', '911', created, now),
    leg('call-j2', 'session-j2', 'loc-jnu', 'Sam Lee', '2002', 'PEOPLE', 'originator', 'connected', 'organization', 'Riley Paul', '3104', created, now),
    leg('call-s2', 'session-j2', 'loc-sit', 'Riley Paul', '3104', 'PEOPLE', 'terminator', 'connected', 'organization', 'Sam Lee', '2002', created, now),
  ];
  return { locations, calls };
}

function leg(callId, sessionId, locationId, name, extension, actorType, personality, state, callType, remoteName, remoteNumber, created, now) {
  return {
    callId,
    callSessionId: sessionId,
    actorId: callId,
    actorType,
    actorName: name,
    actorExtension: extension,
    locationId,
    state,
    personality,
    remoteParty: { callType, name: remoteName, number: remoteNumber, privacyEnabled: false },
    created,
    updatedAt: now,
    source: 'sample',
  };
}

function locationRow(location, bucket) {
  const pstn = describePstn(location);
  return {
    id: location.id,
    name: location.name || 'Unnamed location',
    pstnConnectionType: location.pstnConnectionType || '',
    pstnTitle: pstn.title,
    pstnDetail: pstn.detail,
    active: bucket.active,
    onPstn: bucket.onPstn,
    onNet: bucket.onNet,
    emergency: bucket.emergency,
    other: bucket.other,
  };
}

function sessionRow(locationId, sessionId, legs, kind, location) {
  const usingPstn = kind === 'pstn' || kind === 'emergency';
  const pstn = describePstn(location);
  const pstnTitle = usingPstn ? (location?.pstnConnectionType ? pstn.title : 'PSTN not configured') : 'On-net';
  const state = bestState(legs.map((legItem) => legItem.state));
  const personalities = new Set(legs.map((legItem) => legItem.personality).filter(Boolean));
  let directionLabel = 'Unknown';
  if (personalities.size > 1) directionLabel = 'Internal';
  else if (personalities.has('originator')) directionLabel = 'Outbound';
  else if (personalities.has('terminator')) directionLabel = 'Inbound';
  else if (personalities.has('clickToDial')) directionLabel = 'Click to dial';
  const parties = legs.map((legItem) => {
    const who = legItem.actorName || 'Unknown line';
    const ext = legItem.actorExtension ? ` x${legItem.actorExtension}` : '';
    const way = legItem.personality === 'originator' ? 'Outbound' : legItem.personality === 'terminator' ? 'Inbound' : '';
    return way ? `${who}${ext} (${way})` : `${who}${ext}`;
  });
  const privateCall = legs.some((legItem) => legItem.remoteParty?.privacyEnabled);
  const remoteLeg = legs.find((legItem) => legItem.remoteParty?.callType === 'external' || legItem.remoteParty?.callType === 'emergency') || legs[0];
  const remoteName = privateCall ? '' : clip(remoteLeg?.remoteParty?.name, 120);
  const remoteNumber = privateCall ? '' : clip(remoteLeg?.remoteParty?.number, 64);
  const remoteText = privateCall ? 'Private' : [remoteName, remoteNumber].filter(Boolean).join(' · ') || 'Unknown number';
  const created = legs.map((legItem) => legItem.created).filter(Boolean).sort()[0] || '';
  const callType = kind === 'emergency' ? 'emergency' : kind === 'pstn' ? 'external' : legs[0]?.remoteParty?.callType || 'other';
  return {
    id: `${locationId}:${sessionId}`,
    locationId,
    locationName: location?.name || (locationId ? 'Unknown location' : 'Unassigned'),
    state,
    stateLabel: STATE_LABELS[state] || state,
    directionLabel,
    partyText: parties.join(', '),
    remoteText,
    callType,
    callTypeLabel: CALL_TYPE_LABELS[callType] || 'Other',
    pstnTitle,
    pstnDetail: usingPstn ? pstn.detail : '',
    usingPstn,
    created,
  };
}

function bestState(states) {
  const rank = { connected: 5, held: 4, remoteHeld: 3, alerting: 2, connecting: 1 };
  return [...states].sort((a, b) => (rank[b] || 0) - (rank[a] || 0))[0] || 'connected';
}

function classify(legs) {
  let external = false;
  let onNet = false;
  for (const legItem of legs) {
    const callType = legItem.remoteParty?.callType;
    if (callType === 'emergency') return 'emergency';
    if (callType === 'external') external = true;
    else if (callType === 'location' || callType === 'organization') onNet = true;
  }
  if (external) return 'pstn';
  if (onNet) return 'onNet';
  return 'other';
}

function emptyCounts() {
  return { active: 0, onPstn: 0, onNet: 0, emergency: 0, other: 0 };
}

function readParty(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return { callType: 'other', name: '', number: '', privacyEnabled: false };
  }
  const privacyEnabled = value.privacyEnabled === true;
  return {
    callType: CALL_TYPES.has(value.callType) ? value.callType : 'other',
    privacyEnabled,
    name: privacyEnabled ? '' : clip(value.name, 120),
    number: privacyEnabled ? '' : clip(value.number, 64),
  };
}

function boundId(value) {
  if (typeof value !== 'string') return '';
  const trimmed = value.trim();
  return /^[\x21-\x7E]{1,256}$/.test(trimmed) ? trimmed : '';
}

function boundTime(value) {
  if (typeof value !== 'string' || value.length > 40) return '';
  return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/.test(value) ? value : '';
}

function clip(value, max) {
  if (typeof value !== 'string') return '';
  const clean = value.replace(/[\u0000-\u001F\u007F]/g, '').trim();
  return [...clean].slice(0, max).join('');
}
