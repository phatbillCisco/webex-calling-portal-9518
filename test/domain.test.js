import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import {
  mergeInterests,
  nextPage,
  normalizePublicBaseUrl,
  parseWebhook,
  sampleData,
  summarize,
  validateCredentials,
  verifyWebexSignature,
} from '../server/domain.js';

test('counts a two-location call once in the session total and once per location', () => {
  const { locations, calls } = sampleData(Date.parse('2026-12-10T18:00:00Z'));
  const view = summarize(locations, calls);
  const byName = Object.fromEntries(view.locations.map((location) => [location.name, location]));
  assert.equal(byName.Anchorage.pstnTitle, 'Cisco Calling Plan');
  assert.equal(byName.Anchorage.active, 2);
  assert.equal(byName.Anchorage.onPstn, 2);
  assert.equal(byName.Juneau.pstnTitle, 'Premises (Local Gateway)');
  assert.equal(byName.Juneau.active, 2);
  assert.equal(byName.Juneau.emergency, 1);
  assert.equal(byName.Juneau.onNet, 1);
  assert.equal(byName.Sitka.pstnTitle, 'Cloud Connected PSTN (integrated)');
  assert.equal(byName.Sitka.active, 1);
  assert.equal(byName.Sitka.onNet, 1);
  assert.equal(view.totals.sessions, 4);
  assert.equal(view.totals.onPstn, 3);
  assert.equal(view.totals.emergency, 1);
  assert.equal(view.totals.appearances, 5);
});

test('two legs at the same location count as one active call', () => {
  const locations = [{ id: 'lab', name: 'Lab', pstnConnectionType: 'CISCO_PSTN', pstnDisplayName: 'Cisco Calling Plan' }];
  const calls = [1, 2].map((id) => ({
    callId: `leg-${id}`,
    callSessionId: 'shared',
    locationId: 'lab',
    actorName: id === 1 ? 'Ada' : 'Grace',
    actorExtension: '',
    personality: id === 1 ? 'originator' : 'terminator',
    state: 'connected',
    remoteParty: { callType: 'location', name: 'Desk', number: '1001', privacyEnabled: false },
    created: '2026-12-10T16:00:00.000Z',
  }));
  const view = summarize(locations, calls);
  assert.equal(view.locations[0].active, 1);
  assert.equal(view.locations[0].onNet, 1);
  assert.equal(view.totals.sessions, 1);
  assert.equal(view.calls[0].directionLabel, 'Internal');
});

test('privacy removes the remote number and webhook signatures must match', () => {
  const payload = {
    resource: 'telephony_calls',
    event: 'created',
    actorId: 'person-1',
    data: {
      actorType: 'PEOPLE',
      callId: 'call-private',
      callSessionId: 'session-private',
      personality: 'terminator',
      state: 'alerting',
      remoteParty: { callType: 'external', name: 'Hidden', number: '+15555550123', privacyEnabled: true },
      created: '2026-12-10T16:00:00.000Z',
    },
  };
  const action = parseWebhook(payload, 1_000);
  assert.equal(action.call.remoteParty.number, '');
  assert.equal(action.call.remoteParty.name, '');
  assert.equal(Object.prototype.polluted, undefined);
  const raw = Buffer.from(JSON.stringify(payload));
  const secret = 'webhook-secret-value';
  const signature = crypto.createHmac('sha1', secret).update(raw).digest('hex');
  assert.equal(verifyWebexSignature(raw, signature, secret), true);
  assert.equal(verifyWebexSignature(raw, signature, 'other-secret-value'), false);
  assert.equal(verifyWebexSignature(raw, 'abcd', secret), false);
});

test('pagination stays on webexapis.com and webhook origins must be public https', () => {
  assert.equal(nextPage('<https://evil.example/v1/people>; rel="next"', {}), '');
  assert.equal(nextPage('<https://webexapis.com.evil.example/v1/people>; rel="next"', {}), '');
  assert.equal(
    nextPage('<https://webexapis.com/v1/people?cursor=abc>; rel="next"', {}),
    'https://webexapis.com/v1/people?cursor=abc',
  );
  assert.equal(normalizePublicBaseUrl('http://status.example.com').ok, false);
  assert.equal(normalizePublicBaseUrl('https://127.0.0.1').ok, false);
  assert.equal(normalizePublicBaseUrl('https://10.1.1.1').ok, false);
  assert.equal(normalizePublicBaseUrl('https://user:pass@status.example.com').ok, false);
  assert.equal(normalizePublicBaseUrl('https://status.example.com/api/webhooks/webex').value, 'https://status.example.com');
});

test('credential checks reject partial secrets and keep webhook interests already registered', () => {
  assert.match(validateCredentials({ clientId: 'short', clientSecret: '', refreshToken: '' }), /client ID/i);
  const interests = mergeInterests([{ resource: 'Agent' }, { actor: 'Workspaces' }, { actor: 'Not A Real Actor!!!' }]);
  assert.deepEqual(interests, [
    { resource: 'Agent' },
    { actor: 'Workspaces' },
    { actor: 'Virtual Lines' },
  ]);
});
