import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createPortal } from '../server/portal.js';
import { mockWebex } from '../test-helpers/mock-webex.js';

const secret = 'whsec_test_value_123456';
const refreshToken = 'refresh_token_test_value_123456';
const clientSecret = 'client_secret_test_value_123';

test('syncs locations, PSTN method, and signed call webhooks without leaking secrets', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wxc-portal-'));
  const portal = createPortal({ dataDir: dir, fetchImpl: mockWebex({ secret }), autoSeed: false, timers: false });
  const saved = await portal.saveSettings({
    clientId: 'client_id_test_value_1234',
    clientSecret,
    refreshToken,
    publicBaseUrl: 'https://status.example.com/api/webhooks/webex',
  });
  const encoded = JSON.stringify(saved);
  assert.equal(saved.status.orgName, 'Northwind Health');
  assert.equal(saved.status.lastError, '');
  assert.equal(saved.status.webhookRegistered, true);
  assert.equal(saved.status.publicBaseUrl, 'https://status.example.com');
  assert.equal(saved.locations.find((location) => location.name === 'Anchorage').pstnTitle, 'Cisco Calling Plan');
  assert.equal(saved.locations.find((location) => location.name === 'Juneau').pstnDetail.includes('Trunk'), true);
  assert.equal(encoded.includes(secret), false);
  assert.equal(encoded.includes(refreshToken), false);
  assert.equal(encoded.includes(clientSecret), false);
  assert.equal(encoded.includes('refresh_token_rotated_value_123456'), false);

  const rejected = portal.handleWebhook(Buffer.from('{"resource":"telephony_calls"}'), 'ab'.repeat(20));
  assert.equal(rejected.status, 401);
  assert.equal(portal.snapshot().totals.sessions, 0);

  const event = {
    resource: 'telephony_calls',
    event: 'created',
    actorId: 'person-alice',
    data: {
      actorType: 'PEOPLE',
      callId: 'call-webhook-1',
      callSessionId: 'session-webhook-1',
      personality: 'originator',
      state: 'connected',
      eventType: 'originated',
      remoteParty: { callType: 'emergency', name: 'Emergency', number: '911', privacyEnabled: false },
      created: '2026-12-10T17:00:00.000Z',
    },
  };
  const raw = Buffer.from(JSON.stringify(event));
  const signature = crypto.createHmac('sha1', secret).update(raw).digest('hex');
  assert.equal(portal.handleWebhook(raw, signature).status, 200);
  const live = portal.snapshot();
  const anchorage = live.locations.find((location) => location.name === 'Anchorage');
  assert.equal(anchorage.active, 1);
  assert.equal(anchorage.emergency, 1);
  assert.equal(anchorage.onPstn, 1);
  assert.equal(live.calls[0].pstnTitle, 'Cisco Calling Plan');
  assert.equal(live.calls[0].partyText.includes('Alice Chen'), true);

  event.event = 'deleted';
  const removal = Buffer.from(JSON.stringify(event));
  const removalSignature = crypto.createHmac('sha1', secret).update(removal).digest('hex');
  portal.handleWebhook(removal, removalSignature);
  assert.equal(portal.snapshot().totals.sessions, 0);

  const seeded = await portal.seedCalls();
  assert.equal(seeded.status.seeding.error, '');
  assert.equal(seeded.calls[0].remoteText.includes('Pharmacy'), true);
  assert.equal(seeded.locations.find((location) => location.name === 'Anchorage').onPstn, 1);
  fs.rmSync(dir, { recursive: true, force: true });
});
