import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createApp } from '../server/http.js';
import { createPortal } from '../server/portal.js';

test('serves the portal, blocks cross-site posts, and previews sample calls', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wxc-http-'));
  const portal = createPortal({ dataDir: dir, autoSeed: false, timers: false });
  const app = createApp({ portal });
  const server = await new Promise((resolve) => {
    const listening = app.listen(0, '127.0.0.1', () => resolve(listening));
  });
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;
  try {
    const home = await fetch(`${base}/`);
    assert.equal(home.status, 200);
    const html = await home.text();
    assert.match(html, /Webex Calling status/);
    const cookie = home.headers.getSetCookie().find((value) => value.startsWith('portal_csrf='));
    const token = cookie.split(';')[0].split('=')[1];
    assert.match(token, /^[a-f0-9]{64}$/);

    const blocked = await fetch(`${base}/api/demo`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: 'https://evil.example',
        'sec-fetch-site': 'cross-site',
        'x-csrf-token': token,
        cookie: `portal_csrf=${token}`,
      },
      body: '{}',
    });
    assert.equal(blocked.status, 403);
    const missingOrigin = await fetch(`${base}/api/demo`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-csrf-token': token, cookie: `portal_csrf=${token}` },
      body: '{}',
    });
    assert.equal(missingOrigin.status, 403);

    const preview = await fetch(`${base}/api/demo`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: `http://127.0.0.1:${port}`,
        'x-csrf-token': token,
        cookie: `portal_csrf=${token}`,
      },
      body: '{}',
    });
    assert.equal(preview.status, 200);
    const body = await preview.json();
    assert.equal(body.status.demo, true);
    assert.equal(body.locations.some((location) => location.name === 'Sitka' && location.pstnTitle.includes('Cloud Connected PSTN')), true);
    assert.equal(body.totals.sessions, 4);

    const missing = await fetch(`${base}/data/secrets.enc`);
    assert.equal(missing.status, 404);
    const webhook = await fetch(`${base}/api/webhooks/webex`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{"resource":"telephony_calls"}',
    });
    assert.equal(webhook.status, 401);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
