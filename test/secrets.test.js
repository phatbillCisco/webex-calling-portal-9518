import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { openSecretStore } from '../server/secrets.js';

test('credentials round-trip through AES-256-GCM and a wrong key cannot read them', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wxc-secrets-'));
  const token = 'refresh_token_test_value_123456';
  const store = openSecretStore(dir, {});
  store.write({ credentials: { refreshToken: token } });
  const mode = fs.statSync(path.join(dir, 'secrets.enc')).mode & 0o777;
  assert.equal(mode & 0o077, 0);
  assert.equal(openSecretStore(dir, {}).read().credentials.refreshToken, token);

  const other = fs.mkdtempSync(path.join(os.tmpdir(), 'wxc-secrets-'));
  const key = crypto.randomBytes(32).toString('base64');
  openSecretStore(other, { PORTAL_DATA_KEY: key }).write({ credentials: { refreshToken: token } });
  assert.throws(() => openSecretStore(other, { PORTAL_DATA_KEY: crypto.randomBytes(32).toString('base64') }).read());
  fs.rmSync(dir, { recursive: true, force: true });
  fs.rmSync(other, { recursive: true, force: true });
});
