import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const VERSION = 1;

export class SecretStoreError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

export function openSecretStore(dataDir, env = process.env) {
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  fs.chmodSync(dataDir, 0o700);
  const key = loadKey(dataDir, env.PORTAL_DATA_KEY);
  const file = path.join(dataDir, 'secrets.enc');
  return {
    read() {
      if (!fs.existsSync(file)) return null;
      tighten(file);
      const blob = fs.readFileSync(file);
      if (blob.length < 1 + 12 + 16 || blob[0] !== VERSION) {
        throw new SecretStoreError('decrypt-failed', 'Saved credentials could not be decrypted.');
      }
      const iv = blob.subarray(1, 13);
      const tag = blob.subarray(13, 29);
      const ciphertext = blob.subarray(29);
      try {
        const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
        decipher.setAuthTag(tag);
        const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
        const parsed = JSON.parse(plain.toString('utf8'));
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
        return parsed;
      } catch {
        throw new SecretStoreError('decrypt-failed', 'Saved credentials could not be decrypted.');
      }
    },
    write(value) {
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
      const ciphertext = Buffer.concat([cipher.update(JSON.stringify(value), 'utf8'), cipher.final()]);
      const tag = cipher.getAuthTag();
      const blob = Buffer.concat([Buffer.from([VERSION]), iv, tag, ciphertext]);
      const temp = `${file}.${process.pid}.tmp`;
      fs.writeFileSync(temp, blob, { mode: 0o600 });
      fs.chmodSync(temp, 0o600);
      fs.renameSync(temp, file);
      fs.chmodSync(file, 0o600);
    },
    clear() {
      if (fs.existsSync(file)) fs.rmSync(file);
    },
  };
}

function loadKey(dataDir, envKey) {
  if (typeof envKey === 'string' && envKey.trim()) {
    let key;
    try {
      key = Buffer.from(envKey.trim(), 'base64');
    } catch {
      throw new SecretStoreError('key-invalid', 'PORTAL_DATA_KEY must be 32 bytes, base64-encoded.');
    }
    if (key.length !== 32) throw new SecretStoreError('key-invalid', 'PORTAL_DATA_KEY must be 32 bytes, base64-encoded.');
    return key;
  }
  const keyPath = path.join(dataDir, 'master.key');
  if (fs.existsSync(keyPath)) {
    tighten(keyPath);
    const key = fs.readFileSync(keyPath);
    if (key.length !== 32) throw new SecretStoreError('key-invalid', 'The local encryption key is invalid. Remove data/master.key only if you also remove data/secrets.enc.');
    return key;
  }
  const key = crypto.randomBytes(32);
  fs.writeFileSync(keyPath, key, { mode: 0o600 });
  fs.chmodSync(keyPath, 0o600);
  return key;
}

function tighten(file) {
  const mode = fs.statSync(file).mode & 0o777;
  if (mode & 0o077) fs.chmodSync(file, 0o600);
}
