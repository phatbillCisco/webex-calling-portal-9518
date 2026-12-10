import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import { getIdentity } from '../cursor/identity.js';
import { safeEqualString } from './domain.js';
import { publicErrorText } from './log.js';
import { PortalError } from './portal.js';

const publicDir = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'public');

export function createApp({ portal, log = () => {} }) {
  const app = express();
  app.disable('x-powered-by');
  app.set('query parser', 'simple');
  const clients = new Set();
  let pending = null;
  portal.setListener(() => {
    if (pending) return;
    pending = setTimeout(() => {
      pending = null;
      let payload;
      try {
        payload = `event: snapshot\ndata: ${JSON.stringify(portal.snapshot())}\n\n`;
      } catch {
        return;
      }
      for (const response of clients) {
        try {
          response.write(payload);
        } catch {
          clients.delete(response);
        }
      }
    }, 150);
    pending.unref?.();
  });

  const limitSettings = rateLimit(30, 60_000);
  const limitWebhook = rateLimit(600, 60_000);

  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
    res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Request-Id', crypto.randomBytes(8).toString('hex'));
    next();
  });

  app.post(WEBHOOK_ROUTE, express.raw({ type: () => true, limit: '512kb' }), (req, res) => {
    if (!limitWebhook(req.socket.remoteAddress || 'local')) {
      res.status(429).json({ error: 'Too many requests.' });
      return;
    }
    const body = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
    const result = portal.handleWebhook(body, req.get('x-spark-signature') || '');
    res.status(result.status).json(result.body);
  });

  app.use(express.json({ limit: '32kb' }));

  app.get('/', (_req, res) => {
    ensureCsrf(_req, res);
    res.sendFile(path.join(publicDir, 'index.html'));
  });

  app.get('/api/snapshot', async (req, res) => {
    if (!(await requireViewer(req, res))) return;
    ensureCsrf(req, res);
    res.json(portal.snapshot());
  });

  app.get('/api/events', async (req, res) => {
    if (!(await requireViewer(req, res))) return;
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    });
    res.write(`event: snapshot\ndata: ${JSON.stringify(portal.snapshot())}\n\n`);
    clients.add(res);
    const beat = setInterval(() => {
      res.write(': ping\n\n');
    }, 25000);
    beat.unref?.();
    req.on('close', () => {
      clearInterval(beat);
      clients.delete(res);
    });
  });

  const post = (route, handler) => {
    app.post(route, (req, res) => {
      if (!limitSettings(req.socket.remoteAddress || 'local')) {
        res.status(429).json({ error: 'Too many requests.' });
        return;
      }
      if (!csrfOk(req)) {
        res.status(403).json({ error: 'Reload the page and try again.' });
        return;
      }
      if (!req.is('application/json')) {
        res.status(415).json({ error: 'Send a JSON request.' });
        return;
      }
      Promise.resolve((async () => {
        if (!(await requireViewer(req, res))) return;
        await handler(req, res);
      })()).catch((error) => {
        const status = error instanceof PortalError ? error.status : 500;
        const message = error instanceof PortalError ? error.message : 'Something went wrong.';
        if (!(error instanceof PortalError)) log('error', 'request_failed', { detail: publicErrorText(error) });
        if (!res.headersSent) res.status(status).json({ error: message });
      });
    });
  };

  post('/api/settings', async (req, res) => {
    res.json(await portal.saveSettings(req.body));
  });
  post('/api/sync', async (_req, res) => {
    await portal.syncDirectory();
    res.json(portal.snapshot());
  });
  post('/api/seed', async (_req, res) => {
    res.json(await portal.seedCalls());
  });
  post('/api/seed/cancel', (_req, res) => {
    res.json(portal.cancelSeed());
  });
  post('/api/webhooks/register', async (_req, res) => {
    res.json(await portal.registerWebhook());
  });
  post('/api/disconnect', async (_req, res) => {
    res.json(await portal.disconnect());
  });
  post('/api/demo', (_req, res) => {
    res.json(portal.loadDemo());
  });
  post('/api/demo/exit', (_req, res) => {
    res.json(portal.exitDemo());
  });

  app.use(express.static(publicDir, { index: false, dotfiles: 'deny', redirect: false }));
  app.use((_req, res) => {
    res.status(404).json({ error: 'Not found.' });
  });
  app.use((error, _req, res, _next) => {
    if (error?.type === 'entity.parse.failed') {
      res.status(400).json({ error: 'Invalid request.' });
      return;
    }
    if (error?.type === 'entity.too.large') {
      res.status(413).json({ error: 'Request is too large.' });
      return;
    }
    log('error', 'request_failed', { detail: publicErrorText(error) });
    if (!res.headersSent) res.status(500).json({ error: 'Something went wrong.' });
  });
  return app;
}

const WEBHOOK_ROUTE = '/api/webhooks/webex';

function ensureCsrf(req, res) {
  const current = readCookie(req.headers.cookie, 'portal_csrf');
  if (/^[a-f0-9]{64}$/.test(current)) return current;
  const token = crypto.randomBytes(32).toString('hex');
  const secure = req.secure || req.get('x-forwarded-proto') === 'https';
  res.append('Set-Cookie', `portal_csrf=${token}; Path=/; SameSite=Strict; Max-Age=86400${secure ? '; Secure' : ''}`);
  return token;
}

async function requireViewer(req, res) {
  const identity = await getIdentity(req);
  if (identity.verified) return true;
  if (!res.headersSent) res.status(401).json({ error: 'Sign in to open this portal.' });
  return false;
}

function csrfOk(req) {
  const cookie = readCookie(req.headers.cookie, 'portal_csrf');
  const header = req.get('x-csrf-token') || '';
  if (!/^[a-f0-9]{64}$/.test(cookie) || !safeEqualString(cookie, header)) return false;
  const site = (req.get('sec-fetch-site') || '').toLowerCase();
  if (site) return site === 'same-origin' || site === 'none';
  const origin = req.get('origin');
  return Boolean(origin) && origin !== 'null';
}

function readCookie(header, name) {
  if (typeof header !== 'string') return '';
  for (const part of header.split(';')) {
    const separator = part.indexOf('=');
    if (separator === -1) continue;
    if (part.slice(0, separator).trim() === name) {
      try {
        return decodeURIComponent(part.slice(separator + 1).trim());
      } catch {
        return '';
      }
    }
  }
  return '';
}

function rateLimit(limit, windowMs) {
  const hits = new Map();
  return (ip) => {
    const now = Date.now();
    const fresh = (hits.get(ip) || []).filter((stamp) => now - stamp < windowMs);
    if (fresh.length >= limit) {
      hits.set(ip, fresh);
      return false;
    }
    fresh.push(now);
    hits.set(ip, fresh);
    return true;
  };
}
