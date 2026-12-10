import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { publicErrorText, writeLog } from './log.js';
import { createPortal } from './portal.js';
import { createApp } from './http.js';

export function start() {
  const port = Number(process.env.PORT || 8787);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    writeLog('error', 'bad_port', {});
    process.exit(1);
  }
  const dataDir = process.env.PORTAL_DATA_DIR || path.join(process.cwd(), 'data');
  let portal;
  try {
    portal = createPortal({
      dataDir,
      log: writeLog,
      timers: true,
      autoSeed: true,
    });
  } catch (error) {
    writeLog('error', 'startup_failed', { detail: publicErrorText(error) });
    process.exit(1);
  }
  const origins = () => [`http://127.0.0.1:${port}`, `http://localhost:${port}`];
  const app = createApp({ portal, origins, log: writeLog });
  const server = app.listen(port, '127.0.0.1', () => {
    console.log(`Webex Calling status portal is at http://127.0.0.1:${port}`);
    writeLog('info', 'listening', { port, host: '127.0.0.1' });
    void portal.init();
  });
  server.requestTimeout = 0;
  server.headersTimeout = 20_000;
  const onV6 = app.listen(port, '::1');
  onV6.on('error', () => {});
  onV6.requestTimeout = 0;
  onV6.headersTimeout = 20_000;

  process.on('unhandledRejection', (error) => {
    writeLog('error', 'unhandled_rejection', { detail: publicErrorText(error) });
    process.exit(1);
  });
  process.on('uncaughtException', (error) => {
    writeLog('error', 'uncaught_exception', { detail: publicErrorText(error) });
    process.exit(1);
  });
}

const invokedDirectly = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (invokedDirectly) start();
