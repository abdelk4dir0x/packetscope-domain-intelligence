import { randomBytes } from 'node:crypto';
import { readFileSync, rmSync } from 'node:fs';
import { mkdtemp } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequestHandler } from './app.js';
import { createSettingsStore } from './settings.js';
import { SessionStore } from './session-store.js';

const here = dirname(fileURLToPath(import.meta.url));
const DEFAULT_CLIENT_ROOT = join(here, '..', 'ui-client');
const DEFAULT_MAX_UPLOAD_BYTES = 1024 * 1024 * 1024;

export async function createPacketScopeServer(options = {}) {
  const host = options.host ?? '127.0.0.1';
  if (!['127.0.0.1', 'localhost'].includes(host)) throw new Error('PacketScope binds only to 127.0.0.1');
  const clientRoot = options.clientRoot ?? DEFAULT_CLIENT_ROOT;
  const indexHtml = readFileSync(join(clientRoot, 'index.html'), 'utf8');
  const ownsTempRoot = !options.tempRoot;
  const tempRoot = options.tempRoot ?? await mkdtemp(join(tmpdir(), 'packetscope-ui-'));
  const token = options.token ?? randomBytes(32).toString('hex');
  const settingsStore = createSettingsStore(options.settings ?? null, {
    filePath: options.settingsPath ?? null
  });
  const maxSessions = options.maxSessions ?? 20;
  const maxUploadBytes = options.maxUploadBytes ?? DEFAULT_MAX_UPLOAD_BYTES;
  const store = new SessionStore({
    tempRoot,
    config: settingsStore.config(),
    maxSessions
  });

  let listenPort = Number(options.port ?? 0);
  const httpServer = createServer();
  const handler = createRequestHandler({
    store,
    settingsStore,
    token,
    clientRoot,
    indexHtml,
    maxUploadBytes,
    version: options.version ?? '0.1.0',
    getPort: () => {
      const address = httpServer.address();
      return typeof address === 'object' && address ? address.port : listenPort;
    }
  });
  httpServer.on('request', handler);

  const exitHandler = () => {
    try { store.dispose(); } catch { /* ignore */ }
    if (ownsTempRoot) {
      try { rmSync(tempRoot, { recursive: true, force: true }); } catch { /* ignore */ }
    }
  };
  process.once('exit', exitHandler);

  let started = false;
  async function start() {
    if (started) throw new Error('server already started');
    await new Promise((resolve, reject) => {
      const onError = error => { httpServer.off('listening', onListening); reject(error); };
      const onListening = () => { httpServer.off('error', onError); resolve(); };
      httpServer.once('error', onError);
      httpServer.once('listening', onListening);
      httpServer.listen(listenPort, host);
    });
    started = true;
    const address = httpServer.address();
    listenPort = typeof address === 'object' && address ? address.port : listenPort;
    return { url: `http://${host}:${listenPort}`, port: listenPort, host };
  }

  async function close() {
    process.removeListener('exit', exitHandler);
    store.dispose();
    if (started) {
      await new Promise(resolve => {
        httpServer.closeAllConnections?.();
        httpServer.close(() => resolve());
      });
      started = false;
    }
    if (ownsTempRoot) {
      try { rmSync(tempRoot, { recursive: true, force: true }); } catch { /* ignore */ }
    }
  }

  return {
    server: httpServer,
    store,
    settingsStore,
    token,
    tempRoot,
    clientRoot,
    maxUploadBytes,
    get url() { return `http://${host}:${listenPort}`; },
    get port() { return listenPort; },
    start,
    close
  };
}
