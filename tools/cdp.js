import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

/**
 * Minimal Chrome DevTools Protocol client.
 *
 * PacketScope ships no third-party dependencies, so the browser end-to-end and
 * screenshot tools drive an installed Chrome, Edge, or Chromium directly over
 * its local DevTools endpoint using Node's built-in WebSocket client. Nothing
 * is downloaded and no remote service is contacted.
 */

const delay = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));

function windowsCandidates() {
  const programFiles = process.env.ProgramFiles ?? 'C:\\Program Files';
  const programFilesX86 = process.env['ProgramFiles(x86)'] ?? 'C:\\Program Files (x86)';
  const localAppData = process.env.LOCALAPPDATA ?? '';
  return [
    join(programFiles, 'Google', 'Chrome', 'Application', 'chrome.exe'),
    join(programFilesX86, 'Google', 'Chrome', 'Application', 'chrome.exe'),
    join(localAppData, 'Google', 'Chrome', 'Application', 'chrome.exe'),
    join(programFiles, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
    join(programFilesX86, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
    join(programFiles, 'Chromium', 'Application', 'chrome.exe')
  ];
}

function posixCandidates() {
  if (process.platform === 'darwin') {
    return [
      '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
      '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
      '/Applications/Chromium.app/Contents/MacOS/Chromium',
      '/Applications/Brave Browser.app/Contents/MacOS/Brave Browser'
    ];
  }
  return [
    '/usr/bin/google-chrome',
    '/usr/bin/google-chrome-stable',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
    '/usr/bin/microsoft-edge',
    '/snap/bin/chromium'
  ];
}

export function findBrowser() {
  if (process.env.PACKETSCOPE_BROWSER) return process.env.PACKETSCOPE_BROWSER;
  const candidates = process.platform === 'win32' ? windowsCandidates() : posixCandidates();
  return candidates.find(candidate => candidate && existsSync(candidate)) ?? null;
}

export class CdpConnection {
  #socket;
  #pending = new Map();
  #listeners = new Map();
  #nextId = 1;
  #closed = false;

  static async connect(url, { timeout = 20_000 } = {}) {
    if (typeof WebSocket !== 'function') {
      throw new Error('this Node.js version has no built-in WebSocket; Node 22 or newer is required');
    }
    const socket = new WebSocket(url);
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`timed out connecting to ${url}`)), timeout);
      socket.addEventListener('open', () => { clearTimeout(timer); resolve(); }, { once: true });
      socket.addEventListener('error', () => {
        clearTimeout(timer);
        reject(new Error(`could not connect to the browser DevTools endpoint at ${url}`));
      }, { once: true });
    });
    return new CdpConnection(socket);
  }

  constructor(socket) {
    this.#socket = socket;
    socket.addEventListener('message', event => this.#receive(event.data));
    socket.addEventListener('close', () => {
      this.#closed = true;
      for (const { reject, timer } of this.#pending.values()) {
        clearTimeout(timer);
        reject(new Error('the browser DevTools connection closed'));
      }
      this.#pending.clear();
    });
  }

  #receive(data) {
    let message;
    try {
      const text = typeof data === 'string' ? data : Buffer.from(data).toString('utf8');
      message = JSON.parse(text);
    } catch { return; }
    if (message.id != null) {
      const pending = this.#pending.get(message.id);
      if (!pending) return;
      this.#pending.delete(message.id);
      clearTimeout(pending.timer);
      if (message.error) pending.reject(new Error(`${pending.method}: ${message.error.message}`));
      else pending.resolve(message.result);
      return;
    }
    if (!message.method) return;
    for (const listener of [...(this.#listeners.get(message.method) ?? [])]) {
      try { listener(message.params ?? {}); } catch { /* listener errors must not break the protocol */ }
    }
  }

  send(method, params = {}, { timeout = 30_000 } = {}) {
    if (this.#closed) return Promise.reject(new Error(`cannot send ${method}: DevTools connection is closed`));
    const id = this.#nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.#pending.delete(id);
        reject(new Error(`${method} timed out after ${timeout} ms`));
      }, timeout);
      this.#pending.set(id, { method, resolve, reject, timer });
      this.#socket.send(JSON.stringify({ id, method, params }));
    });
  }

  on(event, listener) {
    if (!this.#listeners.has(event)) this.#listeners.set(event, new Set());
    this.#listeners.get(event).add(listener);
    return () => this.off(event, listener);
  }

  off(event, listener) {
    this.#listeners.get(event)?.delete(listener);
  }

  waitForEvent(event, { timeout = 30_000 } = {}) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        off();
        reject(new Error(`timed out waiting for ${event}`));
      }, timeout);
      const off = this.on(event, params => {
        clearTimeout(timer);
        off();
        resolve(params);
      });
    });
  }

  close() {
    this.#closed = true;
    try { this.#socket.close(); } catch { /* already closed */ }
  }
}

export class CdpPage {
  constructor(connection, target, { width = 1440, height = 900 } = {}) {
    this.connection = connection;
    this.target = target;
    this.width = width;
    this.height = height;
    this.consoleErrors = [];
  }

  send(method, params = {}, options = {}) {
    return this.connection.send(method, params, options);
  }

  on(event, listener) {
    return this.connection.on(event, listener);
  }

  async initialize() {
    await this.send('Page.enable');
    await this.send('Runtime.enable');
    try { await this.send('Log.enable'); } catch { /* older browsers may not expose Log */ }
    try {
      await this.send('Emulation.setDeviceMetricsOverride', {
        width: this.width, height: this.height, deviceScaleFactor: 1, mobile: false
      });
    } catch { /* viewport emulation is best-effort */ }
    this.on('Runtime.consoleAPICalled', event => {
      if (event.type !== 'error') return;
      const text = (event.args ?? []).map(argument => argument.value ?? argument.description ?? '').join(' ');
      this.consoleErrors.push(text || 'console.error');
    });
    this.on('Runtime.exceptionThrown', event => {
      const details = event.exceptionDetails ?? {};
      this.consoleErrors.push(details.exception?.description ?? details.text ?? 'uncaught exception');
    });
    this.on('Log.entryAdded', event => {
      if (event.entry?.level === 'error') this.consoleErrors.push(event.entry.text ?? 'browser log error');
    });
    try { await this.send('Page.bringToFront'); } catch { /* headless browsers ignore focus */ }
    await this.waitFor('document.readyState === "complete"', {
      description: 'the initial document to finish loading', timeout: 30_000
    }).catch(() => {});
  }

  async evaluate(expression) {
    const result = await this.send('Runtime.evaluate', {
      expression,
      returnByValue: true,
      awaitPromise: true,
      userGesture: true,
      includeCommandLineAPI: false
    });
    if (result.exceptionDetails) {
      const detail = result.exceptionDetails.exception?.description
        ?? result.exceptionDetails.text
        ?? 'evaluation failed';
      throw new Error(detail);
    }
    return result.result?.value;
  }

  async waitFor(expression, { description = expression, timeout = 20_000, interval = 100 } = {}) {
    const deadline = Date.now() + timeout;
    let lastError = null;
    for (;;) {
      try {
        const value = await this.evaluate(`Boolean(${expression})`);
        if (value) return true;
      } catch (error) {
        lastError = error;
      }
      if (Date.now() > deadline) {
        throw new Error(`timed out waiting for ${description}${lastError ? ` (${lastError.message})` : ''}`);
      }
      await delay(interval);
    }
  }

  waitForText(text, options = {}) {
    return this.waitFor(
      `(document.body?.innerText ?? '').includes(${JSON.stringify(text)})`,
      { description: `text ${JSON.stringify(text)}`, ...options }
    );
  }

  async navigate(url, { timeout = 30_000 } = {}) {
    const loaded = this.connection.waitForEvent('Page.loadEventFired', { timeout });
    const result = await this.send('Page.navigate', { url });
    if (result.errorText) throw new Error(`navigation failed: ${result.errorText}`);
    await loaded;
    await this.waitFor('document.readyState === "complete"', {
      description: `${url} to finish loading`, timeout
    });
  }

  async setHash(hash) {
    const normalized = String(hash).startsWith('#') ? String(hash) : `#${hash}`;
    await this.evaluate(`window.location.hash = ${JSON.stringify(normalized)}`);
  }

  async text(selector = 'body') {
    return this.evaluate(`document.querySelector(${JSON.stringify(selector)})?.innerText ?? ''`);
  }

  async count(selector) {
    return this.evaluate(`document.querySelectorAll(${JSON.stringify(selector)}).length`);
  }

  async setFileInput(selector, files) {
    if (!files?.length) throw new Error('setFileInput requires at least one file path');
    const { root } = await this.send('DOM.getDocument', { depth: 0, pierce: true });
    const { nodeId } = await this.send('DOM.querySelector', { nodeId: root.nodeId, selector });
    if (!nodeId) throw new Error(`file input ${selector} was not found`);
    await this.send('DOM.setFileInputFiles', { nodeId, files });
  }

  async screenshot(path, { fullPage = false } = {}) {
    let clip = null;
    if (fullPage) {
      const metrics = await this.send('Page.getLayoutMetrics');
      const size = metrics.cssContentSize ?? metrics.contentSize;
      clip = {
        x: 0,
        y: 0,
        width: Math.max(1, Math.ceil(size.width)),
        height: Math.max(1, Math.ceil(size.height)),
        scale: 1
      };
    }
    const result = await this.send('Page.captureScreenshot', {
      format: 'png',
      fromSurface: true,
      captureBeyondViewport: fullPage,
      ...(clip ? { clip } : {})
    }, { timeout: 60_000 });
    return Buffer.from(result.data, 'base64');
  }

  async close() {
    try { await this.send('Page.close', {}, { timeout: 5000 }); } catch { /* page may already be gone */ }
    this.connection.close();
  }
}

async function requestJson(url, options = {}) {
  const response = await fetch(url, options);
  if (!response.ok) throw new Error(`${options.method ?? 'GET'} ${url} returned HTTP ${response.status}`);
  return response.json();
}

export async function launchBrowser({
  executable = null,
  headless = true,
  width = 1440,
  height = 900
} = {}) {
  executable ??= findBrowser();
  if (!executable) {
    throw new Error('no Chrome, Edge, or Chromium executable was found; set PACKETSCOPE_BROWSER to the browser binary');
  }
  const profileDir = await mkdtemp(join(tmpdir(), 'packetscope-browser-'));
  const args = [
    `--user-data-dir=${profileDir}`,
    '--remote-debugging-port=0',
    '--remote-allow-origins=*',
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-extensions',
    '--disable-component-update',
    '--disable-background-networking',
    '--disable-sync',
    '--disable-default-apps',
    '--disable-dev-shm-usage',
    '--metrics-recording-only',
    '--no-pings',
    '--hide-scrollbars',
    `--window-size=${width},${height}`,
    'about:blank'
  ];
  if (headless) args.unshift('--headless=new');
  if (process.platform !== 'win32' && typeof process.getuid === 'function' && process.getuid() === 0) {
    args.push('--no-sandbox');
  }

  const child = spawn(executable, args, { stdio: 'ignore', windowsHide: true });
  let exited = false;
  let exitCode = null;
  child.once('exit', code => { exited = true; exitCode = code; });

  const portFile = join(profileDir, 'DevToolsActivePort');
  const deadline = Date.now() + 25_000;
  let port = null;
  while (Date.now() < deadline) {
    if (exited) throw new Error(`browser exited before DevTools started (code ${exitCode})`);
    try {
      const [line] = (await readFile(portFile, 'utf8')).split(/\r?\n/);
      const value = Number(line);
      if (Number.isInteger(value) && value > 0) { port = value; break; }
    } catch { /* the browser has not written the file yet */ }
    await delay(100);
  }
  if (!port) {
    try { child.kill(); } catch { /* ignore */ }
    await rm(profileDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }).catch(() => {});
    throw new Error('the browser did not expose a DevTools port');
  }

  const baseUrl = `http://127.0.0.1:${port}`;
  const browser = {
    executable,
    child,
    port,
    baseUrl,
    profileDir,
    async openPage(url = 'about:blank', options = {}) {
      return openPage(browser, url, { width, height, ...options });
    },
    async close() {
      if (!exited) {
        try { child.kill(); } catch { /* already gone */ }
        const closed = Date.now() + 5000;
        while (!exited && Date.now() < closed) await delay(50);
      }
      await rm(profileDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 }).catch(() => {});
    }
  };
  return browser;
}

export async function openPage(browser, url = 'about:blank', { width = 1440, height = 900 } = {}) {
  const endpoint = `${browser.baseUrl}/json/new?${encodeURIComponent(url)}`;
  let target;
  try {
    target = await requestJson(endpoint, { method: 'PUT' });
  } catch {
    target = await requestJson(endpoint);
  }
  if (!target?.webSocketDebuggerUrl) throw new Error('the browser did not return a DevTools page endpoint');
  const connection = await CdpConnection.connect(target.webSocketDebuggerUrl);
  const page = new CdpPage(connection, target, { width, height });
  await page.initialize();
  return page;
}
