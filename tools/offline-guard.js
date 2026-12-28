/**
 * Offline test guard (R28.6).
 *
 * Loaded with `node --import ./tools/offline-guard.js --test`, this module
 * disables every outbound networking primitive the module or its tests could
 * plausibly reach. Loopback traffic to 127.0.0.0/8, ::1, and localhost is
 * allowed so the local UI server and browser harness can be tested; every
 * non-loopback connection becomes a structured OfflineGuardError instead of
 * touching the network.
 */
import net from 'node:net';
import dns from 'node:dns';
import dnsPromises from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import tls from 'node:tls';
import dgram from 'node:dgram';

globalThis.__PACKETSCOPE_OFFLINE__ = true;
process.env.PACKETSCOPE_OFFLINE = '1';

function offline(name) {
  const error = new Error(`network access blocked by offline test guard (${name})`);
  error.name = 'OfflineGuardError';
  error.code = 'ENETOFFLINE';
  return error;
}
const fail = name => { throw offline(name); };
const reject = name => Promise.reject(offline(name));

export function isLoopbackHost(host) {
  if (typeof host !== 'string') return false;
  let value = host.trim().toLowerCase();
  if (value.startsWith('[') && value.endsWith(']')) value = value.slice(1, -1);
  if (value.endsWith('.')) value = value.slice(0, -1);
  if (value === 'localhost' || value === '::1' || value === '0:0:0:0:0:0:0:1') return true;
  return /^127(?:\.\d{1,3}){3}$/.test(value);
}

function hostnameOfUrl(value) {
  try {
    return new URL(typeof value === 'string' ? value : value?.href ?? value?.url).hostname;
  } catch {
    return null;
  }
}

function hostnameOfOptions(options) {
  if (!options || typeof options !== 'object') return null;
  const host = options.hostname ?? options.host;
  return typeof host === 'string' ? host : null;
}

function loopbackTarget(host, fallbackLocal = false) {
  return host == null || host === '' ? fallbackLocal : isLoopbackHost(host);
}

/* ------------------------------- fetch / WS ------------------------------- */

const originalFetch = globalThis.fetch;
globalThis.fetch = (input, init) => {
  const host = hostnameOfUrl(input?.url ?? input);
  if (loopbackTarget(host, false)) return originalFetch(input, init);
  return reject('fetch');
};

const OriginalWebSocket = globalThis.WebSocket;
globalThis.WebSocket = class GuardedWebSocket {
  constructor(url, protocols) {
    const host = hostnameOfUrl(url);
    if (!loopbackTarget(host, false)) fail('WebSocket');
    return protocols === undefined
      ? new OriginalWebSocket(url)
      : new OriginalWebSocket(url, protocols);
  }
};

/* ---------------------------------- net ----------------------------------- */

const originalNetConnect = net.connect;
const originalNetCreateConnection = net.createConnection;
const originalSocketConnect = net.Socket.prototype.connect;

function socketConnectTarget(args) {
  const first = args[0];
  if (typeof first === 'number') {
    const host = args.slice(1).find(value => typeof value === 'string');
    return { host: host ?? null, fallbackLocal: true };
  }
  if (typeof first === 'string') {
    return first.startsWith('/')
      ? { host: null, fallbackLocal: true }
      : { host: hostnameOfUrl(first), fallbackLocal: false };
  }
  if (first instanceof URL) return { host: first.hostname, fallbackLocal: false };
  if (first && typeof first === 'object') {
    if (typeof first.path === 'string') return { host: null, fallbackLocal: true };
    return { host: hostnameOfOptions(first), fallbackLocal: true };
  }
  return { host: null, fallbackLocal: true };
}

function guardedConnect(original, label, args) {
  const target = socketConnectTarget(args);
  if (loopbackTarget(target.host, target.fallbackLocal)) return original.apply(this, args);
  return fail(label);
}

net.connect = function connect(...args) { return guardedConnect.call(this, originalNetConnect, 'net.connect', args); };
net.createConnection = function createConnection(...args) { return guardedConnect.call(this, originalNetCreateConnection, 'net.createConnection', args); };
net.Socket.prototype.connect = function connect(...args) {
  const target = socketConnectTarget(args);
  if (loopbackTarget(target.host, target.fallbackLocal)) return originalSocketConnect.apply(this, args);
  return fail('net.Socket.connect');
};

/* ----------------------------------- DNS ---------------------------------- */

const dnsNames = [
  'resolve', 'resolve4', 'resolve6', 'resolveAny', 'resolveCname',
  'resolveMx', 'resolveNs', 'resolvePtr', 'resolveSoa', 'resolveSrv', 'resolveTxt', 'reverse'
];
const originalDnsLookup = dns.lookup;
const originalDnsPromisesLookup = dnsPromises.lookup;
dns.lookup = (hostname, ...args) => {
  if (isLoopbackHost(hostname)) return originalDnsLookup(hostname, ...args);
  return fail('dns.lookup');
};
dnsPromises.lookup = (hostname, ...args) => {
  if (isLoopbackHost(hostname)) return originalDnsPromisesLookup(hostname, ...args);
  return reject('dns.promises.lookup');
};
for (const name of dnsNames) {
  if (typeof dns[name] === 'function') dns[name] = () => fail(`dns.${name}`);
  if (typeof dnsPromises[name] === 'function') dnsPromises[name] = () => reject(`dns.promises.${name}`);
}

/* ------------------------------- http / https ----------------------------- */

function httpRequestTarget(args) {
  const [first, second] = args;
  if (typeof first === 'string') return { host: hostnameOfUrl(first), fallbackLocal: false };
  if (first instanceof URL) return { host: first.hostname, fallbackLocal: false };
  if (second && typeof second === 'object' && (typeof second.href === 'string' || second instanceof URL)) {
    return { host: hostnameOfUrl(second), fallbackLocal: false };
  }
  return { host: hostnameOfOptions(first), fallbackLocal: true };
}

for (const [label, module] of [['http', http], ['https', https]]) {
  const originalRequest = module.request;
  const originalGet = module.get;
  module.request = function request(...args) {
    const target = httpRequestTarget(args);
    if (loopbackTarget(target.host, target.fallbackLocal)) return originalRequest.apply(this, args);
    return fail(`${label}.request`);
  };
  module.get = function get(...args) {
    const target = httpRequestTarget(args);
    if (loopbackTarget(target.host, target.fallbackLocal)) return originalGet.apply(this, args);
    return fail(`${label}.get`);
  };
}

/* ----------------------------------- TLS ---------------------------------- */

const originalTlsConnect = tls.connect;
tls.connect = function connect(...args) {
  const first = args[0];
  const host = first && typeof first === 'object'
    ? (first.host ?? first.hostname ?? null)
    : (typeof args[1] === 'string' ? args[1] : null);
  const fallbackLocal = first == null || typeof first === 'object';
  if (loopbackTarget(host, fallbackLocal)) return originalTlsConnect.apply(this, args);
  return fail('tls.connect');
};

/* ---------------------------------- dgram --------------------------------- */

dgram.createSocket = () => fail('dgram.createSocket');
dgram.Socket.prototype.send = function send() { return fail('dgram.Socket.send'); };
