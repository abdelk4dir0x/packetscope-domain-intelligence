import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import dns from 'node:dns';
import dnsPromises from 'node:dns/promises';

const offline = globalThis.__PACKETSCOPE_OFFLINE__ === true;
const { isLoopbackHost } = offline ? await import('../tools/offline-guard.js') : { isLoopbackHost: () => false };

test('offline guard blocks every network primitive', { skip: !offline }, async () => {
  await assert.rejects(fetch('http://example.com/'), error =>
    error.name === 'OfflineGuardError' && error.code === 'ENETOFFLINE');
  assert.throws(() => net.connect(80, 'example.com'), error => error.code === 'ENETOFFLINE');
  assert.throws(() => dns.lookup('example.com', () => {}), error => error.code === 'ENETOFFLINE');
  await assert.rejects(dnsPromises.lookup('example.com'), error => error.code === 'ENETOFFLINE');
  assert.throws(() => http.request('http://example.com/'), error => error.code === 'ENETOFFLINE');
  assert.equal(isLoopbackHost('127.0.0.1'), true);
  assert.equal(isLoopbackHost('127.42.0.9'), true);
  assert.equal(isLoopbackHost('::1'), true);
  assert.equal(isLoopbackHost('localhost'), true);
  assert.equal(isLoopbackHost('example.com'), false);
  assert.equal(isLoopbackHost('127.0.0.1.example.com'), false);
});

test('offline guard permits loopback HTTP and sockets for local server tests', { skip: !offline }, async () => {
  const server = http.createServer((req, res) => { res.end('loopback-ok'); });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  try {
    const response = await fetch(`http://127.0.0.1:${port}/`);
    assert.equal(await response.text(), 'loopback-ok');
    const body = await new Promise((resolve, reject) => {
      http.get(`http://localhost:${port}/`, res => {
        const chunks = [];
        res.on('data', chunk => chunks.push(chunk));
        res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
      }).on('error', reject);
    });
    assert.equal(body, 'loopback-ok');
    const socket = net.connect(port, '127.0.0.1');
    await new Promise((resolve, reject) => { socket.once('connect', resolve); socket.once('error', reject); });
    socket.destroy();
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});

