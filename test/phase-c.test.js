import test from 'node:test';
import assert from 'node:assert/strict';
import { createCipheriv, createDecipheriv, createHash, hkdfSync, randomBytes } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseKeyLog, keyLogSummary } from '../src/keylog.js';
import { decryptTls13, decryptTls12, tls12PrfForSuite, extractServerHello, decryptFlow } from '../src/tls-decrypt.js';
import { extractHttpAll } from '../src/http.js';
import { encodeHpack } from '../src/hpack.js';
import { analyze } from '../src/pipeline.js';
import { exportJson } from '../src/export.js';
import { writePcap, ethernet, ipv4, tcp, clientHelloHandshake, tlsRecord } from '../src/generator.js';

function label(length, name) {
  const value = Buffer.from(`tls13 ${name}`, 'ascii');
  return Buffer.concat([Buffer.from([(length >> 8) & 0xff, length & 0xff, value.length]), value, Buffer.from([0])]);
}

function encryptTls13(secretHex, plaintext) {
  const secret = Buffer.from(secretHex, 'hex');
  const key = Buffer.from(hkdfSync('sha256', secret, Buffer.alloc(0), label(16, 'key'), 16));
  const iv = Buffer.from(hkdfSync('sha256', secret, Buffer.alloc(0), label(12, 'iv'), 12));
  const inner = Buffer.concat([plaintext, Buffer.from([23]), Buffer.alloc(3)]);
  const header = Buffer.from([0x17, 0x03, 0x03, (inner.length + 16) >> 8, (inner.length + 16) & 0xff]);
  const cipher = createCipheriv('aes-128-gcm', key, iv);
  cipher.setAAD(header);
  const encrypted = Buffer.concat([cipher.update(inner), cipher.final()]);
  return Buffer.concat([header, encrypted, cipher.getAuthTag()]);
}

test('key-log parser indexes secrets and never exposes them in summaries', () => {
  const random = '11'.repeat(32), secret = '22'.repeat(32);
  const parsed = parseKeyLog(`# comment\nCLIENT_APPLICATION_TRAFFIC_SECRET ${random} ${secret}\nBAD LINE\n`);
  assert.equal(parsed.secrets.get(random).CLIENT_APPLICATION_TRAFFIC_SECRET, secret);
  assert.equal(parsed.errors.length, 1);
  const summary = keyLogSummary(parsed);
  assert.equal(summary.tls13ApplicationSecrets, 1);
  assert.doesNotMatch(JSON.stringify(summary), /22{16}/);
});

test('TLS 1.3 application records decrypt with the matching secret only', () => {
  const secret = createHash('sha256').update('key').digest('hex');
  const plaintext = Buffer.from('GET /private HTTP/1.1\r\nHost: secret.example\r\n\r\n');
  const record = encryptTls13(secret, plaintext);
  const ok = decryptTls13(record, secret);
  assert.equal(ok.status, 'Decrypted');
  assert.equal(ok.plaintext.toString(), plaintext.toString());
  const bad = decryptTls13(record, '00'.repeat(32));
  assert.notEqual(bad.status, 'Decrypted');
  assert.equal(bad.plaintext.length, 0);
});

test('TLS 1.2 AES-GCM records decrypt with CLIENT_RANDOM master secrets', () => {
  const master = createHash('sha256').update('master').digest('hex');
  const clientRandom = '33'.repeat(32);
  const serverRandom = '44'.repeat(32);
  const suite = 0xc02f;
  const seed = Buffer.concat([Buffer.from(serverRandom, 'hex'), Buffer.from(clientRandom, 'hex')]);
  const block = tls12PrfForSuite(Buffer.from(master, 'hex'), 'key expansion', seed, 2 * (16 + 4), suite);
  const key = block.subarray(0, 16);
  const implicitIv = block.subarray(16 + 16, 16 + 16 + 4);
  const plain = Buffer.from('GET /tls12 HTTP/1.1\r\nHost: tls12.example\r\n\r\n');
  const explicitIv = Buffer.from('5566778899aabbcc', 'hex');
  const header = Buffer.from([0x17, 0x03, 0x03, (plain.length + 24) >> 8, (plain.length + 24) & 0xff]);
  const aad = Buffer.concat([Buffer.from('0000000000000000', 'hex'), header]);
  const cipher = createCipheriv('aes-128-gcm', key, Buffer.concat([implicitIv, explicitIv]));
  cipher.setAAD(aad);
  const encrypted = Buffer.concat([cipher.update(plain), cipher.final()]);
  const record = Buffer.concat([header, explicitIv, encrypted, cipher.getAuthTag()]);
  const result = decryptTls12(record, { masterSecret: master, clientRandom, serverRandom, cipherSuite: suite, direction: 'client' });
  assert.equal(result.status, 'Decrypted');
  assert.equal(result.plaintext.toString(), plain.toString());
  const unsupported = decryptTls12(record, { masterSecret: master, clientRandom, serverRandom, cipherSuite: 0x0000, direction: 'client' });
  assert.equal(unsupported.status, 'Unsupported');
});

test('ServerHello extraction supplies TLS 1.2 key-derivation context', () => {
  const body = Buffer.concat([
    Buffer.from([0x03, 0x03]), Buffer.from('44'.repeat(32), 'hex'), Buffer.from([0]),
    Buffer.from([0xc0, 0x2f]), Buffer.from([0])
  ]);
  const handshake = Buffer.concat([Buffer.from([0x02, 0, 0, body.length]), body]);
  const hello = extractServerHello(tlsRecord(handshake));
  assert.equal(hello.cipherSuite, 0xc02f);
  assert.equal(hello.serverRandom, '44'.repeat(32));
});

test('H2 frames without a preface parse when assumed to be HTTP/2', () => {
  const block = encodeHpack([
    [':method', 'GET'],
    [':path', '/video/42'],
    [':authority', 'h2.example']
  ]);
  const frame = Buffer.concat([Buffer.from([0, 0, block.length, 1, 4, 0, 0, 0, 1]), block]);
  const observations = extractHttpAll(frame, { srcIp: '10.0.0.5', srcPort: 50000, dstIp: '203.0.113.9', dstPort: 443 }, { assumeH2: true });
  assert.equal(observations[0].hostValue, 'h2.example');
  assert.equal(observations[0].path, '/video/42');
});

test('pipeline decrypts TLS traffic with a key log and keeps secrets out of exports', () => {
  const directory = mkdtempSync(join(tmpdir(), 'ps-key-'));
  const capturePath = join(directory, 'tls.pcap');
  const keyLogPath = join(directory, 'keys.txt');
  const clientRandom = '11'.repeat(32);
  const secret = createHash('sha256').update('application').digest('hex');
  writeFileSync(keyLogPath, `CLIENT_APPLICATION_TRAFFIC_SECRET ${clientRandom} ${secret}\n`);
  const hello = tlsRecord(clientHelloHandshake({ sni: 'secret.example', alpn: ['http/1.1'], random: Buffer.from(clientRandom, 'hex') }), { version: 0x0303 });
  const encrypted = encryptTls13(secret, Buffer.from('GET /private HTTP/1.1\r\nHost: secret.example\r\n\r\n'));
  const stream = Buffer.concat([hello, encrypted]);
  writePcap(capturePath, [
    ethernet(ipv4(tcp(stream, { srcPort: 50000, dstPort: 443, flags: 0x18 }), { src: '10.0.0.5', dst: '203.0.113.9', protocol: 6 }))
  ]);
  const result = analyze(capturePath, { internalCIDR: ['10.0.0.0/8'], keyLogFilePath: keyLogPath });
  const decrypted = result.db.http.filter(item => item.source === 'tls-decrypted');
  assert.ok(decrypted.some(item => item.hostValue === 'secret.example' && item.path === '/private'));
  assert.equal(result.db.decryption.summary.available, true);
  assert.ok(result.db.decryption.flows.some(item => item.status === 'Decrypted' && item.httpObservationCount > 0));
  assert.match(result.db.storyline.narrative.join('\n'), /\/private/);
  const exported = JSON.stringify(exportJson(result.db));
  assert.doesNotMatch(exported, new RegExp(secret));
  assert.equal(decryptFlow({ clientBytes: stream, secrets: new Map() }).status, 'Unavailable');
});
