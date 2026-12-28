import test from 'node:test';
import assert from 'node:assert/strict';
import { createCipheriv, createHash, createHmac, hkdfSync } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  parseKeyLog, readKeyLog, keyLogSummary
} from '../src/keylog.js';
import {
  decryptTls13, decryptTls12, decryptFlow, extractServerHello, tls12PrfForSuite
} from '../src/tls-decrypt.js';
import { extractHttpAll } from '../src/http.js';
import { encodeHpack } from '../src/hpack.js';
import { analyze } from '../src/pipeline.js';
import { exportJson } from '../src/export.js';
import {
  writePcap, ethernet, ipv4, tcp, tlsRecord, clientHelloHandshake,
  h2Headers, httpRequest
} from '../src/generator.js';

const ROOT = mkdtempSync(join(tmpdir(), 'ps-tls-stress-'));
let sequence = 0;
const BASE = { internalCIDR: ['10.0.0.0/8'] };

function info(length, name) {
  const value = Buffer.from(`tls13 ${name}`, 'ascii');
  return Buffer.concat([Buffer.from([(length >> 8) & 0xff, length & 0xff, value.length]), value, Buffer.from([0])]);
}
function expand(secretHex, label, length) {
  return Buffer.from(hkdfSync('sha256', Buffer.from(secretHex, 'hex'), Buffer.alloc(0), info(length, label), length));
}
function xorNonce(iv, seq) {
  const nonce = Buffer.from(iv);
  for (let index = 0; index < 8; index++) nonce[nonce.length - 1 - index] ^= Number((BigInt(seq) >> BigInt(index * 8)) & 0xffn);
  return nonce;
}
function tls13Record(secretHex, plaintext, seq = 0, innerType = 23, padding = 3) {
  const inner = Buffer.concat([plaintext, Buffer.from([innerType]), Buffer.alloc(padding)]);
  const header = Buffer.from([0x17, 0x03, 0x03, (inner.length + 16) >> 8, (inner.length + 16) & 0xff]);
  const cipher = createCipheriv('aes-128-gcm', expand(secretHex, 'key', 16), xorNonce(expand(secretHex, 'iv', 12), seq));
  cipher.setAAD(header);
  const encrypted = Buffer.concat([cipher.update(inner), cipher.final()]);
  return Buffer.concat([header, encrypted, cipher.getAuthTag()]);
}
function keyBlock(masterHex, clientRandom, serverRandom, keyLength, macLength, ivLength, suite) {
  const seed = Buffer.concat([Buffer.from(serverRandom, 'hex'), Buffer.from(clientRandom, 'hex')]);
  const block = tls12PrfForSuite(Buffer.from(masterHex, 'hex'), 'key expansion', seed, 2 * (macLength + keyLength + ivLength), suite);
  let offset = 0;
  const take = size => { const value = block.subarray(offset, offset + size); offset += size; return value; };
  return { clientMac: take(macLength), serverMac: take(macLength), clientKey: take(keyLength), serverKey: take(keyLength), clientIv: take(ivLength), serverIv: take(ivLength) };
}
function tls12GcmRecord(values, plaintext, seq = 0) {
  const keys = keyBlock(values.master, values.clientRandom, values.serverRandom, 16, 0, 4, values.cipherSuite);
  const key = values.direction === 'client' ? keys.clientKey : keys.serverKey;
  const implicit = values.direction === 'client' ? keys.clientIv : keys.serverIv;
  const explicit = Buffer.from('0102030405060708', 'hex');
  const header = Buffer.from([0x17, 0x03, 0x03, (plaintext.length + 24) >> 8, (plaintext.length + 24) & 0xff]);
  const aad = Buffer.concat([Buffer.from(seq.toString(16).padStart(16, '0'), 'hex'), header]);
  const cipher = createCipheriv('aes-128-gcm', key, Buffer.concat([implicit, explicit]));
  cipher.setAAD(aad);
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([header, explicit, encrypted, cipher.getAuthTag()]);
}
function tls12CbcRecord(values, plaintext, seq = 0) {
  const macLength = values.macLength ?? 32;
  const macAlgorithm = macLength === 20 ? 'sha1' : macLength === 48 ? 'sha384' : 'sha256';
  const keys = keyBlock(values.master, values.clientRandom, values.serverRandom, 16, macLength, 16, values.cipherSuite);
  const key = values.direction === 'client' ? keys.clientKey : keys.serverKey;
  const macKey = values.direction === 'client' ? keys.clientMac : keys.serverMac;
  const pad = 16 - (plaintext.length % 16);
  const padded = Buffer.concat([plaintext, Buffer.alloc(pad, pad)]);
  const iv = Buffer.from('00112233445566778899aabbccddeeff', 'hex');
  const cipher = createCipheriv('aes-128-cbc', key, iv);
  cipher.setAutoPadding(false);
  const encrypted = Buffer.concat([cipher.update(padded), cipher.final()]);
  const header = Buffer.from([0x17, 0x03, 0x03, (iv.length + encrypted.length + macLength) >> 8, (iv.length + encrypted.length + macLength) & 0xff]);
  const seqBytes = Buffer.from(seq.toString(16).padStart(16, '0'), 'hex');
  const mac = createHmac(macAlgorithm, macKey).update(Buffer.concat([seqBytes, header, plaintext])).digest();
  return Buffer.concat([header, iv, encrypted, mac]);
}
function serverHello(randomHex, cipherSuite, sessionId = Buffer.alloc(0)) {
  const body = Buffer.concat([
    Buffer.from([0x03, 0x03]), Buffer.from(randomHex, 'hex'),
    Buffer.from([sessionId.length]), sessionId,
    Buffer.from([(cipherSuite >> 8) & 0xff, cipherSuite & 0xff, 0])
  ]);
  return tlsRecord(Buffer.concat([Buffer.from([0x02, 0, 0, body.length]), body]));
}
function frame(bytes, timestamp = 1_000_000) { return { bytes, timestamp }; }
function tcpFrame(payload, options = {}) {
  return frame(ethernet(ipv4(tcp(payload, {
    srcPort: options.srcPort ?? 50000, dstPort: options.dstPort ?? 443,
    seq: options.seq ?? 1, flags: options.flags ?? 0x18
  }), { src: options.src ?? '10.0.0.7', dst: options.dst ?? '203.0.113.9', protocol: 6 })), options.timestamp ?? 1_000_000);
}
function run(packets, config = {}) {
  const path = join(ROOT, `case-${++sequence}.pcap`);
  writePcap(path, packets);
  return analyze(path, { ...BASE, ...config });
}

test('1. key log parser indexes every secret type and reports malformed lines', () => {
  const random = 'aa'.repeat(32), secret = 'bb'.repeat(32), master = 'cc'.repeat(48);
  const lines = [
    '# generated by NSS',
    `CLIENT_RANDOM ${random.toUpperCase()} ${master.toUpperCase()}`,
    `CLIENT_EARLY_TRAFFIC_SECRET ${random} ${secret}`,
    `CLIENT_HANDSHAKE_TRAFFIC_SECRET ${random} ${secret}`,
    `SERVER_HANDSHAKE_TRAFFIC_SECRET ${random} ${secret}`,
    `CLIENT_APPLICATION_TRAFFIC_SECRET ${random} ${secret}`,
    `SERVER_APPLICATION_TRAFFIC_SECRET ${random} ${secret}`,
    `EXPORTER_SECRET ${random} ${secret}`,
    'GARBAGE line',
    `CLIENT_RANDOM ${random} cc`
  ].join('\n');
  const parsed = parseKeyLog(lines);
  const entry = parsed.secrets.get(random);
  assert.equal(entry.CLIENT_RANDOM, master);
  assert.equal(entry.SERVER_APPLICATION_TRAFFIC_SECRET, secret);
  assert.equal(parsed.errors.length, 2);
  const summary = keyLogSummary(parsed);
  assert.equal(summary.entries, 1);
  assert.equal(summary.tls13ApplicationSecrets, 1);
  assert.doesNotMatch(JSON.stringify(summary), /bb{16}/);
});

test('2. a missing key log is an explicit unavailable result', () => {
  const result = readKeyLog(join(ROOT, 'does-not-exist.txt'));
  assert.equal(result.available, false);
  assert.equal(result.secrets.size, 0);
  assert.match(result.errors[0].reason, /unavailable/);
  assert.deepEqual(readKeyLog(null), { secrets: new Map(), errors: [], available: false });
});

test('3. TLS 1.3 application records decrypt across multiple sequence numbers', () => {
  const secret = createHash('sha256').update('multi-record').digest('hex');
  const first = Buffer.from('GET /one HTTP/1.1\r\nHost: tls.example\r\n\r\n');
  const second = Buffer.from('GET /two HTTP/1.1\r\nHost: tls.example\r\n\r\n');
  const stream = Buffer.concat([tls13Record(secret, first, 0), tls13Record(secret, second, 1)]);
  const result = decryptTls13(stream, secret);
  assert.equal(result.status, 'Decrypted');
  assert.equal(result.records, 2);
  assert.equal(result.plaintext.toString(), `${first.toString()}${second.toString()}`);
});

test('4. wrong TLS 1.3 secret yields no plaintext', () => {
  const secret = createHash('sha256').update('right').digest('hex');
  const wrong = createHash('sha256').update('wrong').digest('hex');
  const record = tls13Record(secret, Buffer.from('GET /secret HTTP/1.1\r\n\r\n'));
  const result = decryptTls13(record, wrong);
  assert.notEqual(result.status, 'Decrypted');
  assert.equal(result.plaintext.length, 0);
});

test('5. truncated TLS 1.3 record is partial without plaintext', () => {
  const secret = createHash('sha256').update('truncate').digest('hex');
  const record = tls13Record(secret, Buffer.from('GET / HTTP/1.1\r\n\r\n'));
  const result = decryptTls13(record.subarray(0, record.length - 5), secret);
  assert.equal(result.status, 'Partial');
  assert.equal(result.plaintext.length, 0);
});

test('6. TLS 1.3 KeyUpdate rotates the traffic secret', () => {
  const secret = createHash('sha256').update('rotate').digest('hex');
  const updated = expand(secret, 'traffic upd', 32).toString('hex');
  const stream = Buffer.concat([
    tls13Record(secret, Buffer.alloc(0), 0, 24),
    tls13Record(updated, Buffer.from('GET /after-update HTTP/1.1\r\n\r\n'), 0)
  ]);
  const result = decryptTls13(stream, secret);
  assert.equal(result.status, 'Decrypted');
  assert.match(result.plaintext.toString(), /\/after-update/);
});

test('7. TLS 1.3 alert inner type is reported without plaintext', () => {
  const secret = createHash('sha256').update('alert').digest('hex');
  const result = decryptTls13(tls13Record(secret, Buffer.alloc(0), 0, 21), secret);
  assert.equal(result.reason, 'TLS alert record');
  assert.equal(result.plaintext.length, 0);
});

test('8. TLS 1.2 AES-GCM records decrypt with sequence-aware nonces', () => {
  const master = createHash('sha256').update('tls12-gcm').digest('hex');
  const clientRandom = '11'.repeat(32), serverRandom = '22'.repeat(32);
  const values = { master, masterSecret: master, clientRandom, serverRandom, cipherSuite: 0xc02f, direction: 'client' };
  const one = Buffer.from('GET /a HTTP/1.1\r\n\r\n');
  const two = Buffer.from('GET /b HTTP/1.1\r\n\r\n');
  const stream = Buffer.concat([tls12GcmRecord(values, one, 0), tls12GcmRecord(values, two, 1)]);
  const result = decryptTls12(stream, values);
  assert.equal(result.status, 'Decrypted');
  assert.equal(result.plaintext.toString(), `${one.toString()}${two.toString()}`);
});

test('9. TLS 1.2 AES-CBC SHA256 and SHA1 suites decrypt correctly', () => {
  const master = createHash('sha256').update('tls12-cbc').digest('hex');
  const clientRandom = '33'.repeat(32), serverRandom = '44'.repeat(32);
  const plaintext = Buffer.from('GET /cbc HTTP/1.1\r\nHost: cbc.example\r\n\r\n');
  for (const [suite, macLength] of [[0xc027, 32], [0xc013, 20]]) {
    const values = { master, masterSecret: master, clientRandom, serverRandom, cipherSuite: suite, direction: 'client', macLength };
    const result = decryptTls12(tls12CbcRecord(values, plaintext), values);
    assert.equal(result.status, 'Decrypted', `suite ${suite.toString(16)}`);
    assert.equal(result.plaintext.toString(), plaintext.toString());
  }
});

test('10. unsupported TLS 1.2 cipher stays explicit and wrong master yields no data', () => {
  const master = createHash('sha256').update('unsupported').digest('hex');
  const base = { master, masterSecret: master, clientRandom: '55'.repeat(32), serverRandom: '66'.repeat(32), direction: 'client' };
  const record = tls12GcmRecord({ ...base, cipherSuite: 0xc02f }, Buffer.from('GET / HTTP/1.1\r\n\r\n'));
  const unsupported = decryptTls12(record, { ...base, cipherSuite: 0x0000 });
  assert.equal(unsupported.status, 'Unsupported');
  const wrong = decryptTls12(record, { ...base, cipherSuite: 0xc02f, masterSecret: '00'.repeat(48) });
  assert.notEqual(wrong.status, 'Decrypted');
  assert.equal(wrong.plaintext.length, 0);
});

test('11. ServerHello extraction handles a session id', () => {
  const sessionId = Buffer.from('ab'.repeat(32), 'hex');
  const hello = serverHello('77'.repeat(32), 0xc02f, sessionId);
  const parsed = extractServerHello(hello);
  assert.equal(parsed.cipherSuite, 0xc02f);
  assert.equal(parsed.serverRandom, '77'.repeat(32));
});

test('12. decryptFlow reports unavailable states without inventing plaintext', () => {
  const empty = decryptFlow({ clientBytes: Buffer.alloc(0), secrets: new Map() });
  assert.equal(empty.status, 'Unavailable');
  const onlyHandshake = decryptFlow({
    clientBytes: Buffer.alloc(0), serverBytes: Buffer.alloc(0),
    secrets: new Map([['aa'.repeat(32), { CLIENT_RANDOM: 'bb'.repeat(32) }]]),
    clientRandom: 'aa'.repeat(32)
  });
  assert.equal(onlyHandshake.status, 'Unavailable');
  assert.match(onlyHandshake.reason, /ServerHello/);
});

test('13. end-to-end TLS 1.3 decryption exposes an HTTP request without leaking the secret', () => {
  const directory = mkdtempSync(join(ROOT, 'pipeline-'));
  const keyLog = join(directory, 'keys.txt');
  const clientRandom = '88'.repeat(32);
  const secret = createHash('sha256').update('pipeline-tls13').digest('hex');
  writeFileSync(keyLog, `CLIENT_APPLICATION_TRAFFIC_SECRET ${clientRandom} ${secret}\n`);
  const hello = tlsRecord(clientHelloHandshake({ sni: 'pipeline.example.test', alpn: ['http/1.1'], random: Buffer.from(clientRandom, 'hex') }), { version: 0x0303 });
  const record = tls13Record(secret, httpRequest('pipeline.example.test', '/private-report'));
  const db = run([
    tcpFrame(Buffer.concat([hello, record]), { dst: '203.0.113.10' })
  ], { keyLogFilePath: keyLog }).db;
  assert.ok(db.http.some(item => item.source === 'tls-decrypted' && item.path === '/private-report'));
  assert.match(db.storyline.narrative.join('\n'), /\/private-report/);
  assert.equal(db.decryption.summary.available, true);
  assert.doesNotMatch(JSON.stringify(exportJson(db)), new RegExp(secret));
});

test('14. end-to-end TLS 1.3 decryption exposes two HTTP/2 requests', () => {
  const directory = mkdtempSync(join(ROOT, 'pipeline-h2-'));
  const keyLog = join(directory, 'keys.txt');
  const clientRandom = '99'.repeat(32);
  const secret = createHash('sha256').update('pipeline-h2').digest('hex');
  writeFileSync(keyLog, `CLIENT_APPLICATION_TRAFFIC_SECRET ${clientRandom} ${secret}\n`);
  const hello = tlsRecord(clientHelloHandshake({ sni: 'h2pipeline.example.test', alpn: ['h2'], random: Buffer.from(clientRandom, 'hex') }), { version: 0x0303 });
  const preface = Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n', 'latin1');
  const first = h2Headers('h2pipeline.example.test', '/video/1');
  const secondBlock = encodeHpack([[':method', 'GET'], [':path', '/video/2'], [':authority', 'h2pipeline.example.test']]);
  const second = Buffer.concat([
    Buffer.from([(secondBlock.length >> 16) & 0xff, (secondBlock.length >> 8) & 0xff, secondBlock.length & 0xff, 1, 5, 0, 0, 0, 3]),
    secondBlock
  ]);
  const db = run([
    tcpFrame(Buffer.concat([hello, tls13Record(secret, Buffer.concat([preface, first.subarray(24), second]))]), { dst: '203.0.113.11' })
  ], { keyLogFilePath: keyLog }).db;
  const decrypted = db.http.filter(item => item.source === 'tls-decrypted');
  assert.ok(decrypted.some(item => item.path === '/video/1'));
  assert.ok(decrypted.some(item => item.path === '/video/2'));
});

test('15. a key log with an unrelated client random leaves traffic encrypted', () => {
  const directory = mkdtempSync(join(ROOT, 'pipeline-wrong-'));
  const keyLog = join(directory, 'keys.txt');
  writeFileSync(keyLog, `CLIENT_APPLICATION_TRAFFIC_SECRET ${'77'.repeat(32)} ${'88'.repeat(32)}\n`);
  const clientRandom = '99'.repeat(32);
  const hello = tlsRecord(clientHelloHandshake({ sni: 'opaque.example.test', alpn: ['http/1.1'], random: Buffer.from(clientRandom, 'hex') }), { version: 0x0303 });
  const db = run([tcpFrame(hello, { dst: '203.0.113.12' })], { keyLogFilePath: keyLog }).db;
  assert.equal(db.http.some(item => item.source === 'tls-decrypted'), false);
  assert.equal(db.decryption.flows[0].status, 'Unavailable');
  assert.equal(db.decryption.summary.available, true);
});

test('17. end-to-end TLS 1.2 GCM decryption recovers an HTTP request', () => {
  const directory = mkdtempSync(join(ROOT, 'pipeline-tls12-'));
  const keyLog = join(directory, 'keys.txt');
  const clientRandom = '66'.repeat(32), serverRandom = '77'.repeat(32);
  // CLIENT_RANDOM carries a 48-byte TLS 1.2 master secret (96 hex characters).
  const master = createHash('sha384').update('pipeline-tls12').digest('hex');
  writeFileSync(keyLog, `CLIENT_RANDOM ${clientRandom} ${master}\n`);
  const hello = tlsRecord(clientHelloHandshake({
    sni: 'tls12.example.test', alpn: ['http/1.1'], random: Buffer.from(clientRandom, 'hex')
  }), { version: 0x0303 });
  const values = {
    master, masterSecret: master, clientRandom, serverRandom,
    cipherSuite: 0xc02f, direction: 'client'
  };
  const request = tls12GcmRecord(values, httpRequest('tls12.example.test', '/tls12-report'));
  const db = run([
    tcpFrame(Buffer.alloc(0), { flags: 0x02, timestamp: 999_000 }),
    frame(ethernet(ipv4(tcp(Buffer.alloc(0), { srcPort: 443, dstPort: 50000, seq: 1, flags: 0x12 }), {
      src: '203.0.113.20', dst: '10.0.0.7', protocol: 6
    })), 999_500),
    tcpFrame(Buffer.concat([hello, request]), { dst: '203.0.113.20', timestamp: 1_000_000 }),
    tcpFrame(serverHello(serverRandom, 0xc02f), {
      src: '203.0.113.20', dst: '10.0.0.7', srcPort: 443, dstPort: 50000, timestamp: 1_001_000
    })
  ], { keyLogFilePath: keyLog }).db;
  assert.ok(db.http.some(item => item.source === 'tls-decrypted' && item.path === '/tls12-report'));
  assert.equal(db.decryption.flows[0].tlsVersion, 'TLS 1.2');
  assert.equal(db.decryption.flows[0].status, 'Decrypted');
  assert.doesNotMatch(JSON.stringify(exportJson(db)), new RegExp(master));
});

test('16. decrypted plaintext is re-parsed by the normal HTTP parser', () => {
  const secret = createHash('sha256').update('parser-reuse').digest('hex');
  const plaintext = httpRequest('reuse.example.test', '/api/data', 'GET');
  const result = decryptTls13(tls13Record(secret, plaintext), secret);
  const observations = extractHttpAll(result.plaintext, { srcIp: '10.0.0.7', srcPort: 50000, dstIp: '203.0.113.13', dstPort: 443 }, { assumeH2: false });
  assert.equal(observations[0].hostValue, 'reuse.example.test');
  assert.equal(observations[0].path, '/api/data');
});
