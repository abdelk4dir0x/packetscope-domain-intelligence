import test from 'node:test';
import assert from 'node:assert/strict';
import { createCipheriv, createHash, hkdfSync } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  writePcap, ethernet, ipv4, ipv6, udp, tcp, dnsQuery, dnsResponse, dnsTxtResponse,
  httpRequest, httpResponse, tlsRecord, clientHelloHandshake, quicInitial, tcpSegments
} from '../src/generator.js';
import { analyze } from '../src/pipeline.js';
import { exportAll, exportJson } from '../src/export.js';
import { canonicalJson } from '../src/models.js';

/**
 * Independent acceptance-style scenarios on freshly generated captures.
 * Every fixture is built here, not copied from the committed scenario catalog,
 * so these tests measure behaviour on new inputs rather than memorised cases.
 */
const ROOT = mkdtempSync(join(tmpdir(), 'ps-realistic-'));
let sequence = 0;
const BASE_CONFIG = { internalCIDR: ['10.0.0.0/8'] };

function run(packets, config = {}) {
  const path = join(ROOT, `case-${++sequence}.pcap`);
  writePcap(path, packets);
  return analyze(path, { ...BASE_CONFIG, ...config });
}
function frame(bytes, timestamp = 1_000_000) { return { bytes, timestamp }; }
function tcpFrame(payload, { src = '10.0.0.7', dst = '203.0.113.7', srcPort = 50000, dstPort = 80, flags = 0x18, seq = 1, timestamp = 1_000_000 } = {}) {
  return frame(ethernet(ipv4(tcp(payload, { srcPort, dstPort, seq, flags }), { src, dst, protocol: 6 })), timestamp);
}
function udpFrame(payload, { src = '10.0.0.7', dst = '8.8.8.8', srcPort = 53000, dstPort = 53, timestamp = 1_000_000 } = {}) {
  return frame(ethernet(ipv4(udp(payload, srcPort, dstPort), { src, dst, protocol: 17 })), timestamp);
}
function dnsPair(name, ip, id, timestamp = 1_000_000) {
  return [
    frame(ethernet(ipv4(udp(dnsQuery(name, 1, id), 53000, 53), { src: '10.0.0.7', dst: '8.8.8.8', protocol: 17 })), timestamp),
    frame(ethernet(ipv4(udp(dnsResponse(name, [{ type: 1, value: ip, ttl: 300 }], { id }), 53, 53000), { src: '8.8.8.8', dst: '10.0.0.7', protocol: 17 })), timestamp + 1000)
  ];
}
function events(db) {
  return db.storyline.hosts.flatMap(host => host.episodes.flatMap(episode => episode.events));
}
function narrative(db) { return db.storyline.narrative.join('\n'); }

test('1. mixed browsing names YouTube and Instagram without destination IPs', () => {
  const packets = [
    ...dnsPair('youtube.com', '203.0.113.20', 0x1001),
    tcpFrame(httpRequest('youtube.com', '/watch?v=abc123'), { dst: '203.0.113.20' }),
    ...dnsPair('instagram.com', '203.0.113.21', 0x1002, 1_010_000),
    tcpFrame(httpRequest('instagram.com', '/'), { dst: '203.0.113.21', srcPort: 50001, timestamp: 1_011_000 })
  ];
  const db = run(packets).db;
  const text = narrative(db);
  assert.match(text, /Opened YouTube \(youtube\.com\)/);
  assert.match(text, /Opened Instagram \(instagram\.com\)/);
  assert.equal(containsIpOutsideSource(text), false);
});

function containsIpOutsideSource(text) {
  return /\b(?:\d{1,3}\.){3}\d{1,3}\b/u.test(text.replace(/10\.0\.0\.\d+/gu, ''));
}

test('2. two source hosts keep separate storylines', () => {
  const packets = [
    ...dnsPair('shared.example.test', '203.0.113.30', 0x1100),
    tcpFrame(httpRequest('shared.example.test', '/a'), { dst: '203.0.113.30' }),
    tcpFrame(httpRequest('shared.example.test', '/b'), { src: '10.0.0.8', dst: '203.0.113.30', srcPort: 50002, timestamp: 1_020_000 })
  ];
  const db = run(packets).db;
  assert.deepEqual(db.storyline.hosts.map(host => host.host).sort(), ['10.0.0.7', '10.0.0.8']);
  for (const host of db.storyline.hosts) {
    assert.ok(host.episodes.every(episode => episode.events.every(event => event.host === host.host)));
  }
});

test('3. HTTP chat message excerpts are opt-in and capped', () => {
  const packets = [
    tcpFrame(httpRequest('chat.example.test', '/index'), { dst: '203.0.113.40' }),
    tcpFrame(httpRequest('chat.example.test', '/msg', 'POST', {
      headers: [['Content-Type', 'text/plain']], contentLength: 2, body: 'hi'
    }), { dst: '203.0.113.40', srcPort: 50003, timestamp: 1_002_000 }),
    tcpFrame(httpRequest('chat.example.test', '/msg', 'POST', {
      headers: [['Content-Type', 'text/plain']], contentLength: 3, body: 'bye'
    }), { dst: '203.0.113.40', srcPort: 50004, timestamp: 1_003_000 })
  ];
  const off = narrative(run(packets).db);
  assert.match(off, /Sent 2 short messages/);
  assert.doesNotMatch(off, /"hi"|"bye"/);
  const on = narrative(run(packets, { storylineMessageExcerpts: true }).db);
  assert.match(on, /Excerpts: "hi"; "bye"/);
  assert.ok(on.split('\n').filter(line => line.includes('Excerpts:')).every(line => line.length < 200));
});

test('4. credential-like excerpt content is redacted even when excerpts are enabled', () => {
  const body = 'password=hunter2&message=hello';
  const packets = [tcpFrame(httpRequest('chat.example.test', '/msg', 'POST', {
    headers: [['Content-Type', 'text/plain']], contentLength: body.length, body
  }), { dst: '203.0.113.41' })];
  const result = run(packets, { storylineMessageExcerpts: true });
  assert.doesNotMatch(JSON.stringify(exportJson(result.db)), /hunter2/);
  assert.doesNotMatch(narrative(result.db), /hunter2/);
});

test('5. NXDOMAIN is narrated as a name-resolution failure', () => {
  const packets = [
    udpFrame(dnsQuery('gone.example.test', 1, 0x2200)),
    udpFrame(dnsResponse('gone.example.test', [], { id: 0x2200, responseCode: 'NXDOMAIN' }), {
      src: '8.8.8.8', dst: '10.0.0.7', srcPort: 53, dstPort: 53000, timestamp: 1_001_000
    })
  ];
  const db = run(packets).db;
  assert.match(narrative(db), /Name resolution for gone\.example\.test returned NXDOMAIN/);
  assert.equal(containsIpOutsideSource(narrative(db)), false);
});

test('6. long encoded TXT subdomains raise a DNS tunnelling indicator', () => {
  const packets = [];
  for (let index = 0; index < 12; index++) {
    const label = index.toString(16).padStart(2, '0').repeat(26);
    const name = `${label}.exfil.example.test`;
    const id = 0x3000 + index;
    packets.push(udpFrame(dnsQuery(name, 16, id), { timestamp: 1_000_000 + index * 1_000_000 }));
    packets.push(udpFrame(dnsTxtResponse(name, ['QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo='], { id }), {
      src: '8.8.8.8', dst: '10.0.0.7', srcPort: 53, dstPort: 53000, timestamp: 1_010_000 + index * 1_000_000
    }));
  }
  const db = run(packets).db;
  assert.ok(db.findings.some(finding => finding.ruleId === 'dns-tunneling-indicator'));
  assert.match(narrative(db), /DNS tunnelling/i);
});

test('7. regular callbacks raise beaconing with a stable interval', () => {
  const packets = [];
  for (let index = 0; index < 12; index++) {
    packets.push(tcpFrame(Buffer.alloc(0), {
      dst: '203.0.113.50', srcPort: 50000 + index, dstPort: 443, flags: 0x02,
      timestamp: 1_000_000 + index * 300_000_000
    }));
  }
  const db = run(packets).db;
  const beacon = db.findings.find(finding => finding.ruleId === 'beaconing-indicator');
  assert.ok(beacon);
  assert.equal(beacon.medianIntervalUs, 300_000_000);
  assert.match(narrative(db), /beacon/i);
});

test('8. port 853 traffic is classified as DoT and linked in the storyline', () => {
  const packets = [0, 1, 2].map(index => tcpFrame(Buffer.alloc(0), {
    dst: '203.0.113.51', srcPort: 51000 + index, dstPort: 853, flags: 0x02,
    timestamp: 1_000_000 + index * 1_000_000
  }));
  const db = run(packets).db;
  const dot = db.findings.filter(finding => finding.ruleId === 'dot-likely');
  assert.equal(dot.length, 1, 'three flows on one destination are grouped');
  assert.equal(dot[0].occurrences, 3);
  assert.match(narrative(db), /DNS over TLS|DoT/i);
});

test('9. traffic to a configured resolver is labelled DoH', () => {
  const packets = [tcpFrame(Buffer.alloc(0), { dst: '1.1.1.1', dstPort: 443, flags: 0x02 })];
  const db = run(packets).db;
  assert.equal(db.findings.filter(finding => finding.ruleId === 'doh-likely').length, 1);
  assert.match(narrative(db), /DNS over HTTPS|DoH/i);
});

test('10. blocklist domains produce a critical finding and a storyline indicator', () => {
  const packets = [
    ...dnsPair('bad.example.test', '203.0.113.60', 0x4001),
    tcpFrame(httpRequest('bad.example.test', '/payload'), { dst: '203.0.113.60', timestamp: 1_011_000 })
  ];
  const db = run(packets, { blocklist: ['bad.example.test'] }).db;
  const finding = db.findings.find(item => item.ruleId === 'blocklist-match');
  assert.ok(finding);
  assert.equal(finding.severity, 'Critical');
  assert.match(narrative(db), /Security indicator \(Critical\)/);
});

test('11. a single ordinary first-seen domain stays Info-level noise', () => {
  const packets = [
    ...dnsPair('photos.example.test', '203.0.113.70', 0x4100),
    tcpFrame(httpRequest('photos.example.test', '/img/1.jpg'), { dst: '203.0.113.70', timestamp: 1_011_000 })
  ];
  const db = run(packets).db;
  assert.equal(db.findings.filter(item => item.ruleId === 'rare-first-seen-domain').length, 1);
  assert.equal(db.findings.filter(item => ['High', 'Medium', 'Critical'].includes(item.severity)).length, 0);
});

test('12. IPv6 destinations are narrated by DNS name, never by literal', () => {
  const name = 'v6.example.test';
  const packets = [
    frame(ethernet(ipv6(udp(dnsQuery(name, 28, 0x4200), 53000, 53), {
      src: '2001:db8::7', dst: '2001:4860:4860::8888', nextHeader: 17
    }), 0x86dd)),
    frame(ethernet(ipv6(udp(dnsResponse(name, [{ type: 28, value: '2001:db8:1::20', ttl: 300 }], { id: 0x4200 }), 53, 53000), {
      src: '2001:4860:4860::8888', dst: '2001:db8::7', nextHeader: 17
    }), 0x86dd), 1_001_000)
  ];
  const db = run(packets).db;
  assert.ok(db.mappings.size >= 1);
  const text = narrative(db);
  assert.match(text, /v6\.example\.test/);
  assert.doesNotMatch(text, /2001:db8:1::20/);
});

test('13. out-of-order TCP segments reassemble into one HTTP host observation', () => {
  const payload = httpRequest('reorder.example.test', '/page');
  const segments = tcpSegments(payload, { seq: 100, srcPort: 52000, dstPort: 80 }, 12, true);
  const packets = [
    tcpFrame(Buffer.alloc(0), { srcPort: 52000, flags: 0x02, timestamp: 1_000_000 }),
    ...segments.map((segment, index) => tcpFrame(segment.payload, {
      srcPort: 52000, seq: segment.seq, timestamp: 1_001_000 + index * 1000
    }))
  ];
  const db = run(packets).db;
  assert.equal(db.http.length, 1);
  assert.equal(db.http[0].hostValue, 'reorder.example.test');
  assert.match(narrative(db), /reorder\.example\.test/);
});

test('14. mDNS service discovery is narrated without resolver addresses', () => {
  const name = 'office-printer.local';
  const packets = [
    frame(ethernet(ipv4(udp(dnsQuery(name, 1, 0x4300), 5353, 5353), {
      src: '10.0.0.7', dst: '224.0.0.251', protocol: 17
    }))),
    frame(ethernet(ipv4(udp(dnsResponse(name, [{ type: 1, value: '10.0.0.60', ttl: 120 }], { id: 0x4300 }), 5353, 5353), {
      src: '224.0.0.251', dst: '10.0.0.7', protocol: 17
    })), 1_001_000)
  ];
  const db = run(packets).db;
  assert.ok(db.dns.some(observation => String(observation.queryName?.canonical ?? observation.queryName).includes('office-printer')));
  assert.match(narrative(db), /office-printer\.local/);
  assert.doesNotMatch(narrative(db), /224\.0\.0\.251/);
});

test('15. QUIC Initial SNI is attributed and HTTP/3 remains explicitly partial', () => {
  const initial = quicInitial({ sni: 'quic.example.test', alpn: ['h3'] });
  const packets = [udpFrame(initial, { dst: '203.0.113.80', srcPort: 53000, dstPort: 443 })];
  const db = run(packets).db;
  assert.ok(db.quic.length > 0);
  assert.match(narrative(db), /quic\.example\.test/);
  assert.ok(db.notes.some(note => /HTTP\/3/.test(note.text)));
});

function hkdfInfo(length, name) {
  const value = Buffer.from(`tls13 ${name}`, 'ascii');
  return Buffer.concat([Buffer.from([(length >> 8) & 0xff, length & 0xff, value.length]), value, Buffer.from([0])]);
}
function tls13Record(secretHex, plaintext) {
  const secret = Buffer.from(secretHex, 'hex');
  const key = Buffer.from(hkdfSync('sha256', secret, Buffer.alloc(0), hkdfInfo(16, 'key'), 16));
  const iv = Buffer.from(hkdfSync('sha256', secret, Buffer.alloc(0), hkdfInfo(12, 'iv'), 12));
  const inner = Buffer.concat([plaintext, Buffer.from([23]), Buffer.alloc(3)]);
  const header = Buffer.from([0x17, 0x03, 0x03, (inner.length + 16) >> 8, (inner.length + 16) & 0xff]);
  const cipher = createCipheriv('aes-128-gcm', key, iv);
  cipher.setAAD(header);
  const encrypted = Buffer.concat([cipher.update(inner), cipher.final()]);
  return Buffer.concat([header, encrypted, cipher.getAuthTag()]);
}

test('16. key-log decryption recovers HTTP/2-over-TLS paths and authority', () => {
  const directory = mkdtempSync(join(ROOT, 'keys-'));
  const keyLog = join(directory, 'tls13.txt');
  const clientRandom = 'ab'.repeat(32);
  const secret = createHash('sha256').update('new-h2-key').digest('hex');
  writeFileSync(keyLog, `CLIENT_APPLICATION_TRAFFIC_SECRET ${clientRandom} ${secret}\n`);
  const hello = tlsRecord(clientHelloHandshake({ sni: 'h2.example.test', alpn: ['h2'], random: Buffer.from(clientRandom, 'hex') }), { version: 0x0303 });
  const h2 = http2Frameless('/watch?v=media99', 'h2.example.test');
  const packets = [tcpFrame(Buffer.concat([hello, tls13Record(secret, h2)]), { dst: '203.0.113.90', dstPort: 443 })];
  const db = run(packets, { keyLogFilePath: keyLog }).db;
  assert.ok(db.http.some(item => item.source === 'tls-decrypted' && item.path === '/watch?v=media99'));
  assert.match(narrative(db), /h2\.example\.test/);
  assert.equal(containsIpOutsideSource(narrative(db)), false);
});

function http2Frameless(path, authority) {
  // Reuse the generator's H2 framing but drop the preface because decryption
  // starts at the first frame after the handshake.
  const framed = (awaitImportH2())(authority, path);
  return framed.subarray(24);
}
function awaitImportH2() { return h2HeadersSync; }
import { h2Headers as h2HeadersSync } from '../src/generator.js';

test('17. encrypted traffic without a key log stays explicit and unguessed', () => {
  const clientRandom = 'cd'.repeat(32);
  const hello = tlsRecord(clientHelloHandshake({ sni: 'opaque.example.test', alpn: ['h2'], random: Buffer.from(clientRandom, 'hex') }), { version: 0x0303 });
  const packets = [tcpFrame(hello, { dst: '203.0.113.91', dstPort: 443 })];
  const db = run(packets).db;
  assert.equal(db.decryption.summary.available, false);
  assert.ok(db.notes.some(note => /authority not available/.test(note.text)));
  assert.doesNotMatch(narrative(db), /HTTP\/2 authority/);
  assert.match(narrative(db), /opaque\.example\.test/);
});

test('18. complete HTTP download yields a SHA-256 artifact', () => {
  const body = Buffer.from('integrity-check-payload');
  const packets = [
    tcpFrame(httpRequest('dl.example.test', '/firmware.bin'), { dst: '203.0.113.100' }),
    tcpFrame(httpResponse('dl.example.test', 200, {
      headers: [['Content-Type', 'application/octet-stream']], contentLength: body.length, body
    }), { src: '203.0.113.100', dst: '10.0.0.7', srcPort: 80, dstPort: 50000, timestamp: 1_002_000 }),
    tcpFrame(Buffer.alloc(0), { src: '203.0.113.100', dst: '10.0.0.7', srcPort: 80, dstPort: 50000, flags: 0x11, seq: 1 + body.length, timestamp: 1_003_000 })
  ];
  const db = run(packets).db;
  const file = db.files.find(item => item.source === 'http-download');
  assert.ok(file);
  assert.equal(file.sha256, createHash('sha256').update(body).digest('hex'));
  assert.equal(file.hashStatus, 'Complete');
  assert.match(narrative(db), /firmware\.bin/);
});

test('19. an incomplete file stream has no hash and is labelled', () => {
  const body = Buffer.from('partial-payload');
  const packets = [tcpFrame(httpResponse('partial.example.test', 200, {
    headers: [['Content-Type', 'application/zip']], body
  }), { src: '203.0.113.101', dst: '10.0.0.7', srcPort: 80, dstPort: 50010 })];
  const db = run(packets).db;
  const file = db.files.find(item => item.source === 'http-download');
  assert.ok(file);
  assert.equal(file.sha256, null);
  assert.match(file.hashStatus, /Incomplete|Truncated/);
  assert.match(narrative(db), /hash unavailable/);
});

test('20. FTP credentials are absent from a fresh capture and its export', () => {
  const control = Buffer.from('USER newuser\r\nPASS s3cr3t-pass\r\nRETR invoice.pdf\r\n');
  const packets = [
    tcpFrame(control, { dst: '203.0.113.110', dstPort: 21 })
  ];
  const db = run(packets).db;
  assert.ok(db.protocolEvents.some(item => item.command === 'RETR' && item.fileName === 'invoice.pdf'));
  assert.doesNotMatch(JSON.stringify(exportJson(db)), /s3cr3t-pass|newuser/);
});

test('21. SMTP metadata keeps attachment names but not addresses or subjects', () => {
  const smtp = [
    'EHLO client.test', 'MAIL FROM:<sender@example.test>', 'RCPT TO:<recipient@example.test>',
    'DATA', 'Subject: Board minutes', 'Content-Disposition: attachment; filename="minutes.pdf"', '.'
  ].join('\r\n');
  const db = run([tcpFrame(Buffer.from(smtp), { dst: '203.0.113.111', dstPort: 25 })]).db;
  const serialized = JSON.stringify(exportJson(db));
  assert.doesNotMatch(serialized, /sender@example\.test|recipient@example\.test|Board minutes/);
  assert.match(narrative(db), /minutes\.pdf|email/i);
});

test('22. IRC chat counts are retained but nicknames and bodies are not', () => {
  const irc = ':newbot!u@h JOIN #ops\r\nPRIVMSG #ops :hello team\r\nPRIVMSG #ops :standby\r\n';
  const db = run([tcpFrame(Buffer.from(irc), { dst: '203.0.113.112', dstPort: 6667 })]).db;
  assert.ok(events(db).some(event => event.type === 'chat-activity' && event.detail.messageCount === 2));
  assert.doesNotMatch(JSON.stringify(exportJson(db)), /newbot!u@h|hello team|standby/);
});

test('23. analysis is deterministic on a capture containing every feature', () => {
  const body = Buffer.from('deterministic-body');
  const packets = [
    ...dnsPair('mix.example.test', '203.0.113.120', 0x5000),
    tcpFrame(httpRequest('mix.example.test', '/msg', 'POST', {
      headers: [['Content-Type', 'text/plain']], contentLength: body.length, body
    }), { dst: '203.0.113.120', timestamp: 1_002_000 }),
    tcpFrame(Buffer.from('USER u\r\nPASS p\r\nRETR file.bin\r\n'), { dst: '203.0.113.121', dstPort: 21, timestamp: 1_003_000 })
  ];
  const first = run(packets).db;
  const second = run(packets).db;
  assert.equal(first.canonicalExport(), second.canonicalExport());
  assert.equal(canonicalJson(first.storyline), canonicalJson(second.storyline));
});

test('24. malformed frames produce structured errors without stopping analysis', () => {
  const malformed = Buffer.from([0xff, 0xff, 0xff, 0xff, 0x00, 0x01]);
  const packets = [frame(malformed), ...dnsPair('resilient.example.test', '203.0.113.130', 0x5100)];
  const db = run(packets).db;
  assert.ok(db.errors.length > 0);
  assert.ok(db.errors.every(error => typeof error.code === 'string'));
  assert.match(narrative(db), /resilient\.example\.test/);
});

test('25. settings affect only future analyses on the same capture', () => {
  const packets = [
    ...dnsPair('policy.example.test', '203.0.113.140', 0x5200),
    tcpFrame(httpRequest('policy.example.test', '/'), { dst: '203.0.113.140', timestamp: 1_002_000 })
  ];
  const withBlocklist = run(packets, { blocklist: ['policy.example.test'] }).db;
  const without = run(packets).db;
  assert.ok(withBlocklist.findings.some(finding => finding.ruleId === 'blocklist-match'));
  assert.equal(without.findings.some(finding => finding.ruleId === 'blocklist-match'), false);
  assert.equal(without.findings.some(finding => finding.ruleId === 'rare-first-seen-domain'), true);
});

test('26. all export formats include storyline data and exclude secrets', () => {
  const body = 'password=export-secret&msg=visible';
  const packets = [tcpFrame(httpRequest('export.example.test', '/msg', 'POST', {
    headers: [['Content-Type', 'text/plain']], contentLength: body.length, body
  }), { dst: '203.0.113.150' })];
  const db = run(packets, { storylineMessageExcerpts: true }).db;
  const directory = mkdtempSync(join(ROOT, 'export-'));
  const outputs = exportAll(db, directory);
  assert.match(JSON.stringify(outputs.json.storyline), /export\.example\.test/);
  assert.match(outputs.html, /Activity storyline/);
  assert.match(outputs.pdf.toString('latin1'), /Activity storyline/);
  for (const output of [JSON.stringify(outputs.json), outputs.html, outputs.csv, outputs.pdf.toString('latin1')]) {
    assert.doesNotMatch(output, /export-secret/);
  }
  assert.ok(outputs.csv.length > 0);
});
