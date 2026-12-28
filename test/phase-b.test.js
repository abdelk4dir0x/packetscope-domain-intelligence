import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseFtp } from '../src/ftp.js';
import { parseSmtp, summarizeSmtp } from '../src/smtp.js';
import { parseIrc, summarizeIrc } from '../src/irc.js';
import { FileHasher } from '../src/files.js';
import { analyze } from '../src/pipeline.js';
import { defaultSettings, validateSettings, configFromSettings } from '../src/ui-server/settings.js';
import { writePcap, ethernet, ipv4, udp, tcp, dnsQuery, dnsResponse } from '../src/generator.js';

const meta = { srcIp: '10.0.0.5', dstIp: '203.0.113.5', srcPort: 50000, dstPort: 21,
  packetNumber: 1, timestamp: 1_000_000, connectionInstance: 0,
  evidence: [{ packetNumber: 1, byteOffset: 0, captureTimestamp: 1_000_000 }] };

test('FTP parser records command names and filenames but never credentials', () => {
  const observations = parseFtp(Buffer.from('USER alice\r\nPASS hunter2\r\nCWD /pub\r\nRETR report.pdf\r\n226 Transfer complete\r\n'), meta);
  const text = JSON.stringify(observations);
  assert.doesNotMatch(text, /alice|hunter2|Transfer complete/);
  assert.ok(observations.some(item => item.command === 'USER' && item.credentialCommand && item.argument === null));
  assert.ok(observations.some(item => item.command === 'PASS' && item.credentialCommand));
  assert.ok(observations.some(item => item.command === 'RETR' && item.fileName === 'report.pdf'));
  assert.ok(observations.some(item => item.replyCode === 226));
});

test('SMTP parser records metadata without addresses, AUTH secrets or subjects', () => {
  const observations = parseSmtp(Buffer.from([
    'EHLO client', 'AUTH PLAIN dXNlcjpwYXNz', 'MAIL FROM:<alice@example.test>',
    'RCPT TO:<bob@example.test>', 'DATA', 'Subject: Quarterly report',
    'Content-Disposition: attachment; filename="report.pdf"', '.', '250 OK'
  ].join('\r\n')), { ...meta, dstPort: 25 });
  const text = JSON.stringify(observations);
  assert.doesNotMatch(text, /dXNlcjpwYXNz|alice@example\.test|bob@example\.test|Quarterly report/);
  const summary = summarizeSmtp(observations, 'flow-1');
  assert.equal(summary.authAttempted, true);
  assert.equal(summary.messageCount, 1);
  assert.deepEqual(summary.fromDomains, ['example.test']);
  assert.deepEqual(summary.attachmentFileNames, ['report.pdf']);
  assert.equal(summary.hasSubject, true);
});

test('IRC parser keeps chat counts and channels, with opt-in redacted excerpts', () => {
  const bytes = Buffer.from(':nick!u@h JOIN #ops\r\nPRIVMSG #ops :hi\r\nPRIVMSG #ops :bye\r\nPRIVMSG #ops :password=secret\r\n');
  const off = summarizeIrc(parseIrc(bytes, { ...meta, dstPort: 6667 }), 'flow-1');
  const on = summarizeIrc(parseIrc(bytes, { ...meta, dstPort: 6667 }, { excerptChars: 80 }), 'flow-1');
  assert.equal(off.messageCount, 3);
  assert.deepEqual(off.channels, ['#ops']);
  assert.deepEqual(off.excerpts, []);
  assert.deepEqual(on.excerpts, ['hi', 'bye']);
  assert.doesNotMatch(JSON.stringify(on), /password=secret|nick!u@h/);
});

test('file hasher hashes complete payloads and withholds hashes for truncated streams', () => {
  const hasher = new FileHasher({ maxFileHashBytes: 4 });
  const metaRef = { ...meta, evidence: meta.evidence };
  hasher.add('small', Buffer.from('abc'), metaRef, { complete: true, source: 'ftp-data' });
  hasher.add('big', Buffer.from('abcdef'), metaRef, { complete: true, source: 'ftp-data' });
  const files = hasher.finalize();
  const expected = createHash('sha256').update('abc').digest('hex');
  assert.equal(files.find(item => item.streamKey === 'small').sha256, expected);
  assert.equal(files.find(item => item.streamKey === 'big').sha256, null);
  assert.equal(files.find(item => item.streamKey === 'big').hashStatus, 'Truncated');
});

test('hash blocklist settings validate 64-character digests only', () => {
  const digest = createHash('sha256').update('x').digest('hex');
  const settings = validateSettings({ fileHashBlocklist: [digest] }, defaultSettings());
  assert.equal(configFromSettings(settings).fileHashBlocklist[0], digest);
  assert.throws(() => validateSettings({ fileHashBlocklist: ['not-a-hash'] }, defaultSettings()), /64-character SHA-256/);
});

function ftpCapture() {
  const directory = mkdtempSync(join(tmpdir(), 'ps-ftp-'));
  const path = join(directory, 'ftp.pcap');
  const control = Buffer.from('USER alice\r\nPASS hunter2\r\nRETR report.pdf\r\n');
  const payload = Buffer.from('hello world');
  writePcap(path, [
    ethernet(ipv4(udp(dnsQuery('files.example.test'), 40000, 53), { src: '10.0.0.5', dst: '8.8.8.8' })),
    ethernet(ipv4(udp(dnsResponse('files.example.test', [{ type: 1, value: '203.0.113.5', ttl: 300 }]), 53, 40000), { src: '8.8.8.8', dst: '10.0.0.5' })),
    ethernet(ipv4(tcp(control, { srcPort: 50000, dstPort: 21, flags: 0x18 }), { src: '10.0.0.5', dst: '203.0.113.5', protocol: 6 })),
    ethernet(ipv4(tcp(payload, { srcPort: 20, dstPort: 50001, flags: 0x18 }), { src: '203.0.113.5', dst: '10.0.0.5', protocol: 6 })),
    ethernet(ipv4(tcp(Buffer.alloc(0), { srcPort: 20, dstPort: 50001, flags: 0x11 }), { src: '203.0.113.5', dst: '10.0.0.5', protocol: 6 }))
  ]);
  return path;
}

test('pipeline creates FTP metadata, file hashes, findings and storyline events', () => {
  const path = ftpCapture();
  const digest = createHash('sha256').update('hello world').digest('hex');
  const result = analyze(path, {
    internalCIDR: ['10.0.0.0/8'], fileHashBlocklist: [digest]
  });
  const serialized = JSON.stringify({ db: result.db, story: result.db.storyline });
  assert.doesNotMatch(serialized.replace(digest, ''), /hunter2|alice/);
  const ftp = result.db.protocolEvents.filter(item => item.protocol === 'FTP');
  assert.ok(ftp.some(item => item.command === 'RETR' && item.fileName === 'report.pdf'));
  assert.ok(ftp.some(item => item.command === 'PASS' && item.argument === null));
  const artifact = result.db.files.find(item => item.source === 'ftp-data');
  assert.ok(artifact);
  assert.equal(artifact.sha256, digest);
  assert.ok(result.db.findings.some(item => item.ruleId === 'known-bad-file-hash'));
  const narrative = result.db.storyline.narrative.join('\n');
  assert.match(narrative, /report\.pdf/);
  assert.match(narrative, /files\.example\.test/);
  assert.doesNotMatch(narrative.replace(/10\.0\.0\.5/g, ''), /203\.0\.113\.5/);
  assert.ok(result.db.storyline.hosts.flatMap(host => host.episodes.flatMap(episode => episode.events))
    .some(event => event.type === 'file-transfer' && event.detail.fileName === 'report.pdf'));
});
