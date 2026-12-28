import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import {
  writePcap, ethernet, ipv4, udp, tcp, dnsQuery, dnsResponse, httpRequest
} from '../src/generator.js';
import { analyze } from '../src/pipeline.js';
import { exportJson, exportSummaryJson } from '../src/export.js';

const ROOT = mkdtempSync(join(tmpdir(), 'ps-summary-'));
let sequence = 0;
const BASE = { internalCIDR: ['10.0.0.0/8'] };
function run(packets, config = {}) {
  const path = join(ROOT, `case-${++sequence}.pcap`);
  writePcap(path, packets);
  return analyze(path, { ...BASE, ...config });
}
function frame(bytes, timestamp = 1_000_000) { return { bytes, timestamp }; }
function tcpFrame(payload, options = {}) {
  return frame(ethernet(ipv4(tcp(payload, {
    srcPort: options.srcPort ?? 50000, dstPort: options.dstPort ?? 443,
    seq: options.seq ?? 1, flags: options.flags ?? 0x02
  }), { src: options.src ?? '10.0.0.7', dst: options.dst ?? '203.0.113.7', protocol: 6 })), options.timestamp ?? 1_000_000);
}
function udpFrame(payload, options = {}) {
  return frame(ethernet(ipv4(udp(payload, options.srcPort ?? 53000, options.dstPort ?? 53), {
    src: options.src ?? '10.0.0.7', dst: options.dst ?? '8.8.8.8', protocol: 17
  })), options.timestamp ?? 1_000_000);
}
function unresolvedFlows(count, { host = '10.0.0.7', dst = '203.0.113.7', start = 1_000_000 } = {}) {
  const packets = [];
  for (let index = 0; index < count; index++) {
    packets.push(tcpFrame(Buffer.alloc(0), {
      src: host, dst, srcPort: 50000 + index, dstPort: 443 + (index % 3),
      timestamp: start + index * 1000
    }));
  }
  return packets;
}
function noDns(db) { return db.findings.filter(finding => finding.ruleId === 'no-preceding-dns'); }

test('1. repeated no-DNS flows to one destination become one grouped lead', () => {
  const db = run(unresolvedFlows(12)).db;
  const grouped = noDns(db);
  assert.equal(grouped.length, 1);
  assert.equal(grouped[0].occurrences, 12);
  assert.equal(grouped[0].times.length, 12);
  assert.deepEqual(grouped[0].affectedHosts, ['10.0.0.7']);
  assert.deepEqual(grouped[0].affectedIps, ['203.0.113.7']);
  assert.match(grouped[0].description, /12 connections/);
});

test('2. one host with many destinations is a single grouped lead', () => {
  const packets = [
    ...unresolvedFlows(4, { dst: '203.0.113.7' }),
    ...unresolvedFlows(4, { dst: '203.0.113.8' })
  ];
  const grouped = noDns(run(packets).db);
  assert.equal(grouped.length, 1);
  assert.equal(grouped[0].occurrences, 8);
  assert.deepEqual(grouped[0].affectedIps, ['203.0.113.7', '203.0.113.8']);
  assert.match(grouped[0].description, /2 distinct destination addresses/);
});

test('3. distinct source hosts keep distinct grouped leads', () => {
  const packets = [
    ...unresolvedFlows(4, { host: '10.0.0.7' }),
    ...unresolvedFlows(4, { host: '10.0.0.8' })
  ];
  const grouped = noDns(run(packets).db);
  assert.equal(grouped.length, 2);
  assert.deepEqual(grouped.map(item => item.affectedHosts[0]).sort(), ['10.0.0.7', '10.0.0.8']);
});

test('4. grouped lead retains every flow evidence reference', () => {
  const db = run(unresolvedFlows(6)).db;
  const grouped = noDns(db);
  const packets = new Set(grouped[0].evidenceRefs.map(ref => ref.packetNumber));
  const expected = new Set(db.flows.map(flow => flow.packetNumbers ?? []).flat());
  for (const number of expected) assert.ok(packets.has(number), `evidence for packet ${number} is retained`);
  assert.deepEqual(grouped[0].affectedIps, ['203.0.113.7']);
});

test('5. prior DNS answer suppresses the grouped lead', () => {
  const packets = [
    udpFrame(dnsQuery('resolved.example.test', 1, 0x1111)),
    udpFrame(dnsResponse('resolved.example.test', [{ type: 1, value: '203.0.113.7', ttl: 300 }], { id: 0x1111 }), {
      src: '8.8.8.8', dst: '10.0.0.7', srcPort: 53, dstPort: 53000
    }),
    ...unresolvedFlows(5)
  ];
  assert.equal(noDns(run(packets).db).length, 0);
});

test('6. resolver, internal and multicast traffic stay exempt after grouping', () => {
  const packets = [
    tcpFrame(Buffer.alloc(0), { dst: '8.8.8.8', dstPort: 53 }),
    tcpFrame(Buffer.alloc(0), { dst: '10.0.0.20', dstPort: 80 }),
    tcpFrame(Buffer.alloc(0), { dst: '239.255.255.250', dstPort: 1900 })
  ];
  assert.equal(noDns(run(packets).db).length, 0);
});

test('7. sparse single flow keeps the historical timestamp and host shape', () => {
  const db = run([tcpFrame(Buffer.alloc(0), { dst: '203.0.113.7' })]).db;
  const grouped = noDns(db);
  assert.equal(grouped.length, 1);
  assert.equal(grouped[0].timestamp, 1_000_000);
  assert.deepEqual(grouped[0].affectedHosts, ['10.0.0.7']);
});

test('8. summary export is deterministic across identical analyses', () => {
  const packets = [
    ...unresolvedFlows(3),
    tcpFrame(httpRequest('chat.example.test', '/msg', 'POST', {
      headers: [['Content-Type', 'text/plain']], contentLength: 2, body: 'hi'
    }), { dst: '203.0.113.20', dstPort: 80 })
  ];
  const path = join(ROOT, 'determinism.pcap');
  writePcap(path, packets);
  const first = exportSummaryJson(analyze(path).db);
  const second = exportSummaryJson(analyze(path).db);
  assert.equal(JSON.stringify(first), JSON.stringify(second));
});

test('9. summary contains metrics, severity counts and storyline but no raw evidence', () => {
  const db = run(unresolvedFlows(5)).db;
  const summary = exportSummaryJson(db);
  assert.equal(summary.format, 'packetscope-summary');
  assert.equal(summary.metrics.flows, 5);
  assert.equal(summary.metrics.parseErrors, db.errors.length);
  assert.equal(summary.severityCounts.Info >= 1, true);
  assert.equal(summary.storyline.summary.events > 0, true);
  const text = JSON.stringify(summary);
  assert.doesNotMatch(text, /"evidenceRefs"|"packetRows"|"answerRecords"|"tlsByFlow"/);
  assert.doesNotMatch(text, /"byteOffset"/);
});

test('10. summary findings are capped for previews and sorted by id', () => {
  const packets = [];
  for (let index = 0; index < 12; index++) {
    packets.push(udpFrame(dnsQuery(`${index}.rare.example.test`, 1, 0x2200 + index)));
  }
  const summary = exportSummaryJson(run(packets).db);
  const ids = summary.findings.map(finding => finding.id);
  assert.deepEqual(ids, [...ids].sort());
  for (const finding of summary.findings) assert.ok(finding.domainsPreview.length <= 8);
});

test('11. summary file is written and much smaller than the full export', () => {
  const db = run(unresolvedFlows(30)).db;
  const summaryPath = join(ROOT, 'summary.json');
  const fullPath = join(ROOT, 'full.json');
  exportSummaryJson(db, summaryPath);
  exportJson(db, fullPath);
  assert.ok(readFileSync(summaryPath).length < readFileSync(fullPath).length / 10);
  assert.equal(JSON.parse(readFileSync(summaryPath, 'utf8')).format, 'packetscope-summary');
});

test('12. summary excludes optional message excerpts and secret values', () => {
  const body = 'password=hunter2&msg=visible';
  const db = run([
    tcpFrame(httpRequest('chat.example.test', '/msg', 'POST', {
      headers: [['Content-Type', 'text/plain']], contentLength: body.length, body
    }), { dst: '203.0.113.20', dstPort: 80 })
  ], { storylineMessageExcerpts: true }).db;
  const text = JSON.stringify(exportSummaryJson(db));
  assert.doesNotMatch(text, /hunter2/);
  assert.match(text, /chat\.example\.test/);
});

test('13. summary file artifacts expose hashes but never content', () => {
  const body = Buffer.from('summary-file-body');
  const db = run([
    tcpFrame(httpRequest('dl.example.test', '/f.bin'), { dst: '203.0.113.30', dstPort: 80 }),
    tcpFrame(Buffer.concat([
      Buffer.from('HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 17\r\n\r\n'),
      body
    ]), { src: '203.0.113.30', dst: '10.0.0.7', srcPort: 80, dstPort: 50000, timestamp: 1_002_000 })
  ]).db;
  const text = JSON.stringify(exportSummaryJson(db));
  assert.match(text, /"sha256"/);
  assert.doesNotMatch(text, /summary-file-body/);
});

test('14. empty database still yields a valid deterministic summary', () => {
  const summary = exportSummaryJson({});
  assert.equal(summary.metrics.packets, 0);
  assert.deepEqual(summary.findings, []);
  assert.deepEqual(summary.storyline.hosts, []);
  assert.deepEqual(summary.severityCounts, {});
});

test('15. CLI --summary writes the compact file alongside a normal report', () => {
  const root = dirname(dirname(fileURLToPath(import.meta.url)));
  const bin = join(root, 'bin', 'packetscope.js');
  const fixture = join(root, 'fixtures', 'app-dashboard.pcap');
  const out = join(ROOT, 'cli-report.json');
  const summary = join(ROOT, 'cli-summary.json');
  const result = spawnSync(process.execPath, [bin, 'analyze', fixture, '--out', out, '--summary', summary], {
    cwd: root, encoding: 'utf8', timeout: 120_000
  });
  assert.equal(result.status, 0, result.stderr);
  const value = JSON.parse(readFileSync(summary, 'utf8'));
  assert.equal(value.format, 'packetscope-summary');
  assert.ok(value.metrics.packets > 0);
  // The two runs share a capture, so their summaries must be identical.
  const second = join(ROOT, 'cli-summary-2.json');
  const repeat = spawnSync(process.execPath, [bin, 'analyze', fixture, '--summary', second], {
    cwd: root, encoding: 'utf8', timeout: 120_000
  });
  assert.equal(repeat.status, 0, repeat.stderr);
  assert.equal(readFileSync(summary, 'utf8'), readFileSync(second, 'utf8'));
});
