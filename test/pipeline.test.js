import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { writePcap, ethernet, ipv4, udp, tcp, dnsQuery, dnsResponse, httpRequest } from '../src/generator.js';
import { analyze } from '../src/pipeline.js';

test('full pipeline is deterministic for five synthetic capture inputs', () => {
  const directory = mkdtempSync(join(tmpdir(), 'ps-'));
  for (let i = 0; i < 5; i++) {
    const path = join(directory, `${i}.pcap`);
    writePcap(path, [
      ethernet(ipv4(udp(dnsQuery(`x${i}.example.com`), 1, 53))),
      ethernet(ipv4(udp(dnsResponse(`x${i}.example.com`, [{ type: 1, value: '1.2.3.4', ttl: 30 }]), 53, 1)))
    ]);
    assert.equal(analyze(path).db.canonicalExport(), analyze(path).db.canonicalExport());
  }
});

test('pipeline supplies reassembled out-of-order TCP data to HTTP extraction', () => {
  const directory = mkdtempSync(join(tmpdir(), 'ps-'));
  const path = join(directory, 'segments.pcap');
  const payload = httpRequest('split.example', '/x');
  const cut = 15;
  writePcap(path, [
    { bytes: ethernet(ipv4(tcp(payload.subarray(cut), { seq: 100 + cut, dstPort: 80 }), { protocol: 6 })) },
    { bytes: ethernet(ipv4(tcp(payload.subarray(0, cut), { seq: 100, dstPort: 80, flags: 0x19 }), { protocol: 6 })) }
  ]);
  const result = analyze(path);
  assert.equal(result.db.http.length, 1);
  assert.equal(result.db.http[0].hostValue, 'split.example');
});

test('pipeline produces per-flow attribution and packet enrichment', () => {
  const directory = mkdtempSync(join(tmpdir(), 'ps-'));
  const path = join(directory, 'flow.pcap');
  writePcap(path, [
    ethernet(ipv4(udp(dnsQuery('flow.example'), 40000, 53), { src: '10.0.0.5', dst: '8.8.8.8' })),
    ethernet(ipv4(udp(dnsResponse('flow.example', [{ type: 1, value: '93.184.216.34', ttl: 300 }]), 53, 40000), { src: '8.8.8.8', dst: '10.0.0.5' })),
    ethernet(ipv4(tcp(Buffer.alloc(0), { srcPort: 40001, dstPort: 443, flags: 0x02 }), { src: '10.0.0.5', dst: '93.184.216.34', protocol: 6 })),
    ethernet(ipv4(tcp(Buffer.from('hello'), { srcPort: 40001, dstPort: 443 }), { src: '10.0.0.5', dst: '93.184.216.34', protocol: 6 }))
  ]);
  const result = analyze(path, { internalCIDR: ['10.0.0.0/8'] });
  assert.ok(result.db.mappings.size >= 1);
  assert.ok(result.db.flowAttributions.some(item => item.domain?.canonical === 'flow.example'));
  const row = result.db.packetRows.find(item => item.dstPort === 443);
  assert.equal(row.dstHostname, 'flow.example');
});
