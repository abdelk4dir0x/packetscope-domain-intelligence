import { performance } from 'node:perf_hooks';
import { DomainDB } from '../src/db.js';
import { analyzeBytes } from '../src/pipeline.js';
import { packetExplorer } from '../src/ui.js';
import { dnsQuery, dnsResponse, ethernet, ipv4, udp, writePcapBytes } from '../src/generator.js';

/* Domain_DB search at 100,000 records. */
const db = new DomainDB([]), n = 100000;
const buildStart = performance.now();
for (let i = 0; i < n; i++) {
  const r = {
    id: `m${i}`,
    domain: { canonical: `host${i}.example.com`, original: `host${i}.example.com` },
    ipAddress: `10.${(i >>> 16) & 255}.${(i >>> 8) & 255}.${i & 255}`,
    evidenceSourceType: 'DNS_A', firstSeen: i, lastSeen: i, evidenceRefs: []
  };
  db.insertMapping(r);
}
const build = performance.now() - buildStart;
const queries = Array.from({ length: 100 }, (_, i) => `host${i * 997}`);
const times = queries.map(q => { const x = performance.now(); db.searchDomains(q); return performance.now() - x; });

/* Packet Explorer pagination at 1,000,000 rows. */
const packets = Array.from({ length: 1_000_000 }, (_, i) => ({ packetNumber: i, protocol: 'TCP' }));
const paginationStart = performance.now();
packetExplorer(packets, { page: 2000 });
const page = performance.now() - paginationStart;

/* Full-pipeline throughput on a deterministic 100,000-packet synthetic capture. */
const capturePackets = [];
const exchanges = 50000;
for (let i = 0; i < exchanges; i++) {
  const name = `host${i}.example.test`;
  const id = (i * 31) & 0xffff;
  const timestamp = 1_700_000_000_000_000 + i * 1000;
  const address = `10.${(i >>> 16) & 255}.${(i >>> 8) & 255}.${i & 255}`;
  const query = dnsQuery(name, 1, id);
  const response = dnsResponse(name, [{ type: 1, value: address, ttl: 300 }], { id });
  capturePackets.push({
    bytes: ethernet(ipv4(udp(query, 40000 + (i % 1000), 53), { src: '10.0.0.5', dst: '192.0.2.53', id: i & 0xffff })),
    timestamp
  });
  capturePackets.push({
    bytes: ethernet(ipv4(udp(response, 53, 40000 + (i % 1000)), { src: '192.0.2.53', dst: '10.0.0.5', id: i & 0xffff })),
    timestamp: timestamp + 500
  });
}
const captureBytes = writePcapBytes(capturePackets);
const analyseStart = performance.now();
const result = analyzeBytes(captureBytes);
const analyseMs = performance.now() - analyseStart;
const captureMb = captureBytes.length / (1024 * 1024);

console.log(JSON.stringify({
  records: n,
  buildMs: build,
  searchMaxMs: Math.max(...times),
  paginationMillionMs: page,
  capture: {
    packets: capturePackets.length,
    bytes: captureBytes.length,
    megabytes: Number(captureMb.toFixed(3)),
    analyzeMs: analyseMs,
    packetsPerSecond: Math.round(capturePackets.length / (analyseMs / 1000)),
    megabytesPerSecond: Number((captureMb / (analyseMs / 1000)).toFixed(3)),
    projectedSecondsPerGb: Number(((analyseMs / 1000) / (captureBytes.length / 1024 ** 3)).toFixed(2)),
    mappings: result.db.mappings.size,
    findings: result.findings.length,
    errors: result.errors.length
  }
}, null, 2));
