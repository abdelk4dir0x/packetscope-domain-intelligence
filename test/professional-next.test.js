import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  writePcap, ethernet, ipv4, udp, tcp, dnsQuery, dnsResponse,
  httpRequest, clientHelloHandshake, tlsRecord
} from '../src/generator.js';
import { analyze } from '../src/pipeline.js';
import { correlate } from '../src/correlation.js';

const ROOT = mkdtempSync(join(tmpdir(), 'ps-next-'));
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
    srcPort: options.srcPort ?? 50000, dstPort: options.dstPort ?? 80,
    seq: options.seq ?? 1, flags: options.flags ?? 0x18
  }), { src: options.src ?? '10.0.0.7', dst: options.dst ?? '203.0.113.7', protocol: 6 })), options.timestamp ?? 1_000_000);
}
function udpFrame(payload, options = {}) {
  return frame(ethernet(ipv4(udp(payload, options.srcPort ?? 53000, options.dstPort ?? 53), {
    src: options.src ?? '10.0.0.7', dst: options.dst ?? '8.8.8.8', protocol: 17
  })), options.timestamp ?? 1_000_000);
}
function dnsResolve(packets, name, ip, id, timestamp = 1_000_000) {
  packets.push(udpFrame(dnsQuery(name, 1, id), { timestamp }));
  packets.push(udpFrame(dnsResponse(name, [{ type: 1, value: ip, ttl: 300 }], { id }), {
    src: '8.8.8.8', dst: '10.0.0.7', srcPort: 53, dstPort: 53000, timestamp: timestamp + 1000
  }));
}
function findings(db, ruleId) { return db.findings.filter(item => item.ruleId === ruleId); }

test('1. IP-literal SNI never becomes a domain mapping or finding', () => {
  const hello = tlsRecord(clientHelloHandshake({ sni: '192.0.2.94', alpn: ['http/1.1'] }), { version: 0x0303 });
  const db = run([tcpFrame(hello, { dst: '203.0.113.9', dstPort: 443 })]).db;
  const domains = [...db.mappings.values()].map(mapping => mapping.domain?.canonical);
  assert.equal(domains.includes('192.0.2.94'), false);
  assert.equal(JSON.stringify(db.findings).includes('192.0.2.94'), false);

  const flow = {
    id: 'flow-1', srcIp: '10.0.0.7', srcPort: 50000, dstIp: '203.0.113.9', dstPort: 443,
    protocol: 'TLS', internalHost: '10.0.0.7', timestamp: 1_000_000, connectionInstance: 0
  };
  const direct = correlate([flow], {
    tls: [{ id: 'tls-1', srcIp: flow.srcIp, srcPort: flow.srcPort, dstIp: flow.dstIp, dstPort: flow.dstPort,
      connectionInstance: 0, sni: { kind: 'Present', name: '192.0.2.94' } }]
  });
  assert.equal(direct.attributions[0].domain, null);
  assert.equal(direct.attributions[0].confidenceClass, 'Unverified');
});

test('2. one wildcard IOC produces one grouped finding with all names', () => {
  const packets = [];
  for (let index = 0; index < 12; index++) {
    dnsResolve(packets, `${index.toString(16).padStart(2, '0')}.exfil.example.test`, '203.0.113.20', 0x6000 + index, 1_000_000 + index * 1000);
  }
  const db = run(packets, { blocklist: ['*.exfil.example.test'] }).db;
  const hits = findings(db, 'blocklist-match');
  assert.equal(hits.length, 1);
  assert.ok(hits[0].occurrences >= 12, 'one finding covers every query and mapping observation');
  assert.equal(hits[0].affectedDomains.length, 12);
  assert.match(hits[0].description, /distinct names/);
});

test('3. distributed password spray is grouped by target across sources', () => {
  const packets = [];
  for (let source = 0; source < 3; source++) {
    for (let attempt = 0; attempt < 45; attempt++) {
      packets.push(tcpFrame(httpRequest('portal.example.test', '/login', 'POST', {
        headers: [['Authorization', 'Basic dXNlcjpwYXNz']], contentLength: 0, body: ''
      }), {
        src: `198.51.100.${101 + source}`, dst: '10.50.50.10',
        srcPort: 40000 + source * 100 + attempt, dstPort: 8080,
        timestamp: 1_000_000 + attempt * 30_000_000
      }));
    }
  }
  const db = run(packets).db;
  const distributed = findings(db, 'brute-force-login-indicator')
    .filter(item => String(item.id).startsWith('brute-force-login-indicator:distributed:'));
  assert.equal(distributed.length, 1);
  assert.equal(distributed[0].occurrences, 135);
  assert.equal(distributed[0].affectedHosts.length, 3);
});

test('4. a single source below threshold is not a distributed spray', () => {
  const packets = [];
  for (let attempt = 0; attempt < 45; attempt++) {
    packets.push(tcpFrame(httpRequest('portal.example.test', '/login', 'POST', {
      headers: [['Authorization', 'Basic dXNlcjpwYXNz']]
    }), {
      src: '198.51.100.101', dst: '10.50.50.10', srcPort: 41000 + attempt, dstPort: 8080,
      timestamp: 1_000_000 + attempt * 30_000_000
    }));
  }
  const db = run(packets).db;
  assert.equal(findings(db, 'brute-force-login-indicator').length, 0);
});

test('5. scanner-like flows without authentication do not trigger a spray finding', () => {
  const packets = [];
  for (let port = 0; port < 5; port++) {
    for (let target = 0; target < 60; target++) {
      packets.push(tcpFrame(Buffer.alloc(0), {
        src: '10.0.0.99', dst: `10.50.40.${target + 1}`, srcPort: 40000 + port * 100 + target,
        dstPort: [22, 445, 3389, 5985, 8080][port], flags: 0x02,
        timestamp: 1_000_000 + target * 20_000_000
      }));
    }
  }
  const db = run(packets).db;
  assert.equal(findings(db, 'brute-force-login-indicator').length, 0);
});

test('6. port-hopping beacon is detected at domain level', () => {
  const packets = [];
  dnsResolve(packets, 'hop.example.test', '203.0.113.30', 0x7000);
  for (let index = 0; index < 60; index++) {
    packets.push(tcpFrame(Buffer.alloc(0), {
      srcPort: 50000 + index, dstPort: [443, 8443, 8080, 9443, 4443][index % 5],
      dst: '203.0.113.30', flags: 0x02, timestamp: 1_100_000 + index * 60_000_000
    }));
  }
  const db = run(packets).db;
  const domainBeacons = findings(db, 'beacon-domain');
  assert.equal(domainBeacons.length, 1);
  assert.equal(domainBeacons[0].occurrences, 60);
  assert.match(domainBeacons[0].description, /5 port\(s\)/);
});

test('7. a baselined exact-interval service is not a domain beacon', () => {
  const packets = [];
  dnsResolve(packets, 'updates.vendor.test', '203.0.113.31', 0x7100);
  for (let index = 0; index < 30; index++) {
    packets.push(tcpFrame(Buffer.alloc(0), {
      srcPort: 51000 + index, dst: '203.0.113.31', flags: 0x02,
      timestamp: 1_100_000 + index * 600_000_000
    }));
  }
  const db = run(packets, { baseline: ['updates.vendor.test'] }).db;
  assert.equal(findings(db, 'beacon-domain').length, 0);
});

test('8. a single-port beacon does not emit a duplicate domain-level finding', () => {
  const packets = [];
  dnsResolve(packets, 'single.example.test', '203.0.113.32', 0x7200);
  for (let index = 0; index < 15; index++) {
    packets.push(tcpFrame(Buffer.alloc(0), {
      srcPort: 52000 + index, dst: '203.0.113.32', flags: 0x02,
      timestamp: 1_100_000 + index * 60_000_000
    }));
  }
  const db = run(packets).db;
  assert.equal(findings(db, 'beacon-domain').length, 0);
  assert.equal(findings(db, 'beaconing-indicator').length, 1);
});

test('9. word-list DGA resolved and contacted names raise one High finding', () => {
  const names = [
    'applemeadow.org', 'riverforest.com', 'planetharbor.net', 'violetstone.org',
    'falconsilver.com', 'orangecloud.net', 'candlewindow.org', 'bridgegarden.com',
    'meadowriver.net', 'harborfalcon.com'
  ];
  const packets = [];
  names.forEach((name, index) => {
    const ip = `192.0.2.${20 + index}`;
    dnsResolve(packets, name, ip, 0x8000 + index, 1_000_000 + index * 20_000_000);
    packets.push(tcpFrame(Buffer.alloc(0), {
      dst: ip, srcPort: 53000 + index, dstPort: 443, flags: 0x02,
      timestamp: 1_100_000 + index * 20_000_000
    }));
  });
  const db = run(packets).db;
  const high = findings(db, 'dga-like-domain-resolved-contacted');
  const matched = high.filter(item => (item.affectedDomains ?? [])
    .some(domain => names.includes(domain.canonical)));
  assert.ok(matched.length >= 1, 'word-list DGA names must appear in a High finding');
  assert.ok(matched.some(item => item.severity === 'High'));
});

test('10. one legitimate word-combination domain is not a DGA finding', () => {
  const packets = [];
  dnsResolve(packets, 'applemeadow.org', '192.0.2.60', 0x9000);
  packets.push(tcpFrame(Buffer.alloc(0), { dst: '192.0.2.60', flags: 0x02, timestamp: 1_100_000 }));
  const db = run(packets).db;
  assert.equal(findings(db, 'dga-like-domain-resolved-contacted').length, 0);
});
