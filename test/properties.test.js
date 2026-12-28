import test from 'node:test';
import assert from 'node:assert/strict';
import { domainToASCII } from 'node:url';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readCaptureBytes } from '../src/capture.js';
import { correlate } from '../src/correlation.js';
import { DomainDB } from '../src/db.js';
import { detect } from '../src/detection.js';
import { DnsExtractor } from '../src/dns.js';
import { exportJson } from '../src/export.js';
import { dnsQuery, dnsResponse, ethernet, ipv4, tcp, tlsClientHello, udp, writePcapBytes } from '../src/generator.js';
import { resolveEvidence } from '../src/integration.js';
import { CONFIDENCE_CLASSES, canonicalJson } from '../src/models.js';
import { normalizeDomain } from '../src/normalize.js';
import { analyze, analyzeBytes } from '../src/pipeline.js';
import { QuicExtractor } from '../src/quic.js';
import { TcpReassembler } from '../src/reassembly.js';
import { extractTls } from '../src/tls.js';
import { extractHttpAll } from '../src/http.js';
import { graph } from '../src/ui.js';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const fixture = name => join(root, 'fixtures', name);
const CLIENT = '10.0.0.5';
const DNS_SERVER = '8.8.8.8';
const INTERNAL = { internalCIDR: ['10.0.0.0/8'] };
const ITERATIONS = 100;

/** Small deterministic PRNG so every property run is reproducible offline. */
function seeded(seed) {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let value = state;
    value = Math.imul(value ^ (value >>> 15), value | 1);
    value ^= value + Math.imul(value ^ (value >>> 7), value | 61);
    return ((value ^ (value >>> 14)) >>> 0) / 4294967296;
  };
}
const integer = (rng, minimum, maximum) => minimum + Math.floor(rng() * (maximum - minimum + 1));
const pick = (rng, values) => values[integer(rng, 0, values.length - 1)];
function shuffle(rng, values) {
  const out = [...values];
  for (let index = out.length - 1; index > 0; index--) {
    const swap = integer(rng, 0, index);
    [out[index], out[swap]] = [out[swap], out[index]];
  }
  return out;
}
function randomBytes(rng, length) {
  const bytes = Buffer.alloc(length);
  for (let index = 0; index < length; index++) bytes[index] = integer(rng, 0, 255);
  return bytes;
}
const WORDS = ['alpha', 'beta', 'gamma', 'delta', 'edge', 'mail', 'api', 'cdn', 'cache', 'node', 'portal', 'static'];
function randomDomain(rng) {
  const labelCount = integer(rng, 1, 3);
  const labels = [pick(rng, WORDS)];
  for (let index = 1; index < labelCount; index++) labels.push(`${pick(rng, WORDS)}${integer(rng, 0, 99)}`);
  return `${labels.join('.')}.example`;
}
const domainObject = name => ({ canonical: name.toLowerCase(), original: name, unicodeForm: null });
const meta = (packetNumber = 1) => ({
  srcIp: DNS_SERVER, dstIp: CLIENT, srcPort: 53, dstPort: 40000,
  timestamp: 1_000_000, packetNumber, byteOffset: 0,
  evidence: { packetNumber, byteOffset: 0, captureTimestamp: 1_000_000, layerOffset: 0, layerLength: 1 }
});

/* -------------------------------------------------------------------------- */
/* Property 1: Parser Robustness                                              */
/* -------------------------------------------------------------------------- */

test('Property 1: every parser returns structured output or errors for 100 random inputs', () => {
  const rng = seeded(0x1001);
  for (let iteration = 0; iteration < ITERATIONS; iteration++) {
    const bytes = randomBytes(rng, integer(rng, 0, 512));
    let capture;
    assert.doesNotThrow(() => { capture = readCaptureBytes(bytes, { maxPacketAlloc: 64 }); });
    assert.ok(Array.isArray(capture.packets) && Array.isArray(capture.errors));

    const dns = new DnsExtractor({ maxPacketAlloc: 64 });
    assert.doesNotThrow(() => dns.parse(bytes, meta(iteration + 1)));
    assert.ok(Array.isArray(dns.errors));

    assert.doesNotThrow(() => extractTls(bytes, meta(iteration + 1)));
    assert.doesNotThrow(() => extractHttpAll(bytes, meta(iteration + 1)));
    assert.doesNotThrow(() => new QuicExtractor().add(bytes, meta(iteration + 1)));
  }
});

/* -------------------------------------------------------------------------- */
/* Properties 2 and 12: Normalizer                                           */
/* -------------------------------------------------------------------------- */

const STRING_ALPHABET = ['a', 'B', 'c', 'D', '0', '1', '-', '_', '.', 'ü', '例', ' ', '!', '@', '\0', '\u200b'];
function arbitraryString(rng) {
  const length = integer(rng, 0, 30);
  let value = '';
  for (let index = 0; index < length; index++) value += pick(rng, STRING_ALPHABET);
  if (rng() < 0.2) value += '.';
  return value;
}

test('Property 2: normalizing any string twice equals normalizing it once', () => {
  const rng = seeded(0x2002);
  for (let iteration = 0; iteration < ITERATIONS; iteration++) {
    const input = arbitraryString(rng);
    const first = normalizeDomain(input);
    const repeat = normalizeDomain(input);
    if (first.error) {
      assert.equal(first.error.reason, repeat.error.reason);
      assert.equal(first.error.original, input);
      continue;
    }
    assert.equal(first.value.original, input);
    const second = normalizeDomain(first.value.canonical);
    assert.ok(second.value, `canonical value ${first.value.canonical} must re-normalize`);
    assert.equal(second.value.canonical, first.value.canonical);
    assert.deepEqual(second.warnings, []);
  }
});

test('Property 12: normalization always preserves the exact original string', () => {
  const rng = seeded(0x1200);
  for (let iteration = 0; iteration < ITERATIONS; iteration++) {
    const input = arbitraryString(rng);
    const result = normalizeDomain(input);
    if (result.error) assert.equal(result.error.original, input);
    else assert.equal(result.value.original, input);
  }
  for (const input of ['Example.COM.', 'BÜCHER.example', 'xn--bcher-kva.example', 'a'.repeat(300), '']) {
    const result = normalizeDomain(input);
    assert.equal((result.value ?? result.error).original, input);
  }
});

/* -------------------------------------------------------------------------- */
/* Property 3: DNS Extraction Completeness and No-Fabrication                */
/* -------------------------------------------------------------------------- */

test('Property 3: extracted A/AAAA records exactly equal the generated records in 100 DNS responses', () => {
  const rng = seeded(0x3003);
  for (let iteration = 0; iteration < ITERATIONS; iteration++) {
    const name = randomDomain(rng);
    const records = [];
    const expected = [];
    const count = integer(rng, 0, 8);
    for (let index = 0; index < count; index++) {
      const type = rng() < 0.7 ? 1 : 28;
      const value = type === 1
        ? `192.0.2.${index + 1}`
        : `2001:db8::${(iteration * 31 + index + 1).toString(16)}`;
      const ttl = integer(rng, 0, 86_400);
      records.push({ type, value, ttl });
      expected.push(`${name}|${type === 1 ? 'A' : 'AAAA'}|${value}|${ttl}`);
    }
    const extractor = new DnsExtractor();
    const observation = extractor.parse(dnsResponse(name, records), meta(iteration + 1));
    assert.ok(observation, `DNS response ${iteration} parsed`);
    assert.equal(observation.responseCode, 'NOERROR');
    const actual = observation.answerRecords
      .filter(record => record.rrType === 'A' || record.rrType === 'AAAA')
      .map(record => `${record.name?.canonical}|${record.rrType}|${record.rdata}|${record.ttl}`);
    assert.deepEqual(actual.sort(), expected.sort());
  }
});

/* -------------------------------------------------------------------------- */
/* Property 4: Normalizer Round-Trip Fidelity                                */
/* -------------------------------------------------------------------------- */

function validDomain(rng) {
  const labelCount = integer(rng, 1, 4);
  const labels = [];
  let unicode = false;
  for (let index = 0; index < labelCount; index++) {
    if (rng() < 0.15) {
      labels.push(pick(rng, ['bücher', 'münchen', '例え', 'テスト']));
      unicode = true;
      continue;
    }
    const length = integer(rng, 1, 12);
    let label = pick(rng, 'abcdefghijklmnopqrstuvwxyz');
    for (let position = 1; position < length; position++) {
      label += rng() < 0.15 ? '-' : pick(rng, 'abcdefghijklmnopqrstuvwxyz0123456789');
    }
    if (label.endsWith('-')) label = `${label.slice(0, -1)}a`;
    labels.push(label);
  }
  let value = labels.join('.');
  if (!unicode && rng() < 0.2) value = value.toUpperCase();
  if (rng() < 0.25) value += '.';
  return value;
}

test('Property 4: canonical forms recover to an equivalent original for 100 valid domains', () => {
  const rng = seeded(0x4004);
  for (let iteration = 0; iteration < ITERATIONS; iteration++) {
    const input = validDomain(rng);
    const result = normalizeDomain(input);
    assert.ok(result.value, `valid domain ${input} normalized`);
    const recovered = result.value.unicodeForm ?? result.value.canonical;
    assert.equal(domainToASCII(recovered).toLowerCase().replace(/\.$/, ''), result.value.canonical);
    assert.equal(normalizeDomain(result.value.canonical).value.canonical, result.value.canonical);
    assert.equal(result.value.original, input);
  }
});

/* -------------------------------------------------------------------------- */
/* Shared random correlation / detection / graph state                        */
/* -------------------------------------------------------------------------- */

function correlationCase(seed) {
  const rng = seeded(seed);
  const flows = [];
  const dns = [];
  const dnsMappings = [];
  const tls = [];
  const http = [];
  let sequence = 0;

  const flowCount = integer(rng, 1, 4);
  for (let index = 0; index < flowCount; index++) {
    const internalHost = `10.0.0.${5 + index}`;
    const flow = {
      id: `flow-${index + 1}`,
      srcIp: internalHost, srcPort: 40_000 + index,
      dstIp: `198.51.100.${integer(rng, 1, 250)}`, dstPort: 443,
      connectionInstance: 0, internalHost, protocol: 'TCP',
      timestamp: integer(rng, 1_000_000, 2_000_000_000)
    };
    flows.push(flow);

    const mappingCount = integer(rng, 0, 2);
    for (let mappingIndex = 0; mappingIndex < mappingCount; mappingIndex++) {
      const domain = randomDomain(rng);
      const ttl = integer(rng, 1, 3600);
      const start = integer(rng, 1_000_000, 1_500_000);
      const observationId = `dns-${++sequence}`;
      dns.push({
        id: observationId, clientIp: rng() < 0.7 ? internalHost : '10.0.0.99',
        responseTimestamp: start, queryTimestamp: start - 10_000,
        queryName: domainObject(domain), answerRecords: [{ rrType: 'A', rdata: flow.dstIp, ttl }],
        cnameChain: [], evidence: [], responseEvidence: null, queryEvidence: null,
        flags: { unanswered: false, unsolicited: false }
      });
      dnsMappings.push({
        domain: domainObject(domain), ipAddress: flow.dstIp,
        evidenceSourceType: pick(rng, ['DNS_A', 'DNS_AAAA']),
        ttl, effectiveTtl: ttl,
        observationWindowStart: start, observationWindowEnd: start + ttl * 1_000_000,
        clientIp: rng() < 0.7 ? internalHost : '10.0.0.99',
        observationsUsed: [observationId], evidenceRefs: [], internalHosts: [internalHost]
      });
    }

    if (rng() < 0.6) {
      tls.push({
        id: `tls-${++sequence}`, ...flow,
        sni: { kind: 'Present', name: randomDomain(rng) },
        evidence: [], captureTimestamp: flow.timestamp
      });
    }
    if (rng() < 0.6) {
      http.push({
        id: `http-${++sequence}`, ...flow,
        hostValue: randomDomain(rng), version: pick(rng, ['HTTP11', 'HTTP2', 'HTTP3']),
        evidence: [], captureTimestamp: flow.timestamp
      });
    }
  }
  return { flows, dns, dnsMappings, tls, http };
}

const attributionKey = attribution =>
  `${attribution.flowId}|${attribution.domain?.canonical ?? ''}|${attribution.evidenceSourceType ?? ''}|${attribution.confidenceClass}`;

/* -------------------------------------------------------------------------- */
/* Property 5: Correlation Engine Determinism                                */
/* -------------------------------------------------------------------------- */

test('Property 5: correlation assigns identical classes across repeated and reordered inputs', () => {
  const rng = seeded(0x5005);
  for (let iteration = 0; iteration < ITERATIONS; iteration++) {
    const input = correlationCase(0x5100 + iteration);
    const first = correlate(structuredClone(input.flows), structuredClone(input));
    const second = correlate(structuredClone(input.flows), structuredClone(input));
    assert.equal(canonicalJson(first), canonicalJson(second));

    const reordered = {
      flows: shuffle(rng, input.flows),
      dns: shuffle(rng, input.dns),
      dnsMappings: shuffle(rng, input.dnsMappings),
      tls: shuffle(rng, input.tls),
      http: shuffle(rng, input.http)
    };
    const third = correlate(structuredClone(reordered.flows), structuredClone(reordered));
    assert.deepEqual(
      new Set(first.attributions.map(attributionKey)),
      new Set(third.attributions.map(attributionKey))
    );
  }
});

/* -------------------------------------------------------------------------- */
/* Property 6: Full-Pipeline Determinism                                     */
/* -------------------------------------------------------------------------- */

test('Property 6: five captures analyzed twice produce identical canonical exports (100 comparisons)', () => {
  const captures = [
    'dns-a.pcap', 'tls-sni.pcap', 'ipv6-fragments.pcap',
    'h2c-authority.pcap', 'robust-corrupt-pcapng.pcapng'
  ];
  for (let round = 0; round < 20; round++) {
    for (const name of captures) {
      const first = analyze(fixture(name));
      const second = analyze(fixture(name));
      assert.equal(first.db.canonicalExport(), second.db.canonicalExport(), `${name} canonical export`);
      assert.equal(
        canonicalJson(exportJson(first.db)),
        canonicalJson(exportJson(second.db)),
        `${name} JSON export`
      );
    }
  }
});

/* -------------------------------------------------------------------------- */
/* Property 7: Detection Engine Determinism                                  */
/* -------------------------------------------------------------------------- */

test('Property 7: detection returns the same findings on every invocation (100 invocations)', () => {
  const states = ['detect-dga.pcap', 'detect-tunnel.pcap', 'detect-beacon.pcap', 'app-dashboard.pcap', 'dns-a.pcap']
    .map(name => {
      const result = analyze(fixture(name));
      return {
        mappings: result.db.mappings, dns: result.db.dns, tls: result.db.tls,
        http: result.db.http, flows: result.db.flows
      };
    });
  for (let round = 0; round < 20; round++) {
    for (const state of states) {
      const first = detect(structuredClone(state));
      const second = detect(structuredClone(state));
      assert.equal(canonicalJson(first), canonicalJson(second));
    }
  }
});

/* -------------------------------------------------------------------------- */
/* Properties 8 and 9: Evidence validity and no domain fabrication           */
/* -------------------------------------------------------------------------- */

function generatedCapture(rng, index) {
  const domain = randomDomain(rng);
  const recordCount = integer(rng, 1, 4);
  const records = [];
  for (let recordIndex = 0; recordIndex < recordCount; recordIndex++) {
    if (rng() < 0.8) records.push({ type: 1, value: `192.0.2.${integer(rng, 1, 250)}`, ttl: integer(rng, 1, 3600) });
    else records.push({ type: 28, value: `2001:db8::${(index * 17 + recordIndex + 1).toString(16)}`, ttl: integer(rng, 1, 3600) });
  }
  const packets = [
    {
      bytes: ethernet(ipv4(udp(dnsQuery(domain, records[0].type), 40_000, 53), { src: CLIENT, dst: DNS_SERVER })),
      timestamp: 1_000_000
    },
    {
      bytes: ethernet(ipv4(udp(dnsResponse(domain, records), 53, 40_000), { src: DNS_SERVER, dst: CLIENT })),
      timestamp: 2_000_000
    }
  ];
  if (rng() < 0.6) {
    const destination = records[0].type === 1 ? records[0].value : '198.51.100.42';
    packets.push({
      bytes: ethernet(ipv4(tcp(tlsClientHello({ sni: domain }), { srcPort: 40_001, dstPort: 443 }), {
        src: CLIENT, dst: destination, protocol: 6
      })),
      timestamp: 3_000_000
    });
  }
  return writePcapBytes(packets);
}

test('Property 8: every mapping evidence reference resolves in 100 generated captures', () => {
  const rng = seeded(0x8008);
  let totalMappings = 0;
  for (let iteration = 0; iteration < ITERATIONS; iteration++) {
    const result = analyzeBytes(generatedCapture(rng, iteration), INTERNAL);
    const packets = new Map(result.capture.packets.map(packet => [packet.packetNumber, packet]));
    for (const mapping of result.db.mappings.values()) {
      totalMappings++;
      for (const reference of mapping.evidenceRefs.flat(4)) {
        const packet = packets.get(reference.packetNumber);
        assert.ok(packet, `packet ${reference.packetNumber} exists`);
        assert.equal(reference.byteOffset, packet.byteOffset);
        assert.equal(reference.captureTimestamp, packet.captureTimestamp);
        assert.ok(reference.layerOffset >= 0);
        assert.ok(reference.layerOffset + reference.layerLength <= packet.capturedLength);
        assert.equal(resolveEvidence(result, reference).valid, true);
      }
    }
  }
  assert.ok(totalMappings >= 100, `expected broad mapping coverage, got ${totalMappings}`);
});

test('Property 9: every evidence-derived mapping domain appears in a capture observation', () => {
  const rng = seeded(0x9009);
  let checked = 0;
  for (let iteration = 0; iteration < ITERATIONS; iteration++) {
    const result = analyzeBytes(generatedCapture(rng, iteration), INTERNAL);
    const observed = new Set();
    const add = value => {
      const canonical = value?.canonical ?? (typeof value === 'string' ? value.toLowerCase() : null);
      if (canonical) observed.add(canonical.replace(/\.$/, ''));
    };
    for (const observation of result.db.dns) {
      add(observation.queryName);
      for (const record of [...(observation.answerRecords ?? []), ...(observation.cnameChain ?? [])]) {
        add(record.name);
        if (typeof record.rdata === 'string' && record.rdata.includes('.')) add(record.rdata);
      }
    }
    for (const observation of [...result.db.tls, ...result.db.quic]) add(observation.sni?.name);
    for (const observation of result.db.http) add(observation.hostValue);

    for (const mapping of result.db.mappings.values()) {
      if (mapping.isUserCreated) continue;
      checked++;
      assert.ok(
        observed.has(mapping.domain.canonical),
        `mapping domain ${mapping.domain.canonical} must come from a captured observation`
      );
    }
  }
  assert.ok(checked >= 100, `expected broad mapping coverage, got ${checked}`);
});

/* -------------------------------------------------------------------------- */
/* Properties 10 and 11: Confidence validity and PTR exclusion               */
/* -------------------------------------------------------------------------- */

test('Property 10: every attribution class is valid and matches its audit assignment', () => {
  for (let iteration = 0; iteration < ITERATIONS; iteration++) {
    const input = correlationCase(0xa100 + iteration);
    const { attributions, assignments } = correlate(input.flows, input);
    const assignmentById = new Map(assignments.map(assignment => [assignment.flowAttributionId, assignment]));
    for (const attribution of attributions) {
      assert.ok(CONFIDENCE_CLASSES.includes(attribution.confidenceClass));
      const assignment = assignmentById.get(attribution.id);
      assert.ok(assignment, `assignment for ${attribution.id}`);
      assert.equal(assignment.assignedClass, attribution.confidenceClass);
      if (!attribution.domain) assert.equal(attribution.confidenceClass, 'Unverified');
      if (attribution.directHostEvidence) assert.equal(attribution.confidenceClass, 'Direct_Observation');
      if (attribution.confidenceClass === 'Strong_Correlation') {
        assert.equal(attribution.directHostEvidence, false);
        assert.equal(attribution.ttlWindowValid, true);
        assert.notEqual(attribution.evidenceSourceType, 'PTR');
      }
    }
  }
});

test('Property 11: PTR-only evidence never receives Direct or Strong confidence', () => {
  const rng = seeded(0xb110);
  let ptrAttributions = 0;
  for (let iteration = 0; iteration < ITERATIONS; iteration++) {
    const flows = [];
    const ptrMappings = [];
    const dns = [];
    const flowCount = integer(rng, 1, 3);
    for (let index = 0; index < flowCount; index++) {
      const internalHost = `10.0.0.${10 + index}`;
      const flow = {
        id: `flow-${index + 1}`, srcIp: internalHost, srcPort: 45_000 + index,
        dstIp: `203.0.113.${integer(rng, 1, 250)}`, dstPort: 443,
        connectionInstance: 0, internalHost, timestamp: integer(rng, 1_000_000, 2_000_000)
      };
      flows.push(flow);
      const mappingCount = integer(rng, 0, 2);
      for (let mappingIndex = 0; mappingIndex < mappingCount; mappingIndex++) {
        const observationId = `ptr-dns-${index}-${mappingIndex}`;
        dns.push({
          id: observationId, clientIp: internalHost, responseTimestamp: flow.timestamp - 1_000,
          answerRecords: [{ rrType: 'PTR', rdata: randomDomain(rng), ttl: 3600 }], queryName: null,
          cnameChain: [], evidence: []
        });
        ptrMappings.push({
          domain: domainObject(randomDomain(rng)), ipAddress: flow.dstIp,
          evidenceSourceType: 'PTR', ttl: 3600,
          observationWindowStart: flow.timestamp - 1_000,
          observationWindowEnd: flow.timestamp + 3_600_000_000,
          observationsUsed: [observationId], evidenceRefs: []
        });
      }
    }
    const { attributions, assignments } = correlate(flows, { ptrMappings, dns });
    const assignmentById = new Map(assignments.map(assignment => [assignment.flowAttributionId, assignment]));
    for (const attribution of attributions) {
      if (attribution.evidenceSourceType === 'PTR') {
        ptrAttributions++;
        assert.notEqual(attribution.confidenceClass, 'Direct_Observation');
        assert.notEqual(attribution.confidenceClass, 'Strong_Correlation');
        assert.equal(attribution.confidenceClass, 'Weak_Correlation');
      }
      assert.equal(assignmentById.get(attribution.id).assignedClass, attribution.confidenceClass);
    }
  }
  assert.ok(ptrAttributions >= 50, `expected PTR coverage, got ${ptrAttributions}`);
});

/* -------------------------------------------------------------------------- */
/* Property 13: TCP Order Independence                                       */
/* -------------------------------------------------------------------------- */

test('Property 13: non-conflicting TCP segments reassemble identically in any order', () => {
  const rng = seeded(0xd130);
  for (let iteration = 0; iteration < ITERATIONS; iteration++) {
    const data = randomBytes(rng, integer(rng, 25, 600));
    const segments = [];
    for (let offset = 0; offset < data.length;) {
      const length = Math.min(integer(rng, 1, 80), data.length - offset);
      segments.push({ offset, payload: data.subarray(offset, offset + length) });
      offset += length;
    }
    const build = list => {
      const reassembler = new TcpReassembler();
      for (const segment of list) {
        reassembler.add({
          srcIp: '10.0.0.5', srcPort: 40_000, dstIp: '198.51.100.7', dstPort: 80,
          seq: 10_000 + segment.offset, payload: segment.payload,
          packetNumber: segment.offset + 1, flags: 0x18
        });
      }
      const streams = reassembler.finalize();
      return streams.find(stream => stream.base === '10.0.0.5:40000>198.51.100.7:80').data;
    };
    assert.ok(build(segments).equals(data));
    assert.ok(build(shuffle(rng, segments)).equals(data));
  }
});

/* -------------------------------------------------------------------------- */
/* Property 14: JSON Export Round-Trip Fidelity                              */
/* -------------------------------------------------------------------------- */

const mappingCensus = db => [...db.mappings.values()]
  .map(mapping => ({
    domain: mapping.domain.canonical,
    ipAddress: mapping.ipAddress,
    evidenceSourceType: mapping.evidenceSourceType,
    evidenceRefs: (mapping.evidenceRefs ?? []).flat(4).map(reference => ({
      packetNumber: reference.packetNumber,
      byteOffset: reference.byteOffset,
      captureTimestamp: reference.captureTimestamp
    }))
  }))
  .sort((a, b) => `${a.domain}|${a.ipAddress}|${a.evidenceSourceType}`.localeCompare(`${b.domain}|${b.ipAddress}|${b.evidenceSourceType}`));

const classesFor = (db, mapping) => {
  const classes = db.flowAttributions
    .filter(attribution =>
      (attribution.domain?.canonical ?? String(attribution.domain)) === mapping.domain.canonical &&
      attribution.ipAddress === mapping.ipAddress)
    .map(attribution => attribution.confidenceClass)
    .filter(Boolean);
  const rank = { Direct_Observation: 0, Strong_Correlation: 1, Weak_Correlation: 2, Unverified: 3 };
  return [...new Set(classes)].sort((a, b) => (rank[a] ?? 9) - (rank[b] ?? 9));
};

function randomDbState(seed) {
  const rng = seeded(seed);
  const db = new DomainDB([]);
  const domains = Array.from({ length: integer(rng, 1, 4) }, () => domainObject(randomDomain(rng)));
  const mappings = [];
  const mappingCount = integer(rng, 0, 6);
  for (let index = 0; index < mappingCount; index++) {
    const domain = pick(rng, domains);
    const source = pick(rng, ['DNS_A', 'DNS_AAAA', 'TLS_SNI', 'HTTP_HOST', 'PTR', 'UserCreated']);
    mappings.push(db.insertMapping({
      domain, ipAddress: `198.51.100.${integer(rng, 1, 6)}`, evidenceSourceType: source,
      ttl: integer(rng, 0, 3600), firstSeen: integer(rng, 1_000_000, 2_000_000),
      lastSeen: integer(rng, 2_000_000, 3_000_000), evidenceRefs: [],
      internalHosts: [`10.0.0.${integer(rng, 1, 5)}`],
      isUserCreated: source === 'UserCreated'
    }));
  }
  for (let index = 0; index < integer(rng, 0, 6) && mappings.length; index++) {
    const mapping = pick(rng, mappings);
    db.insertFlowAttribution({
      id: `flowattr-${index}`, domain: mapping.domain, ipAddress: mapping.ipAddress,
      evidenceSourceType: mapping.evidenceSourceType, confidenceClass: pick(rng, CONFIDENCE_CLASSES),
      internalHost: `10.0.0.${integer(rng, 1, 5)}`, flowId: `flow-${index}`,
      ttlWindowValid: rng() < 0.5, directHostEvidence: false, evidenceRefs: []
    });
  }
  if (mappings.length && rng() < 0.5) db.createNote(`domain:${pick(rng, mappings).domain.canonical}`, 'analyst note');
  if (mappings.length && rng() < 0.5) db.applyTag(`domain:${pick(rng, mappings).domain.canonical}`, 'reviewed');
  return db;
}

test('Property 14: JSON export preserves mapping classes, sources, and evidence references', () => {
  for (let iteration = 0; iteration < ITERATIONS; iteration++) {
    const db = randomDbState(0xe140 + iteration);
    const exported = JSON.parse(JSON.stringify(exportJson(db)));
    const restored = DomainDB.fromExport(exported, []);
    assert.deepEqual(mappingCensus(restored), mappingCensus(db));

    const exportedClasses = new Map(exported.mappings.map(mapping =>
      [`${mapping.domain.canonical}|${mapping.ipAddress}|${mapping.evidenceSourceType}`, mapping.confidenceClasses]));
    for (const mapping of restored.mappings.values()) {
      const key = `${mapping.domain.canonical}|${mapping.ipAddress}|${mapping.evidenceSourceType}`;
      assert.deepEqual(classesFor(restored, mapping), exportedClasses.get(key), `${key} confidence classes`);
    }
  }

  const result = analyze(fixture('app-dashboard.pcap'));
  const exported = JSON.parse(JSON.stringify(exportJson(result.db)));
  const restored = DomainDB.fromExport(exported, result.capture.packets);
  assert.deepEqual(mappingCensus(restored), mappingCensus(result.db));
});

/* -------------------------------------------------------------------------- */
/* Property 15: Network Graph No-False-Edge                                  */
/* -------------------------------------------------------------------------- */

function graphCase(seed) {
  const rng = seeded(seed);
  const mappings = new Map();
  const ips = [];
  const shared = new Set();
  const ipCount = integer(rng, 1, 2);
  for (let ipIndex = 0; ipIndex < ipCount; ipIndex++) {
    const ipAddress = `198.51.100.${ipIndex + 1}`;
    ips.push(ipAddress);
    const domainCount = rng() < 0.5 ? 1 : 2;
    if (domainCount > 1) shared.add(ipAddress);
    for (let domainIndex = 0; domainIndex < domainCount; domainIndex++) {
      const domain = domainObject(randomDomain(rng));
      mappings.set(`${ipAddress}|${domain.canonical}`, {
        id: `map-${mappings.size}`, domain, ipAddress, evidenceSourceType: 'DNS_A',
        internalHosts: [`10.0.0.${integer(rng, 1, 4)}`]
      });
    }
  }
  const flowAttributions = [];
  const flows = [];
  for (let index = 0; index < integer(rng, 0, 5); index++) {
    const ipAddress = pick(rng, ips);
    const candidates = [...mappings.values()].filter(mapping => mapping.ipAddress === ipAddress);
    if (!candidates.length) continue;
    const mapping = pick(rng, candidates);
    const direct = rng() < 0.3;
    const internalHost = `10.0.0.${integer(rng, 1, 4)}`;
    const timestamp = integer(rng, 1_000_000, 2_000_000);
    const flowId = `flow-${index}`;
    flowAttributions.push({
      id: `attr-${index}`, domain: mapping.domain, ipAddress,
      evidenceSourceType: direct ? pick(rng, ['TLS_SNI', 'HTTP_HOST']) : 'DNS_A',
      confidenceClass: direct ? 'Direct_Observation' : pick(rng, ['Strong_Correlation', 'Weak_Correlation', 'Unverified']),
      internalHost, flowId, ttlWindowValid: direct ? false : rng() < 0.5,
      directHostEvidence: direct, timestamp, evidenceRefs: []
    });
    flows.push({ id: flowId, firstSeen: timestamp, protocol: 'TCP', internalHost });
  }
  return { db: { mappings, flowAttributions, flows }, shared };
}

test('Property 15: graph never draws an unsupported DNS connection edge', () => {
  for (let iteration = 0; iteration < ITERATIONS; iteration++) {
    const { db, shared } = graphCase(0xf150 + iteration);
    const rendered = graph(db);
    for (const edge of rendered.edges) {
      if (edge.associationOnly) continue;
      assert.ok(['Direct_Observation', 'Strong_Correlation'].includes(edge.confidence), `edge ${edge.id} confidence`);
      const source = db.flowAttributions.find(attribution =>
        attribution.flowId === edge.flowId &&
        attribution.ipAddress === edge.ipAddress &&
        attribution.evidenceSourceType === edge.evidenceType);
      assert.ok(source, `edge ${edge.id} must come from an attribution`);
      if (edge.confidence === 'Strong_Correlation') {
        assert.equal(shared.has(edge.ipAddress), false, 'shared IPs must not produce DNS edges');
        assert.equal(source.ttlWindowValid, true, 'DNS edges require a valid TTL window');
        assert.equal(source.directHostEvidence, false);
        assert.notEqual(source.evidenceSourceType, 'PTR');
      } else {
        assert.equal(source.directHostEvidence, true);
      }
    }
  }

  const sharedIp = '198.51.100.10';
  const sharedMappings = new Map([
    ['a', { domain: domainObject('a.example'), ipAddress: sharedIp, evidenceSourceType: 'DNS_A' }],
    ['b', { domain: domainObject('b.example'), ipAddress: sharedIp, evidenceSourceType: 'DNS_A' }]
  ]);
  const strongDns = domain => [{
    id: `attr-${domain}`, domain: domainObject(domain), ipAddress: sharedIp,
    evidenceSourceType: 'DNS_A', confidenceClass: 'Strong_Correlation',
    internalHost: '10.0.0.5', flowId: `flow-${domain}`, ttlWindowValid: true,
    directHostEvidence: false, timestamp: 1_500_000, evidenceRefs: []
  }];
  const sharedDb = {
    mappings: sharedMappings,
    flowAttributions: [...strongDns('a.example'), ...strongDns('b.example')],
    flows: [
      { id: 'flow-a.example', firstSeen: 1_500_000, protocol: 'TCP', internalHost: '10.0.0.5' },
      { id: 'flow-b.example', firstSeen: 1_500_000, protocol: 'TCP', internalHost: '10.0.0.5' }
    ]
  };
  assert.equal(graph(sharedDb).edges.length, 0, 'shared IP DNS evidence cannot connect a flow to a domain');

  const expiredDb = {
    mappings: new Map([['a', { domain: domainObject('expired.example'), ipAddress: '198.51.100.11', evidenceSourceType: 'DNS_A' }]]),
    flowAttributions: [{
      id: 'attr-expired', domain: domainObject('expired.example'), ipAddress: '198.51.100.11',
      evidenceSourceType: 'DNS_A', confidenceClass: 'Strong_Correlation',
      internalHost: '10.0.0.5', flowId: 'flow-expired', ttlWindowValid: false,
      directHostEvidence: false, timestamp: 9_000_000, evidenceRefs: []
    }],
    flows: [{ id: 'flow-expired', firstSeen: 9_000_000, protocol: 'TCP', internalHost: '10.0.0.5' }]
  };
  assert.equal(graph(expiredDb).edges.length, 0, 'out-of-window DNS evidence cannot connect a flow to a domain');

  const directDb = {
    mappings: sharedMappings,
    flowAttributions: [{
      id: 'attr-direct', domain: domainObject('a.example'), ipAddress: sharedIp,
      evidenceSourceType: 'TLS_SNI', confidenceClass: 'Direct_Observation',
      internalHost: '10.0.0.5', flowId: 'flow-direct', ttlWindowValid: false,
      directHostEvidence: true, timestamp: 1_500_000, evidenceRefs: []
    }],
    flows: [{ id: 'flow-direct', firstSeen: 1_500_000, protocol: 'TCP', internalHost: '10.0.0.5' }]
  };
  const directEdges = graph(directDb).edges;
  assert.equal(directEdges.length, 1);
  assert.equal(directEdges[0].confidence, 'Direct_Observation');
  assert.equal(directEdges[0].toDomain, 'a.example');
});
