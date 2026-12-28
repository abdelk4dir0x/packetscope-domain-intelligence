import test from 'node:test';
import assert from 'node:assert/strict';
import { correlate } from '../src/correlation.js';

const domain = canonical => ({ canonical, original: canonical, unicodeForm: null });
const ref = (packetNumber, captureTimestamp = 1_000_000) => ({
  packetNumber, byteOffset: 0, captureTimestamp, layerOffset: 0, layerLength: 1
});
const flow = (overrides = {}) => ({
  id: 'flow-1', srcIp: '10.0.0.5', srcPort: 40_000, dstIp: '198.51.100.7', dstPort: 443,
  internalHost: '10.0.0.5', connectionInstance: 0, timestamp: 1_000_000, ...overrides
});

test('direct TLS and HTTP evidence is merged by domain and source', () => {
  const target = flow();
  const tls = [
    { ...target, id: 'tls-1', sni: { kind: 'Present', name: 'TLS.Example.' }, captureTimestamp: 1_000_000, evidence: [ref(1)] },
    { ...target, id: 'tls-2', sni: { kind: 'Present', name: 'tls.example' }, captureTimestamp: 500_000, evidence: [ref(2)] },
    { ...target, id: 'tls-3', sni: { kind: 'Absent' }, captureTimestamp: 1_000_000, evidence: [ref(3)] }
  ];
  const http = [
    { ...target, id: 'http-1', hostValue: 'h2.example', version: 'HTTP2', captureTimestamp: 1_000_000, evidence: [ref(4)] },
    { ...target, id: 'http-2', hostValue: 'h3.example', version: 'HTTP3', captureTimestamp: 1_000_000, evidence: [ref(5)] },
    { ...target, id: 'http-3', hostValue: 'plain.example', version: 'HTTP11', captureTimestamp: 1_000_000, evidence: [ref(6)] }
  ];
  const { attributions, assignments, mappingInputs } = correlate([target], { tls, http });

  const tlsAttribution = attributions.find(item => item.domain?.canonical === 'tls.example');
  assert.deepEqual(tlsAttribution.observationsUsed, ['tls-1', 'tls-2']);
  assert.equal(tlsAttribution.evidenceRefs.length, 2);
  assert.equal(tlsAttribution.confidenceClass, 'Direct_Observation');
  assert.equal(tlsAttribution.directHostEvidence, true);
  assert.equal(tlsAttribution.ttlWindowValid, false);

  const sources = new Map(attributions.map(item => [item.domain?.canonical, item.evidenceSourceType]));
  assert.equal(sources.get('h2.example'), 'HTTP2_AUTHORITY');
  assert.equal(sources.get('h3.example'), 'HTTP3_AUTHORITY');
  assert.equal(sources.get('plain.example'), 'HTTP_HOST');
  assert.ok(attributions.every(item => item.confidenceClass === 'Direct_Observation'));

  const tlsMapping = mappingInputs.find(item => item.domain.canonical === 'tls.example');
  assert.equal(tlsMapping.firstSeen, 500_000, 'the earliest evidence timestamp wins');
  assert.equal(assignments.length, attributions.length);
  for (const assignment of assignments) {
    assert.equal(assignment.directHostEvidence, true);
    assert.deepEqual(assignment.dnsObservationIds, []);
  }
});

test('DNS mappings classify Strong only with matching host and TTL window', () => {
  const target = flow();
  const dns = [{ id: 'dns-1', clientIp: '10.0.0.5', responseTimestamp: 900_000 }];
  const strongMapping = {
    domain: domain('strong.example'), ipAddress: target.dstIp, evidenceSourceType: 'DNS_A',
    ttl: 100, effectiveTtl: 60, observationWindowStart: 800_000,
    observationWindowEnd: 800_000 + 60e6, clientIp: '10.0.0.5',
    observationsUsed: ['dns-1'], evidenceRefs: [ref(7)]
  };
  const weakMapping = {
    domain: domain('weak.example'), ipAddress: target.dstIp, evidenceSourceType: 'DNS_AAAA',
    ttl: 10, observationWindowStart: 800_000, observationWindowEnd: 900_000,
    clientIp: '10.0.0.99', observationsUsed: ['missing'], evidenceRefs: []
  };
  const ignored = [
    { domain: domain('not-dns.example'), ipAddress: target.dstIp, evidenceSourceType: 'TLS_SNI', observationsUsed: [] },
    { domain: null, ipAddress: target.dstIp, evidenceSourceType: 'DNS_A', observationsUsed: [] },
    { domain: domain('other-ip.example'), ipAddress: '203.0.113.9', evidenceSourceType: 'DNS_A', observationsUsed: [] }
  ];
  const { attributions, mappingInputs } = correlate([target], {
    dns, dnsMappings: [strongMapping, weakMapping, ...ignored]
  });

  const strong = attributions.find(item => item.domain?.canonical === 'strong.example');
  assert.equal(strong.confidenceClass, 'Strong_Correlation');
  assert.equal(strong.ttlWindowValid, true);
  assert.equal(strong.directHostEvidence, false);
  assert.equal(strong.observationsUsed.length, 1);

  const weak = attributions.find(item => item.domain?.canonical === 'weak.example');
  assert.equal(weak.confidenceClass, 'Weak_Correlation');
  assert.match(weak.confidenceExplanation, /same Internal_Host/);
  assert.match(weak.confidenceExplanation, /outside the TTL-bounded observation window/);
  assert.deepEqual(weak.observationsUsed, ['missing'], 'mapping observation ids survive without an in-memory observation');

  assert.equal(attributions.length, 2, 'non-DNS sources and other destinations are ignored');
  const weakMappingInput = mappingInputs.find(item => item.domain.canonical === 'weak.example');
  assert.equal(weakMappingInput.effectiveTtl, 10);
  assert.equal(weakMappingInput.observationWindowStart, 800_000);
  assert.equal(weakMappingInput.lastSeen, target.timestamp);
});

test('PTR mappings are always Weak and carry their reason', () => {
  const target = flow();
  const ptrMappings = [{
    domain: domain('ptr.example'), ipAddress: target.dstIp, ttl: 3600,
    observationWindowStart: 500_000, observationWindowEnd: 500_000 + 3600e6,
    observationsUsed: ['ptr-dns'], evidenceRefs: []
  }];
  const { attributions, assignments } = correlate([target], { ptrMappings });

  const ptr = attributions.find(item => item.domain?.canonical === 'ptr.example');
  assert.equal(ptr.evidenceSourceType, 'PTR');
  assert.equal(ptr.confidenceClass, 'Weak_Correlation');
  assert.match(ptr.confidenceExplanation, /PTR evidence is enrichment only/);
  assert.deepEqual(ptr.observationsUsed, ['ptr-dns']);
  assert.equal(assignments[0].assignedClass, 'Weak_Correlation');
});

test('fallback DNS extraction honours CNAME TTLs and never fabricates answers', () => {
  const target = flow();
  const dns = [
    {
      id: 'dns-a', clientIp: '10.0.0.5', responseTimestamp: 900_000,
      queryName: domain('chain.example'),
      answerRecords: [
        { rrType: 'A', rdata: target.dstIp, ttl: 60 },
        { rrType: 'AAAA', rdata: target.dstIp, ttl: 90 },
        { rrType: 'TXT', rdata: 'ignored', ttl: 10 }
      ],
      cnameChain: [{ ttl: 30 }],
      evidence: [ref(8)], responseEvidence: ref(9)
    },
    {
      id: 'dns-b', clientIp: '10.0.0.99', responseTimestamp: null,
      queryName: domain('no-time.example'),
      answerRecords: [{ rrType: 'A', rdata: target.dstIp, ttl: 60 }],
      cnameChain: []
    },
    {
      id: 'dns-c', responseTimestamp: 900_000,
      queryName: null,
      answerRecords: [{ rrType: 'A', rdata: target.dstIp, ttl: 60 }]
    },
    {
      id: 'dns-d', responseTimestamp: 900_000,
      queryName: domain('no-records.example'),
      answerRecords: undefined
    }
  ];
  const { attributions, mappingInputs } = correlate([target], { dns });

  const chainA = attributions.find(item => item.domain?.canonical === 'chain.example' && item.evidenceSourceType === 'DNS_A');
  const chainAAAA = attributions.find(item => item.domain?.canonical === 'chain.example' && item.evidenceSourceType === 'DNS_AAAA');
  assert.equal(chainA.confidenceClass, 'Strong_Correlation');
  assert.equal(chainAAAA.confidenceClass, 'Strong_Correlation');
  assert.equal(chainA.evidenceRefs.length, 2);

  const chainMapping = mappingInputs.find(item => item.domain.canonical === 'chain.example' && item.evidenceSourceType === 'DNS_A');
  assert.equal(chainMapping.ttl, 30, 'the shortest CNAME TTL bounds the window');
  assert.equal(chainMapping.effectiveTtl, 30);
  assert.equal(chainMapping.observationWindowStart, 900_000);
  assert.equal(chainMapping.observationWindowEnd, 900_000 + 30e6);

  const noTime = attributions.find(item => item.domain?.canonical === 'no-time.example');
  assert.equal(noTime.confidenceClass, 'Weak_Correlation');
  assert.match(noTime.confidenceExplanation, /same Internal_Host/);
  assert.match(noTime.confidenceExplanation, /outside the TTL-bounded observation window/);
  assert.equal(noTime.ttlWindowValid, false);

  assert.equal(attributions.filter(item => item.domain?.canonical === 'chain.example').length, 2);
  assert.ok(!attributions.some(item => item.domain?.canonical === 'no-records.example'));
  assert.equal(attributions.length, 3);
});

test('flows without usable evidence are Unverified and preserve audit fields', () => {
  const emptyFlow = flow({ id: 'flow-empty', srcIp: '10.0.0.9', internalHost: undefined, dstIp: '203.0.113.50', timestamp: null });
  const { attributions, assignments } = correlate([emptyFlow], {
    tls: [{ ...emptyFlow, id: 'tls-no-sni', sni: { kind: 'Encrypted', reason: 'ECH' } }],
    http: [{ ...emptyFlow, id: 'http-no-host', hostValue: null }],
    dns: [{ id: 'dns-other', answerRecords: [{ rrType: 'A', rdata: '203.0.113.51', ttl: 60 }] }]
  });

  assert.equal(attributions.length, 1);
  const attribution = attributions[0];
  assert.equal(attribution.domain, null);
  assert.equal(attribution.internalHost, '10.0.0.9');
  assert.equal(attribution.confidenceClass, 'Unverified');
  assert.equal(attribution.directHostEvidence, false);
  assert.equal(attribution.ttlWindowValid, false);
  assert.equal(attribution.evidenceSourceType, null);
  assert.equal(assignments[0].assignedClass, 'Unverified');
  assert.deepEqual(assignments[0].dnsObservationIds, []);
  assert.deepEqual(assignments[0].directEvidenceIds, []);

  assert.deepEqual(correlate([], {}), { attributions: [], assignments: [], mappingInputs: [] });
});
