import test from 'node:test';
import assert from 'node:assert/strict';
import { detect, punycodeLookalike } from '../src/detection.js';
import { normalizeDomain, normalizeHttpHost, normalizeHttpHostOrNull, normalizeOrNull, escapeHtml, csvCell } from '../src/normalize.js';

const domain = canonical => ({ canonical, original: canonical, unicodeForm: null });
const state = ({ mappings = [], dns = [], flows = [], tls = [], http = [] } = {}) => ({
  mappings: new Map(mappings.map((mapping, index) => [String(index), mapping])),
  dns, flows, tls, http
});
const has = (findings, ruleId) => findings.some(finding => finding.ruleId === ruleId);

test('normalizer exposes canonical, Unicode, and safe rendering forms', () => {
  assert.deepEqual(normalizeDomain('ExAmPlE.COM.').value, {
    canonical: 'example.com', original: 'ExAmPlE.COM.', unicodeForm: null
  });
  assert.deepEqual(normalizeDomain('BÜCHER.example').value, {
    canonical: 'xn--bcher-kva.example', original: 'BÜCHER.example', unicodeForm: 'BÜCHER.example'
  });
  assert.deepEqual(normalizeDomain('mail.BÜCHER.example').value, {
    canonical: 'mail.xn--bcher-kva.example',
    original: 'mail.BÜCHER.example',
    unicodeForm: 'mail.BÜCHER.example'
  });
  assert.equal(normalizeDomain('xn--bcher-kva.example').value.unicodeForm, 'bücher.example');
  assert.equal(normalizeDomain('a..b').error.reason, 'empty label');
  assert.equal(normalizeDomain(`${'a'.repeat(64)}.example`).error.reason, 'label exceeds 63 characters');
  assert.equal(normalizeDomain(`${'a'.repeat(250)}.com`).error.reason, 'domain exceeds 253 characters');
  assert.equal(normalizeDomain('bad\u0001name').error.reason, 'contains control character');
  assert.equal(normalizeDomain('bad\u200bname').error.reason, 'contains an IDNA mapping-only character');
  assert.equal(normalizeDomain('bad name.example').error.reason, 'invalid label characters');
  assert.equal(normalizeDomain('xn--.example').error.reason, 'invalid Punycode label');

  for (const name of [
    '_dmarc.example', '_tcp.example', 'host.local', 'svc.internal',
    '1.0.0.10.in-addr.arpa', 'b.8.b.d.0.1.0.0.2.ip6.arpa'
  ]) {
    assert.equal(normalizeDomain(name).value.canonical, name, `${name} is accepted unchanged`);
  }

  assert.deepEqual(normalizeOrNull('EXAMPLE.COM.'), { canonical: 'example.com', original: 'EXAMPLE.COM.', unicodeForm: null });
  assert.equal(normalizeOrNull('bad\0name'), null);

  // Host/:authority ports are connection context, not part of the domain.
  assert.equal(normalizeHttpHost('Example.COM:8080').value.canonical, 'example.com');
  assert.equal(normalizeHttpHost('example.com.:443').value.canonical, 'example.com');
  assert.equal(normalizeHttpHostOrNull('[2001:db8::1]:443'), null, 'IPv6 literals are not domains');
  assert.equal(normalizeHttpHostOrNull('example.com:notaport'), null);

  assert.equal(escapeHtml(`<script>&"'\u0000`), '&lt;script&gt;&amp;&quot;&#39;');
  assert.equal(csvCell('=1+1'), '"\'=1+1"');
  assert.equal(csvCell('+1'), '"\'+1"');
  assert.equal(csvCell('-1'), '"\'-1"');
  assert.equal(csvCell('@cmd'), '"\'@cmd"');
  assert.equal(csvCell('\tvalue'), "\"'\tvalue\"");
  assert.equal(csvCell('\rvalue'), "\"'\rvalue\"");
  assert.equal(csvCell('quote"here'), '"quote""here"');
  assert.equal(csvCell(null), '""');
});

test('DoH endpoint names are matched against TLS SNI and HTTP Host', () => {
  const base = {
    id: 'flow-doh', srcIp: '10.0.0.5', srcPort: 40_000, dstIp: '203.0.113.5',
    dstPort: 443, internalHost: '10.0.0.5', timestamp: 1
  };
  const tls = [{ ...base, sni: { kind: 'Present', name: 'dns.google' } }];
  const http = [{ ...base, hostValue: 'dns.google' }];
  const findings = detect(state({ flows: [base], tls, http }), { knownDohEndpoints: ['', 'dns.google'] });
  assert.equal(has(findings, 'doh-likely'), true);
  assert.match(findings.find(finding => finding.ruleId === 'doh-likely').description, /configured DoH endpoint name/);

  const resolverFindings = detect(state({ flows: [base] }), { knownDohResolvers: ['203.0.113.5'] });
  assert.match(resolverFindings.find(finding => finding.ruleId === 'doh-likely').description, /configured DoH resolver address/);

  const noMatch = detect(state({ flows: [base], tls: [{ ...base, sni: { kind: 'Present', name: 'example.com' } }] }), {
    knownDohEndpoints: ['dns.google']
  });
  assert.equal(has(noMatch, 'doh-likely'), false);
});

test('hash-address allowlisting evaluates 24+ character hex and base32 labels', () => {
  const hex = '0123456789abcdef0123456789abcdef';
  const base32 = 'abcdefghijklmnopqrstuvwxyz234567';
  const mappings = [
    { domain: domain(`${hex}.example.com`), ipAddress: '9.9.9.9' },
    { domain: domain(`${base32}.example.com`), ipAddress: '9.9.9.10' },
    { domain: domain(`${hex}.com`), ipAddress: '9.9.9.11' }
  ];

  assert.equal(has(detect(state({ mappings })), 'dga-like-domain'), false);
  const allowlisted = detect(state({ mappings }), { hashAddressDomains: ['example.com'] });
  assert.equal(has(allowlisted, 'dga-like-domain'), false);
  assert.equal(has(detect(state({ mappings }), { hashAddressDomains: ['short'] }), 'dga-like-domain'), false);
});

test('punycode lookalike detection covers mixed scripts, skeletons, and edit distance', () => {
  assert.equal(punycodeLookalike('example.com', {}), false);
  assert.equal(punycodeLookalike('xn--pple-43d.com', {}), true, 'Cyrillic/Latin mixed script');
  assert.equal(punycodeLookalike('xn--fsq.com', {}), false, 'non-Latin skeleton is empty');
  assert.equal(punycodeLookalike('xn--.example', {}), false, 'invalid Punycode');
  assert.equal(punycodeLookalike('xn--bcher-kva.example', { lookalikeTargets: ['bcher'] }), true);
  assert.equal(punycodeLookalike('xn--bcher-kva.example', { lookalikeTargets: ['bch3r'], lookalikeMaxDistance: 1 }), true);
  assert.equal(punycodeLookalike('xn--bcher-kva.example', { lookalikeTargets: ['orange'], lookalikeMaxDistance: 1 }), false);

  const mapping = { domain: domain('xn--pple-43d.com'), ipAddress: '9.9.9.11', evidenceRefs: [] };
  assert.equal(has(detect(state({ mappings: [mapping] })), 'punycode-idn-lookalike'), true);
  assert.equal(has(detect(state({ mappings: [mapping] }), { allowlist: ['xn--pple-43d.com'] }), 'punycode-idn-lookalike'), false);
});

test('baseline and allowlist configuration suppress expected detections', () => {
  const mapping = { domain: domain('baseline.example'), ipAddress: '9.9.9.12', evidenceRefs: [] };
  const absent = detect(state({ mappings: [mapping] }), { baseline: new Set(['other.example']), baselineName: 'known.txt' });
  const absentFinding = absent.find(finding => finding.ruleId === 'rare-first-seen-domain');
  assert.match(absentFinding.description, /absent from loaded baseline \(file: known.txt\)/);

  assert.equal(has(detect(state({ mappings: [mapping] }), { baseline: new Set(['baseline.example']) }), 'rare-first-seen-domain'), false);

  const dga = { domain: domain('xqzlkjhgfdsa987.com'), ipAddress: '9.9.9.16', evidenceRefs: [] };
  assert.equal(has(detect(state({ mappings: [dga] })), 'dga-like-domain'), true);
  assert.equal(has(detect(state({ mappings: [dga] }), { allowlist: ['xqzlkjhgfdsa987.com'] }), 'dga-like-domain'), false);
  assert.equal(has(detect(state({ mappings: [dga] }), { popularDomains: ['xqzlkjhgfdsa987.com'] }), 'dga-like-domain'), false);
});

test('blocklist matches exact domains, wildcards, and IP addresses once', () => {
  const mappings = [
    { domain: domain('bad.example'), ipAddress: '9.9.9.13', evidenceRefs: [] },
    { domain: domain('bad.example'), ipAddress: '9.9.9.13', evidenceRefs: [] },
    { domain: domain('wild.example'), ipAddress: '9.9.9.14', evidenceRefs: [] },
    { domain: domain('ip.example'), ipAddress: '9.9.9.15', evidenceRefs: [] }
  ];
  const findings = detect(state({ mappings }), {
    blocklist: ['bad.example', '*.wild.example', '9.9.9.15', '   ']
  });
  const blocklistFindings = findings.filter(finding => finding.ruleId === 'blocklist-match');
  assert.equal(blocklistFindings.length, 3);
  assert.deepEqual(blocklistFindings.map(finding => finding.id.replace('blocklist-match:', '')).sort(), [
    'bad.example|9.9.9.13', 'ip.example|9.9.9.15', 'wild.example|9.9.9.14'
  ]);
});

test('no-preceding-DNS exempts resolver, internal, and preexisting flows', () => {
  const external = { id: 'f1', dstIp: '203.0.113.20', dstPort: 443, timestamp: 100 };
  assert.equal(has(detect(state({ flows: [external] })), 'no-preceding-dns'), true);
  assert.equal(has(detect(state({ flows: [{ ...external, dstPort: 53 }] })), 'no-preceding-dns'), false);
  assert.equal(has(detect(state({ flows: [{ ...external, srcPort: 5353 }] })), 'no-preceding-dns'), false);
  assert.equal(has(detect(state({ flows: [external] }), { internalCIDR: ['203.0.113.0/24'] }), 'no-preceding-dns'), false);
  assert.equal(has(detect(state({ flows: [{ ...external, dstIp: null }] })), 'no-preceding-dns'), false);
  assert.equal(has(detect(state({ flows: [{ ...external, preexistingSynAck: true }] })), 'no-preceding-dns'), false);
  assert.equal(has(detect(state({ flows: [{ ...external, establishedBeforeCapture: true }] })), 'no-preceding-dns'), false);

  const laterAnswer = { clientIp: 'h', responseTimestamp: 200, answerRecords: [{ rrType: 'A', rdata: '203.0.113.20', ttl: 60 }] };
  assert.equal(has(detect(state({ flows: [external], dns: [laterAnswer] })), 'no-preceding-dns'), true);
  const earlierAnswer = { ...laterAnswer, responseTimestamp: 50 };
  assert.equal(has(detect(state({ flows: [external], dns: [earlierAnswer] })), 'no-preceding-dns'), false);
  assert.equal(has(detect(state({ flows: [{ ...external, timestamp: null }], dns: [laterAnswer] })), 'no-preceding-dns'), false);
});

test('tunneling requires multiple independent signals and honours allowlists', () => {
  const long = `${'x'.repeat(55)}.example.com`;
  const queries = (name, count = 10, type = 1) => Array.from({ length: count }, (_, index) => ({
    id: `dns-${index}`, queryName: domain(`${index}.${name}`), queryType: type, responseTimestamp: index
  }));

  assert.equal(has(detect(state({ dns: queries(long) })), 'dns-tunneling-indicator'), false, 'long names alone are insufficient');
  assert.equal(has(detect(state({ dns: queries(long, 10, 16) })), 'dns-tunneling-indicator'), true);
  assert.equal(has(detect(state({ dns: queries(long, 10, 16) }), { allowlist: ['example.com'] }), 'dns-tunneling-indicator'), false);
  assert.equal(has(detect(state({ dns: queries(long, 9, 16) })), 'dns-tunneling-indicator'), false, 'minimum query count');

  const spread = Array.from({ length: 10 }, (_, index) => ({
    queryName: domain(`${index}.${long}`), queryType: 16, responseTimestamp: index * 10_000_000_000
  }));
  assert.equal(has(detect(state({ dns: spread })), 'dns-tunneling-indicator'), false, 'queries outside one hour do not group');
});

test('NXDOMAIN and beacon rules ignore incomplete observations', () => {
  const nx = [
    { responseCode: 'NXDOMAIN', clientIp: null, responseTimestamp: 1 },
    { responseCode: 'NXDOMAIN', clientIp: 'h', responseTimestamp: null },
    { responseCode: 'NOERROR', clientIp: 'h', responseTimestamp: 2 }
  ];
  assert.equal(has(detect(state({ dns: nx })), 'excessive-nxdomain-rate'), false);

  const base = { srcIp: '10.0.0.5', internalHost: '10.0.0.5', dstIp: '203.0.113.30' };
  const incompleteFlows = [
    { ...base, id: 'a', timestamp: null },
    { id: 'b', timestamp: 1, dstIp: null },
    { id: 'c', timestamp: 1, srcIp: null, internalHost: null, dstIp: '203.0.113.31' }
  ];
  assert.equal(has(detect(state({ flows: incompleteFlows })), 'beaconing-indicator'), false);

  const regular = Array.from({ length: 10 }, (_, index) => ({ ...base, id: `r${index}`, timestamp: index * 400e6 }));
  const domainless = detect(state({ flows: regular }));
  const beacon = domainless.find(finding => finding.ruleId === 'beaconing-indicator');
  assert.ok(beacon);
  assert.deepEqual(beacon.affectedDomains, []);
  assert.equal(beacon.id, 'beaconing-indicator:10.0.0.5:203.0.113.30');

  // The median/share test tolerates small jitter, while the CV ceiling still
  // rejects a single very long outlier.
  const mildJitter = regular.map((item, index) => ({
    ...item, timestamp: index * 400e6 + (index % 3 === 0 ? 5e6 : 0)
  }));
  assert.equal(has(detect(state({ flows: mildJitter })), 'beaconing-indicator'), true);
  const oneOutlier = regular.map((item, index) => ({ ...item, timestamp: index === 9 ? 100e9 : index * 400e6 }));
  assert.equal(has(detect(state({ flows: oneOutlier })), 'beaconing-indicator'), false);
  // Half irregular gaps fall below the 0.8 regularity share and do not fire.
  const irregular = regular.map((item, index) => ({
    ...item, timestamp: index >= 5 ? 100e9 + index * 700e6 : index * 400e6
  }));
  assert.equal(has(detect(state({ flows: irregular })), 'beaconing-indicator'), false);

  const shortSpan = Array.from({ length: 10 }, (_, index) => ({ ...base, id: `s${index}`, timestamp: index * 10e6 }));
  assert.equal(has(detect(state({ flows: shortSpan })), 'beaconing-indicator'), false);
});
