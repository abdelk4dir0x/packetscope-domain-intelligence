import test from 'node:test';
import assert from 'node:assert/strict';
import {
  detect, dgaIndicators, embeddedTargetLookalike, englishDeviation, punycodeLookalike, registrableLabel
} from '../src/detection.js';

const domain = canonical => ({ canonical, original: canonical, unicodeForm: null });
const state = ({ mappings = [], dns = [], flows = [], tls = [], http = [] } = {}) => ({
  mappings: new Map(mappings.map((mapping, index) => [String(index), mapping])),
  dns, flows, tls, http
});
const has = (findings, ruleId) => findings.some(finding => finding.ruleId === ruleId);

test('detection tolerates empty and sparse state without fabricating findings', () => {
  assert.deepEqual(detect(), []);
  assert.deepEqual(detect({ mappings: null, dns: null, flows: null, tls: null, http: null }), []);
  assert.deepEqual(detect({
    dns: [{}, {}], tls: [{}, {}], http: [{}, {}], flows: [{}, {}]
  }), []);

  const sparseFlows = detect({ flows: [{ id: 'f', dstIp: '203.0.113.7', dstPort: 443 }] });
  const noDns = sparseFlows.find(finding => finding.ruleId === 'no-preceding-dns');
  assert.ok(noDns);
  assert.equal(noDns.timestamp, 0);
  assert.deepEqual(noDns.affectedHosts, []);

  const laterAnswer = detect({
    flows: [{ id: 'f', dstIp: '203.0.113.7', dstPort: 443, timestamp: 5 }],
    dns: [{ responseTimestamp: 1 }]
  });
  assert.equal(has(laterAnswer, 'no-preceding-dns'), true, 'an answer without records cannot suppress the rule');
});

test('domain helper exports handle empty, invalid, and multi-part suffix inputs', () => {
  assert.equal(registrableLabel(''), '');
  assert.equal(registrableLabel('a.co.uk'), 'a');
  assert.equal(registrableLabel('example.com'), 'example');
  assert.equal(registrableLabel('localhost'), 'localhost');

  assert.equal(englishDeviation(''), 0);
  assert.equal(englishDeviation('a'), 0);
  assert.equal(englishDeviation('the'), 0);
  assert.deepEqual(dgaIndicators('', {}), { count: 0, indicators: [] });
  assert.equal(dgaIndicators('xqzlkjhgfdsa987', {}).count >= 3, true);

  assert.equal(punycodeLookalike('xn--pple-43d', {}), true, 'single-label mixed script');
  assert.equal(punycodeLookalike('xn--bcher-kva.example', { lookalikeTargets: [''] }), false);
  assert.equal(punycodeLookalike('xn--bcher-kva.example', { lookalikeTargets: null }), false);
});

test('embedded target lookalikes only flag labels, not legitimate subdomains', () => {
  const config = { lookalikeTargets: ['google', 'whatsapp', 'microsoft', 'adobe', 'example.com'] };
  for (const domain of [
    'clients4.google.com', 'fonts.googleapis.com', 'www.google.com',
    'www.google.com.eg', 'dit.whatsapp.net', 'settings-win.data.microsoft.com',
    'sstats.adobe.com', 'web.whatsapp.com'
  ]) {
    assert.equal(embeddedTargetLookalike(domain, config), null,
      `${domain} is a legitimate first-party subdomain`);
  }
  assert.deepEqual(
    embeddedTargetLookalike('login-example.com.account-verify.test', config),
    { target: 'example.com' },
    'a target embedded inside one label is suspicious'
  );

  const mappings = [
    ...['clients4.google.com', 'www.whatsapp.com'].map(name => ({
      domain: domain(name), ipAddress: '9.9.9.9'
    }))
  ];
  const findings = detect(state({ mappings }), {
    lookalikeTargets: ['google', 'whatsapp'],
    baseline: new Set(['clients4.google.com', 'www.whatsapp.com'])
  });
  assert.equal(has(findings, 'punycode-idn-lookalike'), false);
});

test('domain objects fall back to original text and invalid names stay explainable', () => {
  const originalOnly = detect({
    mappings: [{ domain: { original: 'Original.Example' }, ipAddress: '9.9.9.9' }]
  });
  assert.equal(has(originalOnly, 'rare-first-seen-domain'), true);

  const missingBoth = detect({
    mappings: [{ domain: { canonical: null, original: null }, ipAddress: '9.9.9.9' }]
  });
  assert.ok(Array.isArray(missingBoth));

  const invalid = detect({
    mappings: [{ domain: 'bad name', ipAddress: '9.9.9.9' }]
  });
  const invalidFinding = invalid.find(finding => finding.ruleId === 'rare-first-seen-domain');
  assert.ok(invalidFinding);
  assert.deepEqual(invalidFinding.affectedDomains, [
    { canonical: 'bad name', original: 'bad name', unicodeForm: null }
  ]);
});

test('allowlist configuration supplies every supported source without throwing', () => {
  const mapping = [{ domain: domain('xqzlkjhgfdsa987.com'), ipAddress: '9.9.9.16' }];
  assert.equal(has(detect(state({ mappings: mapping }), {
    allowlist: null, popularDomains: null, hashAddressDomains: null
  }), 'dga-like-domain'), true);
  assert.equal(has(detect(state({ mappings: mapping }), {
    allowlist: [''], popularDomains: [''], baselineAllowed: ['']
  }), 'dga-like-domain'), true);
  assert.equal(has(detect(state({ mappings: mapping }), {
    baselineAllowed: ['xqzlkjhgfdsa987.com']
  }), 'dga-like-domain'), false);
  assert.equal(has(detect(state({ mappings: mapping }), {
    baseline: new Set(['xqzlkjhgfdsa987.com'])
  }), 'dga-like-domain'), false);
  assert.equal(has(detect(state({ mappings: mapping }), {
    hashAddressDomains: ['example.com']
  }), 'dga-like-domain'), true, 'short labels are not hash-address allowlisted');
  assert.equal(has(detect(state({ mappings: mapping }), {
    hashAddressDomains: ['com']
  }), 'dga-like-domain'), true, 'a bare registrable suffix yields no hash label');
});

test('DoT and DoH rules tolerate null configuration and missing timestamps', () => {
  const base = { id: 'flow-1', dstIp: '203.0.113.5', dstPort: 853, srcIp: '10.0.0.5' };
  const findings = detect(state({ flows: [base] }), {
    knownDohResolvers: null, knownDohEndpoints: null
  });
  const dot = findings.find(finding => finding.ruleId === 'dot-likely');
  assert.ok(dot);
  assert.equal(dot.timestamp, 0);
  assert.deepEqual(dot.affectedHosts, ['10.0.0.5']);

  const firstSeenOnly = detect(state({ flows: [{ ...base, timestamp: undefined, firstSeen: 42 }] }));
  assert.equal(firstSeenOnly.find(finding => finding.ruleId === 'dot-likely').timestamp, 42);

  const anonymous = detect(state({ flows: [{ ...base, srcIp: undefined, internalHost: undefined }] }));
  assert.deepEqual(anonymous.find(finding => finding.ruleId === 'dot-likely').affectedHosts, []);
});

test('tunnel detection handles multi-part suffixes, fallback timestamps, and sparse query types', () => {
  const long = `${'x'.repeat(55)}.a.co.uk`;
  const byQueryTimestamp = Array.from({ length: 10 }, (_, index) => ({
    queryName: domain(`${index}.${long}`),
    queryTimestamp: index,
    questions: [{ qtype: index === 0 ? 16 : 1 }]
  }));
  const tunnel = detect(state({ dns: byQueryTimestamp }));
  assert.equal(has(tunnel, 'dns-tunneling-indicator'), true);
  const finding = tunnel.find(item => item.ruleId === 'dns-tunneling-indicator');
  assert.equal(finding.id, 'dns-tunneling-indicator:a.co.uk');

  const noTimestamps = Array.from({ length: 10 }, (_, index) => ({
    queryName: domain(`${index}.${long}`), queryType: 16
  }));
  assert.equal(has(detect(state({ dns: noTimestamps })), 'dns-tunneling-indicator'), true);

  const noQueryType = Array.from({ length: 10 }, (_, index) => ({
    queryName: domain(`${index}.${long}`), responseTimestamp: index
  }));
  assert.equal(has(detect(state({ dns: noQueryType })), 'dns-tunneling-indicator'), false);

  const tooFew = byQueryTimestamp.slice(0, 9);
  assert.equal(has(detect(state({ dns: tooFew })), 'dns-tunneling-indicator'), false);
  assert.equal(has(detect(state({ dns: byQueryTimestamp }), {
    tunnelMinimumQueries: 10, tunnelWindowUs: 1, tunnelNameLength: 10
  }), 'dns-tunneling-indicator'), false, 'queries span more than the configured window');
});

test('rare-domain findings are produced from DNS-only and mapping-only evidence', () => {
  const dnsOnly = detect(state({
    dns: [{ id: 'dns-1', queryName: domain('once.example'), responseTimestamp: 1 }]
  }));
  const finding = dnsOnly.find(item => item.ruleId === 'rare-first-seen-domain');
  assert.ok(finding);
  assert.equal(finding.timestamp, 1, 'DNS-only rare findings carry the observation timestamp');
  assert.deepEqual(finding.affectedDomains, [domain('once.example')]);

  const mappingOnly = detect(state({
    mappings: [{ domain: domain('map.example'), ipAddress: '1.2.3.4', evidenceRefs: [] }]
  }));
  assert.equal(has(mappingOnly, 'rare-first-seen-domain'), true);
  assert.equal(mappingOnly.find(item => item.ruleId === 'rare-first-seen-domain').timestamp, 0);

  const baseline = detect(state({
    mappings: [{ domain: domain('map.example'), ipAddress: '1.2.3.4' }]
  }), { baseline: new Set(['other.example']) });
  assert.match(
    baseline.find(item => item.ruleId === 'rare-first-seen-domain').description,
    /baseline/
  );
});

test('SNI/DNS mismatch covers absent answers, client scoping, and fallback identifiers', () => {
  const tls = [{
    srcIp: '10.0.0.5', srcPort: 40_000, dstIp: '203.0.113.9', dstPort: 443,
    sni: { kind: 'Present', name: 'mismatch.example' },
    evidence: [{ packetNumber: 2, byteOffset: 0, captureTimestamp: 20, layerOffset: 0, layerLength: 10 }]
  }];
  const dns = [{
    id: 'dns-1', clientIp: null, queryName: domain('mismatch.example'), responseTimestamp: 1,
    answerRecords: [{ rrType: 'AAAA', rdata: '2001:db8::1', ttl: 60 }],
    responseEvidence: { packetNumber: 1, byteOffset: 0, captureTimestamp: 10 }
  }];
  const mismatch = detect(state({ tls, dns }));
  const finding = mismatch.find(item => item.ruleId === 'sni-dns-ip-mismatch');
  assert.ok(finding);
  assert.equal(finding.id, 'sni-dns-ip-mismatch:mismatch.example:203.0.113.9');
  assert.equal(finding.timestamp, 0);
  assert.equal(finding.evidenceRefs.length, 2);

  const noAnswers = [{ ...dns[0], answerRecords: [{ rrType: 'CNAME', rdata: 'other.example', ttl: 60 }] }];
  assert.equal(has(detect(state({ tls, dns: noAnswers })), 'sni-dns-ip-mismatch'), false);
  const otherClient = [{ ...dns[0], clientIp: '10.0.0.6' }];
  assert.equal(has(detect(state({ tls, dns: otherClient })), 'sni-dns-ip-mismatch'), false);
  const matched = [{ ...dns[0], answerRecords: [{ rrType: 'A', rdata: '203.0.113.9', ttl: 60 }] }];
  assert.equal(has(detect(state({ tls, dns: matched })), 'sni-dns-ip-mismatch'), false);
  const invalidSni = [{ ...tls[0], sni: { kind: 'Present', name: '' } }];
  assert.equal(has(detect(state({ tls: invalidSni, dns })), 'sni-dns-ip-mismatch'), false);
});

test('SNI/HTTP mismatch uses connection identity, timestamps, and stable fallbacks', () => {
  const tls = [{
    srcIp: '10.0.0.5', srcPort: 40_000, dstIp: '203.0.113.9', dstPort: 443,
    sni: { kind: 'Present', name: 'a.example' }
  }];
  const http = [{
    srcIp: '10.0.0.5', srcPort: 40_000, dstIp: '203.0.113.9', dstPort: 443,
    hostValue: 'b.example', captureTimestamp: 50
  }];
  const findings = detect(state({ tls, http }));
  const finding = findings.find(item => item.ruleId === 'sni-http-host-mismatch');
  assert.ok(finding);
  assert.equal(finding.id, 'sni-http-host-mismatch:10.0.0.5|40000|203.0.113.9|443|0:b.example');
  assert.equal(finding.timestamp, 50);
  assert.deepEqual(finding.affectedDomains.map(item => item.canonical), ['a.example', 'b.example']);

  const equalHost = [{ ...http[0], hostValue: 'a.example' }];
  assert.equal(has(detect(state({ tls, http: equalHost })), 'sni-http-host-mismatch'), false);
  const invalidHost = [{ ...http[0], hostValue: '' }];
  assert.equal(has(detect(state({ tls, http: invalidHost })), 'sni-http-host-mismatch'), false);
  const invalidSni = [{ ...tls[0], sni: { kind: 'Present', name: '' } }];
  assert.equal(has(detect(state({ tls: invalidSni, http })), 'sni-http-host-mismatch'), false);
  const differentFlow = [{ ...http[0], dstPort: 8443 }];
  assert.equal(has(detect(state({ tls, http: differentFlow })), 'sni-http-host-mismatch'), false);
});

test('NXDOMAIN rate needs count within the window and deterministic ordering', () => {
  const repeated = [
    { responseCode: 'NXDOMAIN', clientIp: 'h', responseTimestamp: 10 },
    { responseCode: 'NXDOMAIN', clientIp: 'h', responseTimestamp: 10 },
    { responseCode: 'NXDOMAIN', clientIp: 'h', responseTimestamp: 20 }
  ];
  const findings = detect(state({ dns: repeated }), {
    nxdomainThreshold: 2, nxdomainWindowUs: 10
  });
  const finding = findings.find(item => item.ruleId === 'excessive-nxdomain-rate');
  assert.ok(finding);
  assert.equal(finding.id, 'excessive-nxdomain-rate:h');
  assert.equal(finding.timestamp, 10);

  const burst = [
    { responseCode: 'NXDOMAIN', clientIp: 'h', responseTimestamp: 5 },
    { responseCode: 'NXDOMAIN', clientIp: 'h', responseTimestamp: 6 },
    { responseCode: 'NXDOMAIN', clientIp: 'h', responseTimestamp: 7 }
  ];
  assert.equal(has(detect(state({ dns: burst }), {
    nxdomainThreshold: 3, nxdomainWindowUs: 10
  }), 'excessive-nxdomain-rate'), true, 'a burst shorter than the window still reaches the rate threshold');
  assert.equal(has(detect(state({ dns: burst.slice(0, 2) }), {
    nxdomainThreshold: 3, nxdomainWindowUs: 10
  }), 'excessive-nxdomain-rate'), false);
});

test('beaconing handles minimal groups, mapped domains, and skipped mappings', () => {
  const pair = [
    { internalHost: 'h', dstIp: '4.4.4.4', timestamp: 0 },
    { internalHost: 'h', dstIp: '4.4.4.4', timestamp: 100 }
  ];
  assert.equal(has(detect(state({ flows: pair }), {
    beaconMinimum: 2, beaconSpanUs: 1
  }), 'beaconing-indicator'), false, 'two observations yield one gap');

  const triple = Array.from({ length: 3 }, (_, index) => ({
    internalHost: 'h', dstIp: '4.4.4.4', timestamp: index * 100
  }));
  const findings = detect(state({
    flows: triple,
    mappings: [
      { domain: domain('ignored.example'), ipAddress: '' },
      { domain: domain('beacon.example'), ipAddress: '4.4.4.4' }
    ]
  }), { beaconMinimum: 3, beaconSpanUs: 1 });
  const beacon = findings.find(item => item.ruleId === 'beaconing-indicator');
  assert.ok(beacon);
  assert.equal(beacon.id, 'beaconing-indicator:h:beacon.example');
  assert.deepEqual(beacon.affectedDomains, [domain('beacon.example')]);
});

test('blocklist matching handles IP-only, missing addresses, and empty lists', () => {
  const mappings = [
    { domain: '', ipAddress: '9.9.9.9', evidenceRefs: [{ packetNumber: 1, byteOffset: 0, captureTimestamp: 1 }] },
    { domain: domain('missing-ip.example'), evidenceRefs: [] }
  ];
  const findings = detect(state({ mappings }), { blocklist: ['9.9.9.9'] });
  const matches = findings.filter(item => item.ruleId === 'blocklist-match');
  assert.equal(matches.length, 1);
  assert.equal(matches[0].id, 'blocklist-match:|9.9.9.9');
  assert.equal(matches[0].evidenceRefs.length, 1);
  assert.equal(matches[0].evidenceRefs[0].layerOffset, undefined);

  assert.equal(has(detect(state({ mappings }), { blocklist: null }), 'blocklist-match'), false);
  assert.equal(has(detect(state({ mappings }), { blocklist: [] }), 'blocklist-match'), false);
});
