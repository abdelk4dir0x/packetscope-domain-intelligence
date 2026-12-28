import test from 'node:test'; import assert from 'node:assert/strict'; import { detect } from '../src/detection.js';
const domain = canonical => ({ canonical, original: canonical, unicodeForm: null });
const state = ({ mappings = [], dns = [], flows = [], tls = [], http = [], httpResponses = [] } = {}) => ({ mappings: new Map(mappings.map((m,i)=>[String(i),m])), dns, flows, tls, http, httpResponses });
const has = (findings, id) => findings.some(x => x.ruleId === id);

test('no-preceding-DNS respects prior DNS, mid-session and preexisting controls', () => {
  const flow={id:'f',dstIp:'8.8.8.8',dstPort:443,timestamp:100}; assert.equal(has(detect(state({flows:[flow]})),'no-preceding-dns'),true);
  const dns={clientIp:'h',responseTimestamp:50,answerRecords:[{rdata:'8.8.8.8',ttl:60}]}; assert.equal(has(detect(state({flows:[flow],dns:[dns]})),'no-preceding-dns'),false);
  assert.equal(has(detect(state({flows:[flow]}),{captureStartedMidSession:true}),'no-preceding-dns'),false);
  const broadcast={id:'dhcp',srcIp:'0.0.0.0',internalHost:'0.0.0.0',dstIp:'255.255.255.255',srcPort:68,dstPort:67,protocol:'UDP',timestamp:200};
  assert.equal(has(detect(state({flows:[broadcast]})),'no-preceding-dns'),false,'DHCP broadcast is not a unicast connection');
  assert.equal(has(detect(state({flows:[{...flow,dstIp:'239.255.255.250'}]})),'no-preceding-dns'),false,'multicast is not a unicast connection');
});
test('DGA, blocklist, DoT and DoH rules provide deterministic indicators', () => {
  const m={domain:domain('xqzlkjhgfdsa987.com'),ipAddress:'9.9.9.9'};
  const dot=detect(state({mappings:[m],flows:[{id:'dot',dstIp:'9.9.9.9',dstPort:853,timestamp:1}]}),{knownDohResolvers:['9.9.9.9'],blocklist:['9.9.9.9']});
  for(const id of ['dga-like-domain','blocklist-match','dot-likely'])assert.equal(has(dot,id),true);
  assert.equal(has(dot,'doh-likely'),false,'DoT port 853 must not be mislabeled as DoH');
  assert.ok(dot.every(x=>x.isIndicatorOnly));
  const doh=detect(state({flows:[{id:'doh',dstIp:'9.9.9.9',dstPort:443,timestamp:1}]}),{knownDohResolvers:['9.9.9.9']});
  assert.equal(has(doh,'doh-likely'),true);
  assert.equal(has(doh,'dot-likely'),false);
});
test('tunneling excludes DKIM and NXDOMAIN fires on threshold within the window', () => {
  const long='x'.repeat(55)+'.example.com';const records=Array.from({length:10},(_,i)=>({queryName:domain(`${i}.${long}`),queryType:16,responseTimestamp:i}));assert.equal(has(detect(state({dns:records})),'dns-tunneling-indicator'),true);
  const dkim=Array.from({length:10},(_,i)=>({queryName:domain(`x._domainkey.example.com`),queryType:16,responseTimestamp:i}));assert.equal(has(detect(state({dns:dkim})),'dns-tunneling-indicator'),false);
  const nx=Array.from({length:20},(_,i)=>({clientIp:'h',responseCode:'NXDOMAIN',responseTimestamp:i*(300e6/19)}));assert.equal(has(detect(state({dns:nx})),'excessive-nxdomain-rate'),true);
  assert.equal(has(detect(state({dns:nx.slice(0,19)})),'excessive-nxdomain-rate'),false);
  const burst=Array.from({length:20},(_,i)=>({clientIp:'h',responseCode:'NXDOMAIN',responseTimestamp:i*5e6}));assert.equal(has(detect(state({dns:burst})),'excessive-nxdomain-rate'),true,'a 95 second burst still exceeds the rate threshold');
});
test('DGA findings are grouped per host and cite query and response packets', () => {
  const query = { packetNumber: 8, byteOffset: 0, captureTimestamp: 10, layerOffset: 0, layerLength: 40 };
  const response = { packetNumber: 9, byteOffset: 0, captureTimestamp: 10, layerOffset: 0, layerLength: 40 };
  const findings = detect(state({
    dns: [{
      id: 'dns-1', queryName: domain('05g1x3j1l7r8.com'), queryType: 1, clientIp: '192.168.1.130',
      responseCode: 'NXDOMAIN', queryTimestamp: 10, responseTimestamp: 10,
      queryEvidence: query, responseEvidence: response
    }]
  }));
  const dga = findings.find(item => item.ruleId === 'dga-like-domain');
  assert.ok(dga, 'NXDOMAIN DGA names must be evaluated even without a mapping');
  assert.equal(dga.id, 'dga-like-domain:192.168.1.130');
  assert.deepEqual(dga.affectedHosts, ['192.168.1.130']);
  assert.equal(dga.affectedDomains.length, 1);
  assert.equal(dga.affectedDomains[0].canonical, '05g1x3j1l7r8.com');
  assert.equal(dga.timestamp, 10);
  assert.deepEqual(dga.evidenceRefs, [response, query]);
  assert.match(dga.description, /queried 1 domains whose names match structural patterns; none resolved/);

  const grouped = detect(state({
    dns: [
      { id: 'dns-a', queryName: domain('05g1x3j1l7r8.com'), responseCode: 'NXDOMAIN', responseTimestamp: 10, clientIp: '192.168.1.130' },
      { id: 'dns-b', queryName: domain('1w103dgdzvgp.com'), responseCode: 'NXDOMAIN', responseTimestamp: 11, clientIp: '192.168.1.130' }
    ]
  })).filter(item => item.ruleId === 'dga-like-domain');
  assert.equal(grouped.length, 1, 'one host yields one grouped DGA finding');
  assert.equal(grouped[0].affectedDomains.length, 2);
  assert.match(grouped[0].description, /queried 2 domains whose names match structural patterns; none resolved/);

  const short = detect(state({
    dns: [{ id: 'dns-2', queryName: domain('nx0.example'), responseCode: 'NXDOMAIN', responseTimestamp: 1 }]
  }));
  assert.equal(has(short, 'dga-like-domain'), false, 'short labels need the full resolved-name threshold');
});

test('detection handles very large finding groups without stack overflow', () => {
  const dns = Array.from({ length: 60_000 }, (_, index) => ({
    id: `dns-${index}`,
    queryName: domain(`host${index}.example.net`),
    clientIp: '10.0.0.9',
    responseTimestamp: 1_000_000 + index * 1_000,
    answerRecords: [{ rrType: 'A', rdata: '9.9.9.9', ttl: 60 }]
  }));
  const findings = detect(state({ dns }));
  const rare = findings.find(finding => finding.ruleId === 'rare-first-seen-domain');
  assert.ok(rare);
  assert.equal(rare.affectedDomains.length, 60_000);
});

test('brute-force detections use parsed 401/403 response statuses', () => {
  const attempts = Array.from({ length: 50 }, (_, index) => ({
    id: `req${index}`, srcIp: 'attacker', dstIp: 'server', srcPort: 40000 + index, dstPort: 80,
    method: 'POST', path: '/login', hostValue: 'www.example.com',
    captureTimestamp: index * 1e6, evidence: [{ packetNumber: index + 1 }]
  }));
  const responses = Array.from({ length: 50 }, (_, index) => ({
    id: `res${index}`, srcIp: 'server', dstIp: 'attacker', srcPort: 80, dstPort: 40000 + index,
    statusCode: 401, captureTimestamp: index * 1e6, evidence: [{ packetNumber: 1000 + index }]
  }));
  const finding = detect(state({ http: attempts, httpResponses: responses }))
    .find(item => item.ruleId === 'brute-force-login-indicator');
  assert.ok(finding);
  assert.equal(finding.failedStatuses, 50);
  assert.match(finding.description, /50 401\/403 responses/);
  assert.equal(finding.evidenceRefs.some(ref => ref.packetNumber === 1000), true);
});

test('configured suppressions remove matching findings from future analyses', () => {
  const input = state({
    mappings: [{ domain: domain('bad.example'), ipAddress: '9.9.9.9' }],
    flows: [{ id: 'f', dstIp: '9.9.9.9', dstPort: 853, timestamp: 1 }]
  });
  assert.equal(has(detect(input), 'dot-likely'), true);
  const suppressed = detect(input, { suppressions: ['dot-likely|||9.9.9.9'] });
  assert.equal(has(suppressed, 'dot-likely'), false);
  assert.equal(has(suppressed, 'rare-first-seen-domain'), true, 'unrelated findings remain');
});

test('stealth rules report ECH, DoH-looking names, and interactive sessions', () => {
  const tls = [
    { id: 'ech', srcIp: 'h', dstIp: '1.2.3.4', dstPort: 443, sni: { kind: 'Encrypted', outerName: 'public.example' }, captureTimestamp: 1, evidence: [{ packetNumber: 1 }] },
    { id: 'doh', srcIp: 'h', dstIp: '5.6.7.8', dstPort: 443, sni: { kind: 'Present', name: 'doh.resolver.example' }, captureTimestamp: 2, evidence: [{ packetNumber: 2 }] }
  ];
  const findings = detect(state({ tls }), { knownDohResolvers: [] });
  assert.equal(has(findings, 'encrypted-client-hello-used'), true);
  assert.equal(has(findings, 'possible-doh-sni'), true);
  assert.ok(findings.find(item => item.ruleId === 'encrypted-client-hello-used').severity === 'Info');

  const chatty = Array.from({ length: 25 }, (_, index) => ({
    id: `f${index}`, srcIp: 'h', dstIp: '9.9.9.9', dstPort: 4444,
    protocol: 'TCP', timestamp: index * 1e6, packetCount: 3
  }));
  const interactive = detect(state({ flows: chatty }));
  const finding = interactive.find(item => item.ruleId === 'interactive-remote-session');
  assert.ok(finding);
  assert.equal(finding.affectedIps[0], '9.9.9.9');
});

test('beacon needs minimum count and a regular interval', () => {
 const m={domain:domain('beacon.example'),ipAddress:'4.4.4.4'}; const flows=Array.from({length:10},(_,i)=>({id:String(i),internalHost:'host',dstIp:'4.4.4.4',timestamp:i*400e6}));assert.equal(has(detect(state({mappings:[m],flows})),'beaconing-indicator'),true);assert.equal(has(detect(state({mappings:[m],flows:flows.slice(0,9)})),'beaconing-indicator'),false);
});

test('baseline victim names do not downgrade behavioural attack findings', () => {
  const attempts = Array.from({ length: 50 }, (_, index) => ({
    id: `req${index}`, srcIp: '198.51.100.7', dstIp: '10.0.0.9', srcPort: 40000 + index, dstPort: 80,
    method: 'POST', path: '/admin/login', hostValue: 'www.example.com',
    captureTimestamp: index * 1e6, evidence: [{ packetNumber: index + 1 }]
  }));
  const responses = Array.from({ length: 50 }, (_, index) => ({
    id: `res${index}`, srcIp: '10.0.0.9', dstIp: '198.51.100.7', srcPort: 80, dstPort: 40000 + index,
    statusCode: 401, captureTimestamp: index * 1e6, evidence: [{ packetNumber: 1000 + index }]
  }));
  const brute = detect(state({ http: attempts, httpResponses: responses }), { baseline: ['www.example.com'] })
    .find(item => item.ruleId === 'brute-force-login-indicator');
  assert.ok(brute);
  assert.equal(brute.severity, 'High', 'a baseline victim must not downgrade credential brute force');

  const probes = [
    { id: 'p1', srcIp: '198.51.100.8', dstIp: '10.0.0.9', srcPort: 40001, dstPort: 80, method: 'GET', path: '/../../etc/passwd', hostValue: 'www.example.com', captureTimestamp: 1, evidence: [{ packetNumber: 1 }] },
    { id: 'p2', srcIp: '198.51.100.8', dstIp: '10.0.0.9', srcPort: 40002, dstPort: 80, method: 'GET', path: '/.git/config', hostValue: 'www.example.com', captureTimestamp: 2, evidence: [{ packetNumber: 2 }] }
  ];
  const web = detect(state({ http: probes }), { baseline: ['www.example.com'] })
    .find(item => item.ruleId === 'web-attack-probe-indicator');
  assert.ok(web);
  assert.equal(web.severity, 'Medium', 'a baseline victim must not downgrade web-attack probes');

  const basic = {
    id: 'auth', srcIp: '10.0.0.5', dstIp: '10.0.0.9', srcPort: 50000, dstPort: 80,
    hostValue: 'intranet.example', hasBasicAuthorization: true, captureTimestamp: 1
  };
  const credentials = detect(state({ http: [basic] }), { baseline: ['intranet.example'] })
    .find(item => item.ruleId === 'cleartext-credentials-indicator');
  assert.ok(credentials);
  assert.equal(credentials.severity, 'Medium', 'a baseline victim must not downgrade cleartext credentials');
});

test('blocklist IP-only matches name the address in the description', () => {
  const dns = [{
    id: 'dns-1', queryName: domain('ok.example'), queryType: 1, responseCode: 'NOERROR',
    clientIp: '10.0.0.5', responseTimestamp: 1,
    answerRecords: [{ rrType: 'A', rdata: '203.0.113.66', ttl: 60 }]
  }];
  const finding = detect(state({ dns }), { blocklist: ['203.0.113.66'] })
    .find(item => item.ruleId === 'blocklist-match');
  assert.ok(finding);
  assert.match(finding.description, /Observed 203\.0\.113\.66 matches/u);
  assert.doesNotMatch(finding.description, /Observed\s{2,}matches/u);
});

test('blocklist IP-only hits merge answer-only sightings into the sole observed name', () => {
  const name = 'ng22c07p4mahj6oe.com';
  const mappings = [{ domain: domain(name), ipAddress: '203.0.113.66', evidenceRefs: [] }];
  const dns = [{
    id: 'dns-1', queryName: domain(name), queryType: 1, responseCode: 'NOERROR',
    clientIp: '10.0.0.5', responseTimestamp: 1,
    answerRecords: [{ rrType: 'A', rdata: '203.0.113.66', ttl: 60 }]
  }];
  const matches = detect(state({ mappings, dns }), { blocklist: ['203.0.113.66'] })
    .filter(item => item.ruleId === 'blocklist-match');
  assert.equal(matches.length, 1, 'the same IOC must not appear once with and once without its name');
  assert.equal(matches[0].id, `blocklist-match:${name}|203.0.113.66`);
  assert.equal(matches[0].occurrences, 2);
  assert.deepEqual(matches[0].affectedDomains.map(entry => entry.canonical), [name]);
});

test('beaconing escalates only with Medium-or-higher corroboration', () => {
  const host = '10.0.0.5';
  const flows = Array.from({ length: 10 }, (_, index) => ({
    id: `b${index}`, srcIp: host, internalHost: host, dstIp: '203.0.113.10', dstPort: 443,
    protocol: 'TCP', timestamp: index * 400e6
  }));
  const rare = [{
    id: 'rare', queryName: domain('unrelated.example'), clientIp: host, responseCode: 'NOERROR',
    responseTimestamp: 1, answerRecords: []
  }];
  const infoOnly = detect(state({ flows, dns: rare })).find(item => item.ruleId === 'beaconing-indicator');
  assert.ok(infoOnly);
  assert.equal(infoOnly.severity, 'Medium', 'Info-level context must not escalate beaconing');

  const nxdomain = Array.from({ length: 20 }, (_, index) => ({
    id: `nx${index}`, queryName: domain(`missing${index}.example`), clientIp: host,
    responseCode: 'NXDOMAIN', responseTimestamp: index * 5e6, answerRecords: []
  }));
  const corroborated = detect(state({ flows, dns: nxdomain })).find(item => item.ruleId === 'beaconing-indicator');
  assert.ok(corroborated);
  assert.equal(corroborated.severity, 'High', 'a Medium indicator on the same host escalates beaconing');
});

test('possible-doh-sni is suppressed when doh-likely covers the same flow', () => {
  const flow = { id: 'flow-1', srcIp: '10.0.0.5', dstIp: '9.9.9.9', dstPort: 443, timestamp: 1 };
  const tls = [{
    id: 'tls-1', srcIp: '10.0.0.5', srcPort: 50000, dstIp: '9.9.9.9', dstPort: 443,
    flowId: 'flow-1', sni: { kind: 'Present', name: 'dns.google' }, captureTimestamp: 1
  }];
  const findings = detect(state({ flows: [flow], tls }), { knownDohResolvers: ['9.9.9.9'] });
  assert.equal(has(findings, 'doh-likely'), true);
  assert.equal(has(findings, 'possible-doh-sni'), false, 'the same flow must not be reported twice');

  const unrelated = detect(state({ tls: [{ ...tls[0], flowId: 'flow-2', dstIp: '198.51.100.9' }] }), { knownDohResolvers: ['9.9.9.9'] });
  assert.equal(has(unrelated, 'possible-doh-sni'), true, 'unrelated DoH-looking names remain visible');
});
