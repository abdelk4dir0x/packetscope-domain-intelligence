import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  buildStoryline, containsIpAddress, consolidateRepeats, destinationForFlow, formatTimestamp,
  optionsFromConfig, redactDestinationIps, safeDestinationName
} from '../src/storyline.js';
import {
  isMediaContentType, matchService, mediaKeyFor, registrableDomain, serviceCatalog, serviceForPort
} from '../src/services.js';
import { canonicalJson } from '../src/models.js';
import { analyze } from '../src/pipeline.js';
import { configFromSettings, defaultSettings, validateSettings } from '../src/ui-server/settings.js';
import { writePcap, ethernet, ipv4, udp, tcp, dnsQuery, dnsResponse, httpRequest } from '../src/generator.js';

const ref = number => ({
  packetNumber: number, byteOffset: 0, captureTimestamp: 1_700_000_000_000_000 + number * 1000,
  layerOffset: 0, layerLength: 16
});

function flow(id, sourceIp, sourcePort, destinationIp, destinationPort, firstSeen, lastSeen, bytes = 0) {
  return {
    id, srcIp: sourceIp, srcPort: sourcePort, dstIp: destinationIp, dstPort: destinationPort,
    protocol: 'TCP', internalHost: sourceIp, firstSeen, lastSeen, timestamp: firstSeen,
    bytesSent: bytes, bytesReceived: bytes, packetCount: 2,
    packetNumbers: [Number(id.split('-')[1])], evidenceRefs: [ref(Number(id.split('-')[1]))]
  };
}

function attribution(number, domain, flowId, confidenceClass = 'Direct_Observation') {
  return {
    id: `flowattr-${number}`, domain: { canonical: domain }, ipAddress: '203.0.113.9', flowId,
    confidenceClass, evidenceSourceType: 'TLS_SNI', evidenceRefs: [ref(number)]
  };
}

function observation(number, sourceIp, sourcePort, destinationIp, destinationPort, host, path, method = 'GET', extra = {}) {
  return {
    id: `http-${number}`, srcIp: sourceIp, srcPort: sourcePort, dstIp: destinationIp,
    dstPort: destinationPort, connectionInstance: 0, hostValue: host, method, path,
    evidence: [ref(number)], captureTimestamp: 1_700_000_000_000_000 + number * 1000, ...extra
  };
}

function baseEventForTest(host, type, destinationName, index) {
  return {
    id: `event-${index}`, host, sourceIp: host, type, serviceId: 'web', serviceLabel: 'Web service',
    category: 'Web browsing', destinationName, destinationConfidence: 'Direct_Observation',
    timestamp: 1_700_000_000_000_000 + index * 1_000_000,
    endTimestamp: 1_700_000_000_000_000 + index * 1_000_000,
    bytesSent: 0, bytesReceived: 0, count: 1, summary: `Sent 1 short message to ${destinationName}.`,
    detail: {}, evidenceRefs: [], findingIds: []
  };
}

function database() {
  return {
    flows: [
      flow('flow-1', '10.30.10.31', 50001, '203.0.113.9', 443, 1_700_000_000_000_000, 1_700_000_010_000_000, 5_000_000),
      flow('flow-2', '10.30.10.31', 50002, '203.0.113.10', 443, 1_700_000_011_000_000, 1_700_000_133_000_000, 22_000_000),
      flow('flow-3', '10.30.10.31', 50003, '203.0.113.11', 443, 1_700_000_270_000_000, 1_700_000_400_000_000, 18_000_000),
      flow('flow-4', '10.30.10.31', 50004, '203.0.113.12', 443, 1_700_000_550_000_000, 1_700_000_560_000_000, 200_000),
      flow('flow-5', '10.30.10.32', 50005, '203.0.113.13', 80, 1_700_001_000_000_000, 1_700_001_010_000_000, 400),
      flow('flow-6', '10.30.10.33', 50006, '203.0.113.14', 443, 1_700_001_100_000_000, 1_700_001_110_000_000, 800)
    ],
    flowAttributions: [
      attribution(1, 'youtube.com', 'flow-1'),
      attribution(2, 'googlevideo.com', 'flow-2'),
      attribution(3, 'googlevideo.com', 'flow-3'),
      attribution(4, 'instagram.com', 'flow-4'),
      attribution(5, 'chat.example.test', 'flow-5')
    ],
    http: [
      observation(2, '10.30.10.31', 50002, '203.0.113.10', 443, 'googlevideo.com', '/videoplayback?v=abc123', 'GET', { contentType: 'video/mp4' }),
      observation(3, '10.30.10.31', 50003, '203.0.113.11', 443, 'googlevideo.com', '/videoplayback?v=xyz789', 'GET', { contentType: 'video/mp4' }),
      observation(5, '10.30.10.32', 50005, '203.0.113.13', 80, 'chat.example.test', '/index', 'GET', { contentType: 'text/html' }),
      observation(6, '10.30.10.32', 50005, '203.0.113.13', 80, 'chat.example.test', '/msg', 'POST', { contentType: 'text/plain', bodyBytes: 2, bodyExcerpt: 'hi' }),
      observation(7, '10.30.10.32', 50005, '203.0.113.13', 80, 'chat.example.test', '/msg', 'POST', { contentType: 'text/plain', bodyBytes: 3, bodyExcerpt: 'bye' })
    ],
    httpResponses: [], dns: [], tls: [], quic: [], findings: [],
    packetRows: [
      { packetNumber: 1, internalHost: '10.30.10.31', flowId: 'flow-1' },
      { packetNumber: 2, internalHost: '10.30.10.31', flowId: 'flow-2' },
      { packetNumber: 3, internalHost: '10.30.10.31', flowId: 'flow-3' },
      { packetNumber: 4, internalHost: '10.30.10.31', flowId: 'flow-4' },
      { packetNumber: 5, internalHost: '10.30.10.32', flowId: 'flow-5' }
    ]
  };
}

test('service catalog uses suffix matching, folds resources, and rejects IPs', () => {
  assert.equal(matchService('www.youtube.com')?.id, 'youtube');
  assert.equal(matchService('youtube.com')?.role, 'primary');
  assert.equal(matchService('googlevideo.com')?.id, 'youtube');
  assert.equal(matchService('googlevideo.com')?.role, 'resource');
  assert.equal(matchService('cdninstagram.com')?.id, 'instagram');
  assert.equal(matchService('203.0.113.10'), null);
  assert.equal(matchService('2001:db8::1'), null);
  assert.equal(registrableDomain('photos.youtube.co.uk'), 'youtube.co.uk');
  assert.equal(serviceForPort(3389)?.id, 'rdp');
  assert.equal(serviceForPort(587)?.kind, 'email');
  assert.ok(serviceCatalog().length >= 40);
  assert.equal(isMediaContentType('video/mp4; codecs=avc1'), true);
  assert.equal(isMediaContentType('text/html'), false);
  assert.match(mediaKeyFor('/videoplayback?v=abc123', 'video/mp4', 'googlevideo.com'), /abc123/);
});

test('destination helpers reject IP literals and redact them from text', () => {
  assert.equal(safeDestinationName('youtube.com'), 'youtube.com');
  assert.equal(safeDestinationName('203.0.113.10'), null);
  assert.equal(safeDestinationName('2001:db8::1'), null);
  assert.equal(containsIpAddress('connected to 203.0.113.10 over TLS'), true);
  assert.equal(containsIpAddress('connected to youtube.com over TLS'), false);
  assert.equal(redactDestinationIps('to 203.0.113.10 and 10.30.10.31', '10.30.10.31'),
    'to unresolved external destination and 10.30.10.31');
  assert.match(formatTimestamp(1_700_000_000_000_000), /UTC$/);
});

test('destinationForFlow prefers same-flow evidence over weaker DNS answers', () => {
  const db = database();
  const indexes = {
    attributionsByFlow: new Map([['flow-1', [{ domain: { canonical: 'dns.test' }, confidenceClass: 'Weak_Correlation', evidenceRefs: [ref(1)] }]]]),
    httpByFlow: new Map(),
    tlsByFlow: new Map([['string:10.30.10.31|number:50001|string:203.0.113.9|number:443|number:0', [{ sni: { kind: 'Present', name: 'sni.test' }, evidence: [ref(2)] }]]]),
    dnsAnswersByIp: new Map([['203.0.113.9', [{ name: 'answer.test', clientIp: '10.30.10.31', observation: { evidence: [ref(3)] } }]]])
  };
  const selected = destinationForFlow(db.flows[0], indexes);
  assert.equal(selected.name, 'sni.test');
  assert.equal(selected.confidence, 'Direct_Observation');
  const fallback = destinationForFlow({ ...db.flows[0], id: 'flow-x', srcPort: 59999 }, indexes);
  assert.equal(fallback.name, 'answer.test');
  assert.equal(fallback.weak, true);
});

test('storyline narrates services, media switches, and messages without destination IPs', () => {
  const story = buildStoryline(database());
  const text = story.narrative.join('\n');
  assert.match(text, /Opened YouTube \(youtube\.com\)/);
  assert.match(text, /Switched to another item on YouTube/);
  assert.match(text, /Opened Instagram \(instagram\.com\)/);
  assert.match(text, /Sent 2 short messages .* to chat\.example\.test/);
  assert.doesNotMatch(text, /"hi"|"bye"/);
  assert.equal(containsIpAddress(text.replace(/10\.30\.10\.3[123]/g, '')), false);
  assert.equal(story.summary.hosts, 3);
  for (const host of story.hosts) {
    for (const episode of host.episodes) {
      for (const event of episode.events) {
        assert.notEqual(event.destinationName, null);
        if (event.destinationName !== 'unresolved external destination') {
          assert.equal(safeDestinationName(event.destinationName), event.destinationName);
        }
        assert.ok(event.evidenceRefs.length > 0, `${event.type} must retain evidence`);
      }
    }
  }
});

test('message excerpts are opt-in, capped, and redact credential-like content', () => {
  const db = database();
  db.http.push(observation(8, '10.30.10.32', 50005, '203.0.113.13', 80, 'chat.example.test', '/msg', 'POST', {
    contentType: 'text/plain', bodyBytes: 40, bodyExcerpt: 'password=hunter2&to=203.0.113.10'
  }));
  const off = buildStoryline(db);
  const on = buildStoryline(db, {}, { storylineMessageExcerpts: true });
  assert.doesNotMatch(off.narrative.join('\n'), /Excerpts:/);
  const text = on.narrative.join('\n');
  assert.match(text, /Excerpts: "hi"; "bye"/);
  assert.doesNotMatch(text, /hunter2|password=|203\.0\.113\.10/);
  const events = on.hosts.flatMap(host => host.episodes.flatMap(episode => episode.events));
  for (const event of events) {
    for (const excerpt of event.detail?.excerpts ?? []) assert.ok(excerpt.length <= 81);
  }
});

test('episodes split on idle gaps and events stay deterministic', () => {
  const db = database();
  const tight = buildStoryline(db, {}, { storylineIdleGapMs: 300_000 });
  assert.equal(tight.hosts[0].episodeCount, 1);
  const split = buildStoryline(db, {}, { storylineIdleGapMs: 1000 });
  assert.ok(split.hosts[0].episodeCount > 1);
  assert.equal(canonicalJson(buildStoryline(db)), canonicalJson(buildStoryline(db)));
  assert.notEqual(canonicalJson(buildStoryline(db)), canonicalJson(buildStoryline(db, {}, { storylineMessageExcerpts: true })));
});

test('unresolved destinations and findings never leak destination IPs', () => {
  const db = database();
  db.findings.push({
    id: 'beacon-http:flow-6', ruleId: 'beacon-http', label: 'Beaconing', severity: 'High',
    timestamp: 1_700_001_100_000_000, affectedHosts: ['10.30.10.33'],
    affectedDomains: [{ canonical: '203.0.113.14' }], affectedIps: ['203.0.113.14'],
    evidenceRefs: [ref(6)]
  });
  const story = buildStoryline(db);
  const host = story.hosts.find(item => item.host === '10.30.10.33');
  const security = host.episodes.flatMap(episode => episode.events).find(event => event.type === 'security-indicator');
  assert.ok(security);
  assert.equal(security.destinationName, 'unresolved external destination');
  assert.match(security.summary, /Security indicator \(High\)/);
  assert.doesNotMatch(story.narrative.join('\n').replace(/10\.30\.10\.3[123]/g, ''), /203\.0\.113\.14/);
});

test('repeated requests aggregate into one line with occurrence counts', () => {
  const db = database();
  const first = db.flows[4];
  for (let index = 0; index < 6; index++) {
    const id = `flow-${20 + index}`;
    db.flows.push({ ...first, id, srcPort: 50100 + index, firstSeen: first.firstSeen + index * 2_000_000,
      lastSeen: first.firstSeen + index * 2_000_000, timestamp: first.firstSeen + index * 2_000_000 });
    db.http.push(observation(30 + index, first.srcIp, 50100 + index, first.dstIp, 80,
      'chat.example.test', '/index', 'GET', { contentType: 'text/html' }));
  }
  const story = buildStoryline(db);
  const events = story.hosts.find(host => host.host === '10.30.10.32')
    .episodes.flatMap(episode => episode.events);
  const page = events.find(event => event.type === 'page-view' && event.pathKey === undefined);
  assert.ok(page && page.count >= 2, 'repeated page views should aggregate');
  assert.match(story.narrative.join('\n'), /occurrences/);
});

test('repeated interleaved activity consolidates into one evidence-linked line', () => {
  const db = database();
  const make = (index, type = 'message-send') => ({
    ...baseEventForTest('10.30.10.32', type, 'chat.example.test', index),
    count: 1,
    bytesSent: 10,
    evidenceRefs: [ref(40 + index)],
    detail: { postCount: 1 }
  });
  const events = [make(1), {
    ...baseEventForTest('10.30.10.32', 'page-view', 'other.example.test', 1),
    count: 1, detail: { pathKey: '/x' }
  }, make(2), make(3), make(4), make(5)];
  const consolidated = consolidateRepeats(events);
  const messages = consolidated.filter(event => event.type === 'message-send');
  assert.equal(messages.length, 1);
  assert.equal(messages[0].count, 5);
  assert.match(messages[0].summary, /^Sent 5 short messages/);
  assert.equal(messages[0].evidenceRefs.length, 5);
});

test('deferred evidence expansion leaves packet refs and no internal source objects', () => {
  const story = buildStoryline(database());
  const events = story.hosts.flatMap(host => host.episodes.flatMap(episode => episode.events));
  assert.ok(events.length > 0);
  for (const event of events) {
    assert.equal(Object.hasOwn(event, 'evidenceSources'), false);
    assert.ok(Array.isArray(event.evidenceRefs));
    assert.ok(event.evidenceRefs.every(ref => Number.isInteger(ref.packetNumber)));
  }
  const episodes = story.hosts.flatMap(host => host.episodes);
  assert.ok(episodes.every(episode => episode.evidenceRefs.every(ref => Number.isInteger(ref.packetNumber))));
});

test('disabled storyline produces an explicit notice and no events', () => {
  const story = buildStoryline(database(), { storylineEnabled: false });
  assert.equal(story.hosts.length, 0);
  assert.match(story.narrative.join('\n'), /disabled/);
  assert.equal(optionsFromConfig({ storylineMaxEventsPerHost: 0 }).maxEventsPerHost >= 10, true);
});

test('storyline settings default to privacy-safe values and validate updates', () => {
  const settings = defaultSettings();
  assert.equal(settings.storyline.enabled, true);
  assert.equal(settings.storyline.messageExcerpts, false);
  assert.equal(configFromSettings(settings).storylineMessageExcerpts, false);
  const updated = validateSettings({ storyline: { messageExcerpts: true, idleGapMs: 60_000 } }, settings);
  assert.equal(configFromSettings(updated).storylineMessageExcerpts, true);
  assert.equal(configFromSettings(updated).storylineIdleGapMs, 60_000);
  assert.equal(settings.storyline.messageExcerpts, false, 'prior settings snapshot stays immutable');
  assert.throws(() => validateSettings({ storyline: { idleGapMs: 0 } }, settings), /between 1000/);
});

test('pipeline integration generates a storyline with DNS-name destinations only', () => {
  const directory = mkdtempSync(join(tmpdir(), 'ps-story-'));
  const path = join(directory, 'story.pcap');
  writePcap(path, [
    ethernet(ipv4(udp(dnsQuery('story.example'), 40000, 53), { src: '10.0.0.5', dst: '8.8.8.8' })),
    ethernet(ipv4(udp(dnsResponse('story.example', [{ type: 1, value: '93.184.216.34', ttl: 300 }]), 53, 40000), { src: '8.8.8.8', dst: '10.0.0.5' })),
    ethernet(ipv4(tcp(httpRequest('story.example', '/index'), { srcPort: 40001, dstPort: 80, flags: 0x18 }), { src: '10.0.0.5', dst: '93.184.216.34', protocol: 6 }))
  ]);
  const result = analyze(path, { internalCIDR: ['10.0.0.0/8'] });
  const story = result.db.storyline;
  assert.ok(story);
  assert.ok(story.hosts.length >= 1);
  assert.match(story.narrative.join('\n'), /story\.example/);
  assert.equal(containsIpAddress(story.narrative.join('\n').replace(/10\.0\.0\.5/g, '')), false);
  assert.equal(analyze(path, { internalCIDR: ['10.0.0.0/8'] }).db.canonicalExport(), result.db.canonicalExport());
});
