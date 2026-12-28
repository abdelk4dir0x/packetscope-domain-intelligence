import test from 'node:test';
import assert from 'node:assert/strict';
import { DnsExtractor, normalizeDnsName, reverseNameToIp, typeName } from '../src/dns.js';
import { parseClientHelloBytes, extractTls } from '../src/tls.js';
import {
  dnsMessage, dnsQuery, dnsResponse, tcpDns, tlsClientHello
} from '../src/generator.js';

const u16 = value => {
  const bytes = Buffer.alloc(2);
  bytes.writeUInt16BE(value & 0xffff);
  return bytes;
};
const u32 = value => {
  const bytes = Buffer.alloc(4);
  bytes.writeUInt32BE(value >>> 0);
  return bytes;
};
const u24 = value => Buffer.from([(value >>> 16) & 255, (value >>> 8) & 255, value & 255]);

const DNS_META = Object.freeze({
  srcIp: '10.0.0.5', srcPort: 40_000, dstIp: '8.8.8.8', dstPort: 53,
  packetNumber: 1, timestamp: 1_000_000, byteOffset: 0,
  evidence: { packetNumber: 1, byteOffset: 0, captureTimestamp: 1_000_000, layerOffset: 0, layerLength: 1 }
});

function header({ id = 1, flags = 0x8180, questions = 0, answers = 0, authority = 0, additional = 0 } = {}) {
  return Buffer.concat([
    u16(id), u16(flags), u16(questions), u16(answers), u16(authority), u16(additional)
  ]);
}

const qEnd = query => {
  const extractor = new DnsExtractor();
  const observation = extractor.parse(query, DNS_META);
  assert.ok(observation);
  // A single-question message ends after name labels, qtype, and qclass.
  let offset = 12;
  while (query[offset] !== 0) offset += 1 + query[offset];
  return offset + 5;
};

const domain = canonical => ({ canonical, original: canonical, unicodeForm: null });

/* -------------------------------------------------------------------------- */
/* DNS wire-level edge cases                                                  */
/* -------------------------------------------------------------------------- */

test('DNS parser handles malformed names, budgets, and unusual record types', () => {
  const extractor = new DnsExtractor();

  assert.equal(typeName(65000), 'TYPE65000');
  assert.equal(reverseNameToIp('1.0.0.10.in-addr.arpa'), '10.0.0.1');
  assert.equal(reverseNameToIp('1.0.0.999.in-addr.arpa'), null);
  assert.equal(reverseNameToIp('1.0.0.10.example'), null);
  const v6Hex = '20010db8000000000000000000000001';
  assert.equal(
    reverseNameToIp(`${v6Hex.split('').reverse().join('.')}.ip6.arpa`),
    '2001:db8::1'
  );
  assert.equal(reverseNameToIp('z.0.0.0.ip6.arpa'), null);
  assert.equal(reverseNameToIp(undefined), null);

  const truncatedPointer = Buffer.concat([header({ questions: 1 }), Buffer.from([0xc0])]);
  assert.equal(extractor.parse(truncatedPointer, DNS_META), null);
  assert.match(extractor.errors.at(-1).reason, /truncated compression pointer/);

  const outsidePointer = Buffer.concat([header({ questions: 1 }), Buffer.from([0xc0, 0xff])]);
  assert.equal(extractor.parse(outsidePointer, DNS_META), null);
  assert.match(extractor.errors.at(-1).reason, /pointer outside message/);

  const invalidLength = Buffer.concat([header({ questions: 1 }), Buffer.from([0x40])]);
  assert.equal(extractor.parse(invalidLength, DNS_META), null);
  assert.match(extractor.errors.at(-1).reason, /invalid label length/);

  const truncatedLabel = Buffer.concat([header({ questions: 1 }), Buffer.from([5, 0x61, 0x62])]);
  assert.equal(extractor.parse(truncatedLabel, DNS_META), null);
  assert.match(extractor.errors.at(-1).reason, /truncated label/);

  const longName = Buffer.concat([
    header({ questions: 1 }),
    ...[0, 1, 2, 3].flatMap(() => [Buffer.from([63]), Buffer.alloc(63, 0x61)]),
    Buffer.from([0]), u16(1), u16(1)
  ]);
  assert.equal(extractor.parse(longName, DNS_META), null);
  assert.match(extractor.errors.at(-1).reason, /exceeds 253 characters/);

  const chain = [header({ questions: 1 })];
  const pointerCount = 130;
  for (let index = 0; index < pointerCount - 1; index++) {
    chain.push(u16(0xc000 | (14 + index * 2)));
  }
  chain.push(u16(0xc000 | (12 + pointerCount * 2)), Buffer.from([0]));
  assert.equal(extractor.parse(Buffer.concat(chain), DNS_META), null);
  assert.match(extractor.errors.at(-1).reason, /compression pointer loop/);

  assert.equal(new DnsExtractor({ maxParsingSteps: 0 }).parse(dnsQuery('steps.example'), DNS_META), null);
  const budget = new DnsExtractor({ maxDnsObservationsPerSession: 0 });
  assert.equal(budget.parse(dnsQuery('budget.example'), DNS_META), null);
  assert.equal(budget.errors[0].code, 'BudgetExceeded');

  assert.equal(extractor.parse(Buffer.alloc(65_536), DNS_META), null);
  assert.equal(extractor.errors.at(-1).code, 'OversizedField');
  assert.equal(extractor.parse(Buffer.alloc(0), DNS_META), null);
  assert.match(extractor.errors.at(-1).reason, /truncated DNS header/);
  assert.equal(extractor.parse(Symbol('not bytes'), DNS_META), null);
  assert.equal(extractor.errors.at(-1).code, 'Malformed');

  const question = dnsQuery('question.example');
  const truncatedQuestion = Buffer.concat([question.subarray(0, question.length - 2)]);
  const questionExtractor = new DnsExtractor();
  assert.equal(questionExtractor.parse(truncatedQuestion, DNS_META), null);
  assert.match(questionExtractor.errors.at(-1).reason, /truncated question/);

  const base = dnsQuery('record.example');
  const end = qEnd(base);
  const recordHeader = Buffer.concat([Buffer.from([0]), u16(1), u16(1), u32(60)]);
  const shortRecord = Buffer.concat([base.subarray(0, end), Buffer.from([0]), Buffer.alloc(5)]);
  shortRecord.writeUInt16BE(1, 6);
  assert.equal(new DnsExtractor().parse(shortRecord, DNS_META), null);

  const shortRdata = Buffer.concat([base.subarray(0, end), recordHeader, u16(4), Buffer.from([1, 2])]);
  shortRdata.writeUInt16BE(1, 6);
  assert.equal(new DnsExtractor().parse(shortRdata, DNS_META), null);

  const txtHeader = Buffer.concat([base.subarray(0, end), Buffer.from([0]), u16(16), u16(1), u32(60), u16(3), Buffer.from([5, 0x61, 0x62])]);
  txtHeader.writeUInt16BE(1, 6);
  const txtExtractor = new DnsExtractor();
  assert.equal(txtExtractor.parse(txtHeader, DNS_META), null);
  assert.match(txtExtractor.errors.at(-1).reason, /truncated TXT string/);

  const records = dnsResponse('records.example', [
    { name: 'records.example', type: 15, value: '10 mail.example', ttl: 60 },
    { name: 'records.example', type: 99, value: 'v=spf1 -all', ttl: 60 },
    { name: 'records.example', type: 33, value: [1, 2, 3, 'srv.example'], ttl: 60 },
    { name: '', type: 65000, rawData: Buffer.from('abcd', 'hex'), ttl: 60 }
  ]);
  const parsed = new DnsExtractor().parse(records, DNS_META);
  assert.equal(parsed.answerRecords.length, 4);
  assert.equal(parsed.answerRecords[0].rrType, 'MX');
  assert.match(parsed.answerRecords[0].rdata, /mail\.example/);
  assert.equal(parsed.answerRecords[1].rrType, 'SPF');
  assert.equal(parsed.answerRecords[2].rrType, 'SRV');
  assert.match(parsed.answerRecords[2].rdata, /srv\.example/);
  assert.equal(parsed.answerRecords[3].rrType, 'TYPE65000');
  assert.equal(parsed.answerRecords[3].name.canonical, null);
  assert.equal(parsed.answerRecords[3].rdata, 'abcd');
});

test('DNS response assembly covers empty questions, unknown rcodes, and timestamps', () => {
  const extractor = new DnsExtractor();
  const empty = dnsMessage({ response: true, questions: [], answers: [] });
  const emptyObservation = extractor.parse(empty, { ...DNS_META, timestamp: undefined, evidence: undefined });
  assert.equal(emptyObservation.queryName.canonical, null);
  assert.equal(emptyObservation.queryName.original, '');
  assert.equal(emptyObservation.responseTimestamp, null);
  assert.equal(emptyObservation.responseEvidence, null);

  const withoutQuestion = dnsMessage({
    response: true,
    questions: [],
    answers: [{ name: 'answer.example', type: 28, value: '2001:db8::5', ttl: 90 }]
  });
  const fallback = extractor.parse(withoutQuestion, DNS_META);
  assert.equal(fallback.queryName.canonical, 'answer.example');
  assert.equal(fallback.queryType, 28);

  const unknownRcode = dnsMessage({ response: true, rcode: 6, questions: [{ name: 'rcode.example' }] });
  assert.equal(extractor.parse(unknownRcode, DNS_META).responseCode, 'RCODE6');

  const invalidQuestion = dnsQuery('bad name.example');
  const questionObservation = extractor.parse(invalidQuestion, { ...DNS_META, timestamp: undefined, evidence: undefined });
  assert.equal(questionObservation.queryName.canonical, null);
  assert.equal(questionObservation.queryName.original, 'bad name.example');
  assert.equal(questionObservation.queryTimestamp, null);
  assert.equal(questionObservation.queryEvidence, null);

  const queryExtractor = new DnsExtractor();
  const query = queryExtractor.parse(dnsQuery('query.example'), DNS_META);
  assert.equal(query.flags.unanswered, true);
  assert.equal(queryExtractor.finalize().length, 1);

  const streamExtractor = new DnsExtractor();
  assert.deepEqual(streamExtractor.parseStream(), []);
  assert.deepEqual(streamExtractor.parseStream(Buffer.from([0, 0, 0, 0])), []);
  const framed = tcpDns(dnsQuery('stream.example'));
  assert.deepEqual(streamExtractor.parseStream(Buffer.from([0, 3, 1])), []);
  assert.ok(streamExtractor.errors.some(error => /truncated TCP DNS message/.test(error.reason)));
  assert.equal(streamExtractor.parseStream(framed.subarray(0, 5), { ...DNS_META, byteOffset: undefined }).length, 0);
  const streamed = streamExtractor.parseStream(framed.subarray(5), DNS_META);
  assert.equal(streamed.length, 1);
  assert.equal(streamed[0].queryName.canonical, 'stream.example');
});

test('DNS mappings and PTR associations reject incomplete or unconnected records', () => {
  const extractor = new DnsExtractor();
  const a = domain('a.example');
  const b = domain('b.example');
  const c = domain('c.example');

  assert.deepEqual(extractor.mappings(null), []);
  assert.deepEqual(extractor.mappings({ queryName: { canonical: null } }), []);
  assert.deepEqual(extractor.mappings({ queryName: a }), []);

  const duplicate = extractor.mappings({
    id: 'dns-1', queryName: a, responseTimestamp: 1_000,
    answerRecords: [
      { name: a, rrType: 'A', rdata: '192.0.2.1', ttl: 60 },
      { name: a, rrType: 'A', rdata: '192.0.2.1', ttl: 30 },
      { name: a, rrType: 'AAAA', rdata: '2001:db8::1', ttl: 90 }
    ],
    responseEvidence: null
  });
  assert.equal(duplicate.length, 2);
  assert.equal(duplicate[0].ttl, 30);
  assert.equal(duplicate[0].observationWindowEnd, 1_000 + 30e6);
  assert.deepEqual(duplicate[0].evidenceRefs, []);

  const noTimestamp = extractor.mappings({
    id: 'dns-2', queryName: a, responseTimestamp: null,
    answerRecords: [{ name: a, rrType: 'A', rdata: '192.0.2.2', ttl: 60 }]
  });
  assert.equal(noTimestamp[0].observationWindowStart, null);
  assert.equal(noTimestamp[0].observationWindowEnd, null);

  const chain = extractor.mappings({
    id: 'dns-3', queryName: a, responseTimestamp: 1_000,
    answerRecords: [
      { name: a, rrType: 'CNAME', rdata: 'b.example', ttl: 40 },
      { name: b, rrType: 'CNAME', rdata: 'c.example', ttl: 20 },
      { name: c, rrType: 'A', rdata: '192.0.2.3', ttl: 90 },
      { name: domain('other.example'), rrType: 'A', rdata: '192.0.2.4', ttl: 90 },
      { rrType: 'A', rdata: '192.0.2.5', ttl: 90 },
      { name: a, rrType: 'CNAME', rdata: 'bad name', ttl: 10 },
      { name: domain('broken.example'), rrType: 'CNAME', ttl: 10 }
    ]
  });
  assert.equal(chain.length, 1);
  assert.equal(chain[0].ipAddress, '192.0.2.3');
  assert.equal(chain[0].ttl, 20);

  const cycle = extractor.mappings({
    id: 'dns-4', queryName: a, responseTimestamp: 1_000,
    answerRecords: [
      { name: a, rrType: 'CNAME', rdata: 'b.example', ttl: 10 },
      { name: b, rrType: 'CNAME', rdata: 'c.example', ttl: 10 },
      { name: c, rrType: 'CNAME', rdata: 'a.example', ttl: 10 },
      { name: domain('d.example'), rrType: 'A', rdata: '192.0.2.6', ttl: 10 }
    ]
  });
  assert.deepEqual(cycle, []);

  const ptr = extractor.ptrMappings({
    id: 'dns-ptr', queryName: domain('1.0.0.10.in-addr.arpa'), responseTimestamp: null,
    answerRecords: [
      { rrType: 'PTR', rdata: 'host.example', ttl: 60 },
      { rrType: 'A', rdata: '192.0.2.1', ttl: 60 },
      { rrType: 'PTR', rdata: 'bad name', ttl: 60 }
    ],
    responseEvidence: null
  });
  assert.equal(ptr.length, 1);
  assert.equal(ptr[0].ipAddress, '10.0.0.1');
  assert.equal(ptr[0].observationWindowStart, null);
  assert.equal(ptr[0].observationWindowEnd, null);

  assert.deepEqual(extractor.ptrMappings({ queryName: null }), []);
  assert.deepEqual(extractor.ptrMappings({ queryName: domain('1.0.0.10.in-addr.arpa') }), []);
  assert.deepEqual(extractor.ptrMappings({ queryName: domain('not.in-addr.arpa') }), []);
});

/* -------------------------------------------------------------------------- */
/* TLS ClientHello edge cases                                                 */
/* -------------------------------------------------------------------------- */

const emptyMeta = Object.freeze({});
const tlsMeta = Object.freeze({
  srcIp: '10.0.0.5', srcPort: 40_000, dstIp: '198.51.100.7', dstPort: 443,
  packetNumber: 1, timestamp: 1_000_000
});

function extension(type, data) {
  return Buffer.concat([u16(type), u16(data.length), data]);
}

function helloBody({
  version = 0x0303, random = Buffer.alloc(32), session = Buffer.alloc(0),
  ciphers = [0x1301], compression = [0], extensions = Buffer.alloc(0),
  extensionsDeclared = extensions.length
} = {}) {
  return Buffer.concat([
    u16(version), random, Buffer.from([session.length]), session,
    u16(ciphers.length * 2), ...ciphers.map(u16),
    Buffer.from([compression.length]), Buffer.from(compression),
    u16(extensionsDeclared), extensions
  ]);
}

function handshake(body, declared = body.length) {
  return Buffer.concat([Buffer.from([1]), u24(declared), body]);
}

test('TLS ClientHello reports every truncated section instead of throwing', () => {
  const partials = [
    [Buffer.from([0x03]), 'truncated ClientHello version'],
    [Buffer.concat([u16(0x0303), Buffer.alloc(10)]), 'truncated ClientHello random'],
    [helloBody({ ciphers: [], compression: [] }).subarray(0, 34), 'truncated session id'],
    [Buffer.concat([u16(0x0303), Buffer.alloc(32), Buffer.from([5])]), 'truncated session id'],
    [Buffer.concat([u16(0x0303), Buffer.alloc(32), Buffer.from([0])]), 'truncated cipher suite length'],
    [Buffer.concat([u16(0x0303), Buffer.alloc(32), Buffer.from([0]), u16(2), u16(0x1301)]), 'truncated compression methods'],
    [Buffer.concat([u16(0x0303), Buffer.alloc(32), Buffer.from([0]), u16(2), u16(0x1301), Buffer.from([5])]), 'truncated compression methods']
  ];
  for (const [body, reason] of partials) {
    const observation = parseClientHelloBytes(handshake(body, 1_000), tlsMeta);
    assert.equal(observation.parseStatus.kind, 'Partial');
    assert.equal(observation.parseStatus.reason, reason);
  }

  const noExtensions = parseClientHelloBytes(handshake(helloBody()), tlsMeta);
  assert.equal(noExtensions.parseStatus.kind, 'Complete');

  const oneTrailingByte = parseClientHelloBytes(handshake(Buffer.concat([
    helloBody().subarray(0, -2), Buffer.from([0])
  ])), tlsMeta);
  assert.equal(oneTrailingByte.parseStatus.reason, 'missing extensions length');

  const declaredTooLong = parseClientHelloBytes(handshake(helloBody({
    extensions: Buffer.from([0x00, 0x00]), extensionsDeclared: 10
  })), tlsMeta);
  assert.equal(declaredTooLong.parseStatus.reason, 'truncated extensions');

  const truncatedExtension = parseClientHelloBytes(handshake(helloBody({
    extensions: Buffer.concat([u16(0), u16(100), Buffer.alloc(2)])
  })), tlsMeta);
  assert.equal(truncatedExtension.parseStatus.reason, 'truncated extension 0x0');

  const shortSni = parseClientHelloBytes(handshake(helloBody({
    extensions: extension(0, Buffer.from([0, 0]))
  })), tlsMeta);
  assert.equal(shortSni.parseStatus.reason, 'malformed SNI extension');

  const truncatedSniName = parseClientHelloBytes(handshake(helloBody({
    extensions: extension(0, Buffer.from([0, 3, 0, 0, 5, 0x61, 0x62]))
  })), tlsMeta);
  assert.equal(truncatedSniName.parseStatus.reason, 'malformed SNI extension');

  const truncatedAlpn = parseClientHelloBytes(handshake(helloBody({
    extensions: extension(16, Buffer.from([0, 2, 5, 0x61]))
  })), tlsMeta);
  assert.equal(truncatedAlpn.parseStatus.kind, 'Complete');
  assert.deepEqual(truncatedAlpn.alpnValues, []);

  const incompleteExtensionBlock = parseClientHelloBytes(handshake(helloBody({
    extensions: Buffer.concat([extension(16, Buffer.from([0, 0])), Buffer.from([0xff])])
  })), tlsMeta);
  assert.equal(incompleteExtensionBlock.parseStatus.reason, 'incomplete extension block');
});

test('TLS version, ALPN, ECH, and sparse metadata paths are deterministic', () => {
  const tls12 = parseClientHelloBytes(handshake(helloBody({ version: 0x0303 })), tlsMeta);
  assert.equal(tls12.tlsVersionLabel, 'TLS1.2');
  assert.equal(tls12.ja4Hash.slice(1, 3), '12');

  const tls11 = parseClientHelloBytes(handshake(helloBody({ version: 0x0302 })), tlsMeta);
  assert.equal(tls11.tlsVersionLabel, 'TLS1.1');
  assert.equal(tls11.ja4Hash.slice(1, 3), '11');

  const tls10 = parseClientHelloBytes(handshake(helloBody({ version: 0x0301 })), tlsMeta);
  assert.equal(tls10.tlsVersionLabel, 'TLS1.0');
  assert.equal(tls10.ja4Hash.slice(1, 3), '10');

  const unknown = parseClientHelloBytes(handshake(helloBody({ version: 0x0305 })), tlsMeta);
  assert.equal(unknown.tlsVersionLabel, '0x0305');
  assert.equal(unknown.ja4Hash.slice(1, 3), '00');

  const unset = parseClientHelloBytes(handshake(helloBody({ version: 0 })), tlsMeta);
  assert.equal(unset.tlsVersion, null);
  assert.equal(unset.tlsVersionLabel, '0x0000');

  const emptyAlpn = parseClientHelloBytes(handshake(helloBody({
    extensions: extension(16, Buffer.from([0, 1, 0]))
  })), tlsMeta);
  assert.deepEqual(emptyAlpn.alpnValues, ['']);
  assert.equal(emptyAlpn.ja4Hash.slice(8, 10), '00');

  const ech = parseClientHelloBytes(handshake(helloBody({
    extensions: extension(0xfe0d, Buffer.alloc(0))
  })), tlsMeta);
  assert.deepEqual(ech.sni, { kind: 'Encrypted', reason: 'ECH', outerName: null });

  const quic = parseClientHelloBytes(handshake(helloBody()), emptyMeta, { source: 'QUIC' });
  assert.equal(quic.id, 'quic-0');
  assert.equal(quic.srcIp, undefined);
  assert.equal(quic.captureTimestamp, null);
  assert.deepEqual(quic.evidence, []);
  assert.equal(quic.ja4Hash[0], 'q');

  const objectEvidence = parseClientHelloBytes(handshake(helloBody()), {
    evidence: { packetNumber: 3, byteOffset: 4, captureTimestamp: 5 }
  });
  assert.equal(objectEvidence.evidence.length, 1);
  assert.equal(objectEvidence.evidence[0].packetNumber, 3);

  assert.equal(parseClientHelloBytes(handshake(helloBody()), { packetNumber: 9 }).id, 'tls-9');
  assert.equal(parseClientHelloBytes('not a handshake', tlsMeta), null);
});

test('extractTls scans for records, handles sparse config, and contains failures', () => {
  const record = tlsClientHello({ sni: 'scan.example' });
  const tlsRecord = (body, declaredLength = body.length) => Buffer.concat([
    Buffer.from([0x16, 0x03, 0x03]), u16(declaredLength), body
  ]);
  const prefixed = Buffer.concat([
    Buffer.from([0x16, 0x03, 0x05, 0, 1, 0]),
    Buffer.from([0x16, 0x03, 0x03, 0, 0]),
    record
  ]);
  assert.equal(extractTls(prefixed, tlsMeta).sni.name, 'scan.example');

  const stringInput = extractTls(new Uint8Array(record), tlsMeta);
  assert.equal(stringInput.sni.name, 'scan.example');

  const trailingHeader = Buffer.concat([record, Buffer.alloc(5)]);
  assert.equal(extractTls(trailingHeader, tlsMeta).parseStatus.kind, 'Complete');

  const partialRecord = tlsRecord(record.subarray(5, record.length - 10));
  const partial = extractTls(partialRecord, tlsMeta);
  assert.equal(partial.parseStatus.kind, 'Partial');

  const incompleteHandshake = Buffer.concat([
    partialRecord,
    Buffer.from([0x16, 0x03, 0x03, 0xff, 0xff]),
    Buffer.alloc(4)
  ]);
  const truncated = extractTls(incompleteHandshake, tlsMeta);
  assert.equal(truncated.parseStatus.kind, 'Partial');

  assert.equal(extractTls(Symbol('bad input'), tlsMeta).error.code, 'Malformed');
  assert.equal(extractTls(Buffer.from([0x16, 0x03, 0x05, 0, 1, 0]), tlsMeta), null);
});

test('DNS normalization helper preserves original invalid names', () => {
  assert.deepEqual(normalizeDnsName('EXAMPLE.COM'), {
    canonical: 'example.com', original: 'EXAMPLE.COM', unicodeForm: null
  });
  assert.deepEqual(normalizeDnsName('bad name'), {
    canonical: null, original: 'bad name', unicodeForm: null
  });
});

test('DNS observations retain raw query and response bytes with separate evidence', () => {
  const extractor = new DnsExtractor();
  const queryBytes = dnsQuery('wire.example');
  const responseBytes = dnsResponse('wire.example', [{ type: 1, value: '203.0.113.5', ttl: 30 }]);
  const queryEvidence = { packetNumber: 1, byteOffset: 24, captureTimestamp: 10 };
  const responseEvidence = { packetNumber: 2, byteOffset: 90, captureTimestamp: 20 };
  extractor.parse(queryBytes, {
    srcIp: '10.0.0.5', dstIp: '192.0.2.53', srcPort: 40_000, dstPort: 53,
    timestamp: 10, evidence: queryEvidence
  });
  const observation = extractor.parse(responseBytes, {
    srcIp: '192.0.2.53', dstIp: '10.0.0.5', srcPort: 53, dstPort: 40_000,
    timestamp: 20, evidence: responseEvidence
  });
  assert.deepEqual(observation.rawQueryBytes, queryBytes);
  assert.deepEqual(observation.rawResponseBytes, responseBytes);
  assert.deepEqual(observation.rawWireBytes, responseBytes);
  assert.equal(observation.queryEvidence, queryEvidence);
  assert.equal(observation.responseEvidence, responseEvidence);
});
