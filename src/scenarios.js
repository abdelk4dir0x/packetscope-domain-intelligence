import {
  dnsQuery, dnsResponse, dnsTxtResponse, tcpDns, httpRequest, h2Headers,
  tlsClientHello, tlsPartialClientHello, quicInitial, quicUnsupported,
  ethernet, ipv4, ipv6, ipv6Fragments, ipv4Fragments, udp, tcp, tcpSegments,
  pcapGlobalHeader, pcapngBytes
} from './generator.js';

/**
 * Declarative scenario catalog (R28.1 / tasks 1.8).
 *
 * Every scenario is authored from its design: packet timestamps, DNS records,
 * TLS parameters, HTTP headers, and expected field values are literal inputs
 * to the generator. Expected JSON is never produced by running the analyzer.
 */

const DNS_SERVER = '8.8.8.8';
const CLIENT = '10.0.0.5';
const CLIENT2 = '10.0.0.6';
const internal = ['10.0.0.0/8'];

const config = (extra = {}) => ({ internalCIDR: [...internal], ...extra });
const packet = (bytes, timestamp = 1_000_000) => ({ bytes, timestamp });
const p4 = (payload, options = {}) => ethernet(ipv4(payload, options));
const p6 = (payload, options = {}) => ethernet(ipv6(payload, options), 0x86dd);

function dnsQueryPacket({ name, id = 0x1000, qtype = 1, src = CLIENT, dst = DNS_SERVER, srcPort = 40000, dstPort = 53, timestamp = 1_000_000 }) {
  return packet(p4(udp(dnsQuery(name, qtype, id), srcPort, dstPort), { src, dst }), timestamp);
}

function dnsResponsePacket({ name, id = 0x1000, qtype = 1, records = [], responseCode = 'NOERROR', src = DNS_SERVER, dst = CLIENT, srcPort = 53, dstPort = 40000, timestamp = 1_050_000, options = {} }) {
  return packet(p4(udp(dnsResponse(name, records, { id, qtype, responseCode, ...options }), srcPort, dstPort), { src, dst }), timestamp);
}

function dnsExchange(args, responseArgs = {}) {
  const responseTimestamp = responseArgs.timestamp ?? args.responseTimestamp ?? (args.timestamp ?? 1_000_000) + 50_000;
  return [
    dnsQueryPacket(args),
    dnsResponsePacket({
      ...args,
      ...responseArgs,
      src: responseArgs.src ?? args.dst ?? DNS_SERVER,
      dst: responseArgs.dst ?? args.src ?? CLIENT,
      srcPort: responseArgs.srcPort ?? args.dstPort ?? 53,
      dstPort: responseArgs.dstPort ?? args.srcPort ?? 40000,
      timestamp: responseTimestamp
    })
  ];
}

function tcpPacket(payload, { src = CLIENT, dst = '1.2.3.4', srcPort = 40000, dstPort = 443, seq = 100, flags = 0x18, timestamp = 1_000_000 } = {}) {
  return packet(p4(tcp(payload, { srcPort, dstPort, seq, flags }), { src, dst, protocol: 6 }), timestamp);
}

function tcpSegmentsPackets(payload, options, size, outOfOrder = false) {
  const base = { timestamp: 1_000_000, ...options };
  const segments = tcpSegments(payload, { seq: base.seq ?? 100 }, size, outOfOrder);
  return segments.map((segment, index) => tcpPacket(segment.payload, {
    ...base,
    seq: segment.seq,
    timestamp: base.timestamp + index * 1_000
  }));
}

function dnsAnswer(name, type, value, ttl) {
  return { name, type, value, ttl };
}

const RR_TYPE_NAMES = Object.freeze({ 1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 35: 'NAPTR', 43: 'DS', 46: 'RRSIG', 47: 'NSEC', 48: 'DNSKEY', 64: 'SVCB', 65: 'HTTPS', 257: 'CAA' });

function dnsExpect(name, { sourceType = 'DNS', queryType = 1, responseCode = 'NOERROR', answers = [], unanswered = false, unsolicited = false } = {}) {
  return {
    queryName: name, sourceType, queryType, responseCode,
    answerRecords: answers.map(record => ({
      rrType: typeof record.type === 'number' ? (RR_TYPE_NAMES[record.type] ?? `TYPE${record.type}`) : record.type,
      rdata: record.value,
      ttl: record.ttl
    })),
    unanswered, unsolicited
  };
}

function mapping(domain, ip, evidenceSourceType, confidenceClasses = []) {
  return { domain, ip, evidenceSourceType, confidenceClasses };
}

function attribution(domain, evidenceSourceType, confidenceClass, extra = {}) {
  return { domain, evidenceSourceType, confidenceClass, ...extra };
}

function scenario(id, category, description, body) {
  const spec = body();
  return { id, category, description, ...spec };
}

const scenarios = [];
const add = (...values) => scenarios.push(...values);

/* -------------------------------------------------------------------------- */
/* F1 — DNS extraction                                                        */
/* -------------------------------------------------------------------------- */

add(
  scenario('dns-a', 'F1', 'A query/response yields one DNS_A mapping with an intact observation window.', () => ({
    config: config(),
    packets: dnsExchange({ name: 'dns-a.example', id: 0x1001 }, {
      records: [dnsAnswer('dns-a.example', 1, '1.2.3.4', 300)]
    }),
    domainMappings: [mapping('dns-a.example', '1.2.3.4', 'DNS_A')],
    findings: ['rare-first-seen-domain'],
    parseErrors: [],
    expected: {
      packetCount: 2,
      dnsCount: 1,
      dnsIncludes: [dnsExpect('dns-a.example', { answers: [dnsAnswer('dns-a.example', 1, '1.2.3.4', 300)] })],
      mappingCount: 1,
      mappingIncludes: [{ domain: 'dns-a.example', ip: '1.2.3.4', evidenceSourceType: 'DNS_A', ttl: 300, effectiveTtl: 300, internalHosts: [CLIENT] }],
      attributionCount: 1,
      attributions: [attribution(null, null, 'Unverified', { unknownReason: 'resolver traffic' })]
    }
  })),

  scenario('dns-aaaa', 'F1', 'AAAA query/response yields one DNS_AAAA mapping.', () => ({
    config: config(),
    packets: dnsExchange({ name: 'dns-aaaa.example', id: 0x1002, qtype: 28 }, {
      qtype: 28,
      records: [dnsAnswer('dns-aaaa.example', 28, '2001:db8::44', 120)]
    }),
    domainMappings: [mapping('dns-aaaa.example', '2001:db8::44', 'DNS_AAAA')],
    findings: ['rare-first-seen-domain'],
    parseErrors: [],
    expected: {
      packetCount: 2,
      dnsCount: 1,
      dnsIncludes: [dnsExpect('dns-aaaa.example', { queryType: 28, answers: [dnsAnswer('dns-aaaa.example', 28, '2001:db8::44', 120)] })],
      mappingCount: 1,
      mappingIncludes: [{ domain: 'dns-aaaa.example', ip: '2001:db8::44', evidenceSourceType: 'DNS_AAAA', ttl: 120, effectiveTtl: 120 }]
    }
  })),

  scenario('dns-cname-chain', 'F1', 'CNAME chain uses the minimum TTL as the effectiveTTL.', () => ({
    config: config(),
    packets: dnsExchange({ name: 'www.cname.example', id: 0x1003 }, {
      records: [
        dnsAnswer('www.cname.example', 5, 'cdn.cname-provider.example', 120),
        dnsAnswer('cdn.cname-provider.example', 1, '1.2.3.5', 60)
      ]
    }),
    domainMappings: [mapping('www.cname.example', '1.2.3.5', 'DNS_A')],
    findings: ['rare-first-seen-domain'],
    parseErrors: [],
    expected: {
      packetCount: 2,
      dnsCount: 1,
      dnsIncludes: [{
        queryName: 'www.cname.example',
        cnameChain: ['cdn.cname-provider.example'],
        answerRecords: [
          { rrType: 'CNAME', rdata: 'cdn.cname-provider.example', ttl: 120 },
          { rrType: 'A', rdata: '1.2.3.5', ttl: 60 }
        ]
      }],
      mappingCount: 1,
      mappingIncludes: [{ domain: 'www.cname.example', ip: '1.2.3.5', evidenceSourceType: 'DNS_A', ttl: 60, effectiveTtl: 60, internalHosts: [CLIENT] }]
    }
  })),

  scenario('dns-nxdomain', 'F1', 'NXDOMAIN is preserved, produces no mapping and is not an unanswered query.', () => ({
    config: config(),
    packets: dnsExchange({ name: 'missing.example', id: 0x1004 }, { responseCode: 'NXDOMAIN', records: [] }),
    domainMappings: [],
    findings: [],
    parseErrors: [],
    expected: {
      packetCount: 2,
      dnsCount: 1,
      dnsIncludes: [dnsExpect('missing.example', { responseCode: 'NXDOMAIN', unanswered: false })],
      mappingCount: 0
    }
  })),

  scenario('dns-servfail', 'F1', 'SERVFAIL is preserved and produces no mapping.', () => ({
    config: config(),
    packets: dnsExchange({ name: 'servfail.example', id: 0x1005 }, { responseCode: 'SERVFAIL', records: [] }),
    domainMappings: [],
    findings: [],
    parseErrors: [],
    expected: {
      packetCount: 2,
      dnsCount: 1,
      dnsIncludes: [dnsExpect('servfail.example', { responseCode: 'SERVFAIL', unanswered: false })],
      mappingCount: 0
    }
  })),

  scenario('dns-unanswered', 'F1', 'A query with no response is marked unanswered at finalization.', () => ({
    config: config(),
    packets: [dnsQueryPacket({ name: 'unanswered.example', id: 0x1006 })],
    domainMappings: [],
    findings: [],
    parseErrors: [],
    expected: {
      packetCount: 1,
      dnsCount: 1,
      dnsIncludes: [dnsExpect('unanswered.example', { responseCode: null, unanswered: true })],
      mappingCount: 0,
      app: { dashboard: { dnsHealth: { unanswered: 1, totalQueries: 1, totalResponses: 0 } } }
    }
  })),

  scenario('dns-unsolicited', 'F1', 'A response without a captured query is marked unsolicited and still yields a mapping.', () => ({
    config: config(),
    packets: [dnsResponsePacket({ name: 'unsolicited.example', id: 0x1007, records: [dnsAnswer('unsolicited.example', 1, '1.2.3.6', 60)] })],
    domainMappings: [mapping('unsolicited.example', '1.2.3.6', 'DNS_A')],
    findings: ['rare-first-seen-domain'],
    parseErrors: [],
    expected: {
      packetCount: 1,
      dnsCount: 1,
      dnsIncludes: [dnsExpect('unsolicited.example', { answers: [dnsAnswer('unsolicited.example', 1, '1.2.3.6', 60)], unsolicited: true })],
      mappingCount: 1,
      mappingIncludes: [{ domain: 'unsolicited.example', ip: '1.2.3.6', evidenceSourceType: 'DNS_A', ttl: 60 }]
    }
  })),

  scenario('mdns', 'F1', 'mDNS on 224.0.0.251:5353 is identified as DnsSourceType mDNS.', () => ({
    config: config(),
    packets: [
      dnsQueryPacket({ name: 'printer.local', id: 0, src: CLIENT, dst: '224.0.0.251', srcPort: 5353, dstPort: 5353, timestamp: 1_000_000 }),
      dnsResponsePacket({ name: 'printer.local', id: 0, src: '224.0.0.251', dst: CLIENT, srcPort: 5353, dstPort: 5353, timestamp: 1_100_000, records: [dnsAnswer('printer.local', 1, '10.0.0.50', 120)] })
    ],
    domainMappings: [mapping('printer.local', '10.0.0.50', 'DNS_A')],
    findings: [],
    parseErrors: [],
    expected: {
      packetCount: 2,
      dnsCount: 1,
      dnsIncludes: [dnsExpect('printer.local', { sourceType: 'mDNS', answers: [dnsAnswer('printer.local', 1, '10.0.0.50', 120)] })],
      mappingCount: 1
    }
  })),

  scenario('llmnr', 'F1', 'LLMNR on 224.0.0.252:5355 is identified as DnsSourceType LLMNR.', () => ({
    config: config(),
    packets: [
      dnsQueryPacket({ name: 'fileserver', id: 0, dst: '224.0.0.252', srcPort: 5355, dstPort: 5355, timestamp: 1_000_000 }),
      dnsResponsePacket({ name: 'fileserver', id: 0, src: '224.0.0.252', dst: CLIENT, srcPort: 5355, dstPort: 5355, timestamp: 1_100_000, records: [dnsAnswer('fileserver', 1, '10.0.0.60', 60)] })
    ],
    domainMappings: [mapping('fileserver', '10.0.0.60', 'DNS_A')],
    findings: [],
    parseErrors: [],
    expected: {
      packetCount: 2,
      dnsCount: 1,
      dnsIncludes: [dnsExpect('fileserver', { sourceType: 'LLMNR', answers: [dnsAnswer('fileserver', 1, '10.0.0.60', 60)] })],
      mappingCount: 1
    }
  })),

  scenario('dns-compression-loop', 'F1', 'A self-referential DNS name is rejected with CompressionLoop.', () => ({
    config: config(),
    packets: [dnsQueryPacketRaw(compressionLoopMessage(0x1008))],
    domainMappings: [], findings: [], parseErrors: ['CompressionLoop'],
    expected: { packetCount: 1, dnsCount: 0, parseErrorCodes: ['CompressionLoop'] }
  })),

  scenario('dns-truncated', 'F1', 'A DNS header promising records beyond the datagram is rejected as Truncated.', () => ({
    config: config(),
    packets: [dnsQueryPacketRaw(truncatedDnsMessage(0x1009))],
    domainMappings: [], findings: [], parseErrors: ['Truncated'],
    expected: { packetCount: 1, dnsCount: 0, parseErrorCodes: ['Truncated'] }
  })),

  scenario('dns-tcp-multisegment', 'F1', 'Out-of-order TCP segments carrying length-prefixed DNS are reassembled before extraction.', () => {
    const query = tcpDns(dnsQuery('tcp-dns.example', 1, 0x100a));
    const response = tcpDns(dnsResponse('tcp-dns.example', [dnsAnswer('tcp-dns.example', 1, '1.2.3.7', 60)], { id: 0x100a }));
    return {
      config: config(),
      packets: [
        ...tcpSegmentsPackets(query, { src: CLIENT, dst: DNS_SERVER, srcPort: 40000, dstPort: 53, seq: 100, timestamp: 1_000_000 }, 6, true),
        ...tcpSegmentsPackets(response, { src: DNS_SERVER, dst: CLIENT, srcPort: 53, dstPort: 40000, seq: 5000, timestamp: 1_100_000 }, 6, false)
      ],
      domainMappings: [mapping('tcp-dns.example', '1.2.3.7', 'DNS_A')],
      findings: ['rare-first-seen-domain'],
      parseErrors: [],
      expected: {
        dnsCount: 1,
        dnsIncludes: [dnsExpect('tcp-dns.example', { answers: [dnsAnswer('tcp-dns.example', 1, '1.2.3.7', 60)] })],
        mappingCount: 1,
        flowCount: 1,
        flows: [{ srcIp: CLIENT, srcPort: 40000, dstIp: DNS_SERVER, dstPort: 53, protocol: 'TCP' }]
      }
    };
  }),

  scenario('dns-ttl-boundary', 'F1', 'A connection exactly at the TTL window end remains Strong_Correlation.', () => ({
    config: config(),
    packets: [
      ...dnsExchange({ name: 'ttl-boundary.example', id: 0x100b, timestamp: 1_000_000 }, {
        timestamp: 2_000_000,
        records: [dnsAnswer('ttl-boundary.example', 1, '1.2.3.8', 60)]
      }),
      tcpPacket(Buffer.from('payload'), { dst: '1.2.3.8', dstPort: 443, srcPort: 41000, timestamp: 62_000_000 })
    ],
    domainMappings: [mapping('ttl-boundary.example', '1.2.3.8', 'DNS_A', ['Strong_Correlation'])],
    findings: ['rare-first-seen-domain'],
    parseErrors: [],
    expected: {
      packetCount: 3,
      mappingIncludes: [{ domain: 'ttl-boundary.example', ip: '1.2.3.8', observationWindowStart: 2_000_000, observationWindowEnd: 62_000_000 }],
      attributionCount: 2,
      attributionIncludes: [attribution('ttl-boundary.example', 'DNS_A', 'Strong_Correlation', { ttlWindowValid: true, internalHost: CLIENT })]
    }
  })),

  scenario('dns-effective-ttl', 'F1', 'effectiveTTL from a CNAME chain controls Strong vs Weak at the observation-window boundary.', () => ({
    config: config(),
    packets: [
      ...dnsExchange({ name: 'effective.example', id: 0x100c, timestamp: 1_000_000 }, {
        timestamp: 2_000_000,
        records: [
          dnsAnswer('effective.example', 5, 'edge.example', 20),
          dnsAnswer('edge.example', 1, '1.2.3.9', 300)
        ]
      }),
      tcpPacket(Buffer.from('inside'), { dst: '1.2.3.9', dstPort: 443, srcPort: 41001, timestamp: 12_000_000 }),
      tcpPacket(Buffer.from('outside'), { dst: '1.2.3.9', dstPort: 443, srcPort: 41002, timestamp: 32_000_000 })
    ],
    domainMappings: [mapping('effective.example', '1.2.3.9', 'DNS_A', ['Strong_Correlation', 'Weak_Correlation'])],
    findings: ['rare-first-seen-domain'],
    parseErrors: [],
    expected: {
      packetCount: 4,
      mappingCount: 1,
      mappingIncludes: [{ domain: 'effective.example', ip: '1.2.3.9', ttl: 20, effectiveTtl: 20, observationWindowStart: 2_000_000, observationWindowEnd: 22_000_000 }],
      attributionCount: 3,
      attributionIncludes: [
        attribution('effective.example', 'DNS_A', 'Strong_Correlation', { ttlWindowValid: true }),
        attribution('effective.example', 'DNS_A', 'Weak_Correlation', { ttlWindowValid: false })
      ]
    }
  }))
);

/* -------------------------------------------------------------------------- */
/* F2 — TCP/IP reconstruction                                                 */
/* -------------------------------------------------------------------------- */

add(
  scenario('ipv4-fragments', 'F2', 'An IPv4-fragmented DNS response is reassembled before parsing.', () => {
    const response = udp(dnsResponse('frag4.example', [dnsAnswer('frag4.example', 1, '1.2.4.1', 90)], { id: 0x2001 }), 53, 40000);
    return {
      config: config(),
      packets: [
        dnsQueryPacket({ name: 'frag4.example', id: 0x2001 }),
        ...ipv4Fragments(response, { src: DNS_SERVER, dst: CLIENT, protocol: 17, id: 7 }, 16)
          .map((bytes, index) => packet(ethernet(bytes), 1_050_000 + index * 1_000))
      ],
      domainMappings: [mapping('frag4.example', '1.2.4.1', 'DNS_A')],
      findings: ['rare-first-seen-domain'],
      parseErrors: [],
      expected: {
        dnsCount: 1,
        dnsIncludes: [dnsExpect('frag4.example', { answers: [dnsAnswer('frag4.example', 1, '1.2.4.1', 90)] })],
        mappingCount: 1
      }
    };
  }),

  scenario('ipv6-fragments', 'F2', 'An IPv6-fragmented DNS response is reassembled before parsing.', () => {
    const query = dnsQuery('frag6.example', 28, 0x2002);
    const response = udp(dnsResponse('frag6.example', [dnsAnswer('frag6.example', 28, '2001:db8::46', 90)], { id: 0x2002, qtype: 28 }), 53, 40000);
    return {
      config: config({ internalCIDR: [...internal, '2001:db8::/32'] }),
      packets: [
        packet(p6(udp(query, 40000, 53), { src: '2001:db8::5', dst: '2001:db8::8' })),
        ...ipv6Fragments(response, { src: '2001:db8::8', dst: '2001:db8::5', nextHeader: 17, id: 9 }, 16)
          .map((bytes, index) => packet(ethernet(bytes, 0x86dd), 1_050_000 + index * 1_000))
      ],
      domainMappings: [mapping('frag6.example', '2001:db8::46', 'DNS_AAAA')],
      findings: ['rare-first-seen-domain'],
      parseErrors: [],
      expected: {
        dnsCount: 1,
        dnsIncludes: [dnsExpect('frag6.example', { queryType: 28, answers: [dnsAnswer('frag6.example', 28, '2001:db8::46', 90)] })],
        mappingCount: 1
      }
    };
  }),

  scenario('tcp-out-of-order', 'F2', 'Out-of-order HTTP segments reassemble into one readable request.', () => {
    const payload = httpRequest('ooo.example', '/a');
    return {
      config: config(),
      packets: tcpSegmentsPackets(payload, { dst: '1.2.4.2', dstPort: 80, srcPort: 41010 }, 17, true),
      domainMappings: [mapping('ooo.example', '1.2.4.2', 'HTTP_HOST', ['Direct_Observation'])],
      findings: ['rare-first-seen-domain', 'no-preceding-dns'],
      parseErrors: [],
      expected: {
        httpCount: 1,
        httpIncludes: [{ version: 'HTTP11', hostValue: 'ooo.example', parseStatus: 'Complete' }],
        mappingCount: 1,
        flowCount: 1
      }
    };
  }),

  scenario('tcp-retransmission', 'F2', 'A byte-identical retransmission does not duplicate the HTTP observation.', () => {
    const payload = httpRequest('retrans.example', '/r');
    const segments = tcpSegmentsPackets(payload, { dst: '1.2.4.3', dstPort: 80, srcPort: 41011, seq: 1000 }, 16, false);
    return {
      config: config(),
      packets: [...segments, { ...segments[0], timestamp: 1_100_000 }],
      domainMappings: [mapping('retrans.example', '1.2.4.3', 'HTTP_HOST', ['Direct_Observation'])],
      findings: ['rare-first-seen-domain', 'no-preceding-dns'],
      parseErrors: [],
      expected: { httpCount: 1, mappingCount: 1, flowCount: 1 }
    };
  }),

  scenario('tcp-overlap', 'F2', 'Conflicting overlapping segments keep the first bytes and emit an OverlapDetected event.', () => {
    const first = httpRequest('first.example', '/');
    const second = httpRequest('loser.example', '/');
    return {
      config: config(),
      packets: [
        tcpPacket(first, { dst: '1.2.4.4', dstPort: 80, srcPort: 41012, seq: 2000 }),
        tcpPacket(second, { dst: '1.2.4.4', dstPort: 80, srcPort: 41012, seq: 2000, timestamp: 1_100_000 })
      ],
      domainMappings: [mapping('first.example', '1.2.4.4', 'HTTP_HOST', ['Direct_Observation'])],
      findings: ['rare-first-seen-domain', 'no-preceding-dns'],
      parseErrors: [],
      expected: {
        httpCount: 1,
        httpIncludes: [{ hostValue: 'first.example' }],
        reassemblyEventIncludes: [{ type: 'OverlapDetected', policy: 'FirstWins' }]
      }
    };
  }),

  scenario('tcp-timeout', 'F2', 'A stream idle beyond the configured timeout is closed and a new connection instance is tracked.', () => {
    const first = httpRequest('timeout-one.example', '/one');
    const second = httpRequest('timeout-two.example', '/two');
    return {
      config: config(),
      packets: [
        tcpPacket(Buffer.alloc(0), { dst: '1.2.4.5', dstPort: 80, srcPort: 41013, seq: 100, flags: 0x02, timestamp: 1_000_000 }),
        tcpPacket(first, { dst: '1.2.4.5', dstPort: 80, srcPort: 41013, seq: 101, timestamp: 2_000_000 }),
        tcpPacket(Buffer.alloc(0), { dst: '1.2.4.5', dstPort: 80, srcPort: 41013, seq: 100 + first.length, flags: 0x10, timestamp: 3_000_000 }),
        tcpPacket(Buffer.alloc(0), { dst: '1.2.4.5', dstPort: 80, srcPort: 41013, seq: 3000, flags: 0x02, timestamp: 63_000_000 }),
        tcpPacket(second, { dst: '1.2.4.5', dstPort: 80, srcPort: 41013, seq: 3001, timestamp: 63_100_000 }),
        tcpPacket(Buffer.alloc(0), { dst: '1.2.4.5', dstPort: 80, srcPort: 41013, seq: 3001 + second.length, flags: 0x11, timestamp: 63_200_000 })
      ],
      domainMappings: [
        mapping('timeout-one.example', '1.2.4.5', 'HTTP_HOST', ['Direct_Observation']),
        mapping('timeout-two.example', '1.2.4.5', 'HTTP_HOST', ['Direct_Observation'])
      ],
      findings: ['no-preceding-dns'],
      parseErrors: [],
      expected: {
        flowCount: 2,
        flows: [
          { dstIp: '1.2.4.5', dstPort: 80, connectionInstance: 0 },
          { dstIp: '1.2.4.5', dstPort: 80, connectionInstance: 1 }
        ],
        httpCount: 2,
        httpIncludes: [{ hostValue: 'timeout-one.example' }, { hostValue: 'timeout-two.example' }],
        reassemblyEventIncludes: [{ type: 'Incomplete', reason: 'timeout' }]
      }
    };
  }),

  scenario('tcp-stream-limit', 'F2', 'Exceeding maxConcurrentStreams evicts the oldest stream with a structured event.', () => ({
    config: config({ maxConcurrentStreams: 1 }),
    packets: [
      tcpPacket(httpRequest('limit-one.example', '/'), { dst: '1.2.4.6', dstPort: 80, srcPort: 41014, timestamp: 1_000_000 }),
      tcpPacket(httpRequest('limit-two.example', '/'), { dst: '1.2.4.7', dstPort: 80, srcPort: 41015, timestamp: 1_100_000 })
    ],
    domainMappings: [
      mapping('limit-one.example', '1.2.4.6', 'HTTP_HOST', ['Direct_Observation']),
      mapping('limit-two.example', '1.2.4.7', 'HTTP_HOST', ['Direct_Observation'])
    ],
    findings: ['no-preceding-dns'],
    parseErrors: [],
    expected: {
      reassemblyEventIncludes: [{ type: 'Incomplete', reason: 'evicted: concurrent stream limit' }],
      httpCount: 2
    }
  }))
);

/* -------------------------------------------------------------------------- */
/* Helpers used by F1 byte-level scenarios                                    */
/* -------------------------------------------------------------------------- */

function dnsQueryPacketRaw(bytes) {
  return packet(p4(udp(bytes, 40000, 53), { src: CLIENT, dst: DNS_SERVER }));
}

function compressionLoopMessage(id) {
  const bytes = Buffer.alloc(18);
  bytes.writeUInt16BE(id, 0);
  bytes.writeUInt16BE(0x0100, 2);
  bytes.writeUInt16BE(1, 4);
  bytes.writeUInt16BE(0xc00c, 12);
  bytes.writeUInt16BE(1, 14);
  bytes.writeUInt16BE(1, 16);
  return bytes;
}

function truncatedDnsMessage(id) {
  const bytes = Buffer.alloc(12);
  bytes.writeUInt16BE(id, 0);
  bytes.writeUInt16BE(0x8180, 2);
  bytes.writeUInt16BE(1, 4);
  bytes.writeUInt16BE(1, 6);
  return bytes;
}

/* -------------------------------------------------------------------------- */
/* F3 — TLS / QUIC / HTTP                                                     */
/* -------------------------------------------------------------------------- */

add(
  scenario('tls-sni', 'F3', 'TLS SNI produces direct evidence and records the unavailable HTTP/2 authority as a flow note.', () => ({
    config: config(),
    packets: [tcpPacket(tlsClientHello({ sni: 'tls.example', alpn: ['h2'] }), { dst: '1.2.5.1', dstPort: 443, srcPort: 42000 })],
    domainMappings: [mapping('tls.example', '1.2.5.1', 'TLS_SNI', ['Direct_Observation'])],
    findings: ['rare-first-seen-domain', 'no-preceding-dns'],
    parseErrors: [],
    expected: {
      tlsCount: 1,
      tlsIncludes: [{ sniKind: 'Present', sniName: 'tls.example', alpnValues: ['h2'], parseStatus: 'Complete' }],
      httpCount: 0,
      notesInclude: [{ text: 'HTTP/2 over TLS, :authority not available without key log' }],
      attributions: [attribution('tls.example', 'TLS_SNI', 'Direct_Observation', { directHostEvidence: true })]
    }
  })),

  scenario('tls-no-sni', 'F3', 'A ClientHello without SNI yields SNI Absent and no domain mapping.', () => ({
    config: config(),
    packets: [tcpPacket(tlsClientHello({ sni: null, alpn: ['http/1.1'] }), { dst: '1.2.5.2', dstPort: 443, srcPort: 42001 })],
    domainMappings: [],
    findings: ['no-preceding-dns'],
    parseErrors: [],
    expected: {
      tlsCount: 1,
      tlsIncludes: [{ sniKind: 'Absent', alpnValues: ['http/1.1'], parseStatus: 'Complete' }],
      mappingCount: 0,
      attributions: [attribution(null, null, 'Unverified', { unknownReason: 'no SNI' })]
    }
  })),

  scenario('tls-ech', 'F3', 'ECH marks SNI Encrypted while preserving the outer name, never direct evidence.', () => ({
    config: config(),
    packets: [tcpPacket(tlsClientHello({ ech: true, sni: 'inner.example', outerSni: 'outer.example', alpn: ['h2'] }), { dst: '1.2.5.3', dstPort: 443, srcPort: 42002 })],
    domainMappings: [],
    findings: ['no-preceding-dns'],
    parseErrors: [],
    expected: {
      tlsCount: 1,
      tlsIncludes: [{ sniKind: 'Encrypted', outerName: 'outer.example', parseStatus: 'Complete' }],
      mappingCount: 0,
      attributions: [attribution(null, null, 'Unverified', { unknownReason: 'no SNI' })]
    }
  })),

  scenario('tls-multisegment', 'F3', 'An out-of-order multi-segment ClientHello is reassembled and parsed completely.', () => {
    const hello = tlsClientHello({ sni: 'tls-seg.example', alpn: ['h2'] });
    return {
      config: config(),
      packets: tcpSegmentsPackets(hello, { dst: '1.2.5.4', dstPort: 443, srcPort: 42003 }, 11, true),
      domainMappings: [mapping('tls-seg.example', '1.2.5.4', 'TLS_SNI', ['Direct_Observation'])],
      findings: ['rare-first-seen-domain', 'no-preceding-dns'],
      parseErrors: [],
      expected: {
        tlsCount: 1,
        tlsIncludes: [{ sniKind: 'Present', sniName: 'tls-seg.example', parseStatus: 'Complete' }],
        mappingCount: 1
      }
    };
  }),

  scenario('tls-ja3-ja4', 'F3', 'The deterministic ClientHello has known JA3 and JA4 values.', () => ({
    config: config(),
    packets: [tcpPacket(tlsClientHello({ sni: 'ja.example', alpn: ['h2'] }), { dst: '1.2.5.5', dstPort: 443, srcPort: 42004 })],
    domainMappings: [mapping('ja.example', '1.2.5.5', 'TLS_SNI', ['Direct_Observation'])],
    findings: ['rare-first-seen-domain', 'no-preceding-dns'],
    parseErrors: [],
    expected: {
      tlsIncludes: [{
        sniName: 'ja.example',
        ja3Hash: '16b014db1befd979a7d592fba56427d3',
        ja4Hash: 't13d0504h2_ea87f25c12e8_c82f5048b7e4',
        parseStatus: 'Complete'
      }]
    }
  })),

  scenario('quic-sni', 'F3', 'A real encrypted QUIC Initial is decrypted and yields SNI; the missing HTTP/3 authority is a flow note.', () => ({
    config: config(),
    packets: [packet(p4(udp(quicInitial({ sni: 'quic.example', alpn: ['h3'] }), 42005, 443), { src: CLIENT, dst: '1.2.5.6' }))],
    domainMappings: [mapping('quic.example', '1.2.5.6', 'TLS_SNI', ['Direct_Observation'])],
    findings: ['rare-first-seen-domain', 'no-preceding-dns'],
    parseErrors: [],
    expected: {
      quicCount: 1,
      quicIncludes: [{ sniKind: 'Present', sniName: 'quic.example', alpnValues: ['h3'], parseStatus: 'Complete' }],
      httpCount: 0,
      notesInclude: [{ text: 'HTTP/3 over QUIC, :authority unavailable without key log' }],
      attributions: [attribution('quic.example', 'TLS_SNI', 'Direct_Observation', { directHostEvidence: true })]
    }
  })),

  scenario('http11-host', 'F3', 'HTTP/1.1 Host is direct evidence on the identical flow.', () => ({
    config: config(),
    packets: [tcpPacket(httpRequest('http11.example', '/page'), { dst: '1.2.5.7', dstPort: 80, srcPort: 42006 })],
    domainMappings: [mapping('http11.example', '1.2.5.7', 'HTTP_HOST', ['Direct_Observation'])],
    findings: ['rare-first-seen-domain', 'no-preceding-dns'],
    parseErrors: [],
    expected: {
      httpCount: 1,
      httpIncludes: [{ version: 'HTTP11', hostValue: 'http11.example', method: 'GET', path: '/page', parseStatus: 'Complete' }],
      attributions: [attribution('http11.example', 'HTTP_HOST', 'Direct_Observation', { directHostEvidence: true })]
    }
  })),

  scenario('h2c-authority', 'F3', 'A real HPACK :authority in h2c is direct HTTP/2 evidence.', () => ({
    config: config(),
    packets: [tcpPacket(h2Headers('h2c.example', '/x'), { dst: '1.2.5.8', dstPort: 80, srcPort: 42007 })],
    domainMappings: [mapping('h2c.example', '1.2.5.8', 'HTTP2_AUTHORITY', ['Direct_Observation'])],
    findings: ['rare-first-seen-domain', 'no-preceding-dns'],
    parseErrors: [],
    expected: {
      httpCount: 1,
      httpIncludes: [{ version: 'HTTP2', hostValue: 'h2c.example', method: 'GET', path: '/x', parseStatus: 'Complete' }],
      attributions: [attribution('h2c.example', 'HTTP2_AUTHORITY', 'Direct_Observation', { directHostEvidence: true })]
    }
  })),

  scenario('tls-partial', 'F3', 'A truncated ClientHello is Partial and yields no SNI mapping.', () => ({
    config: config(),
    packets: [tcpPacket(tlsPartialClientHello({ sni: 'partial.example', alpn: ['h2'] }), { dst: '1.2.5.9', dstPort: 443, srcPort: 42008 })],
    domainMappings: [],
    findings: ['no-preceding-dns'],
    parseErrors: [],
    expected: {
      tlsCount: 1,
      tlsIncludes: [{ sniKind: 'Absent', parseStatus: 'Partial', parseReason: 'truncated cipher suites' }],
      mappingCount: 0
    }
  }))
);

/* -------------------------------------------------------------------------- */
/* F4 — Correlation and confidence                                            */
/* -------------------------------------------------------------------------- */

add(
  scenario('correlation-direct-tls', 'F4', 'TLS SNI on the identical flow is Direct_Observation.', () => ({
    config: config(),
    packets: [tcpPacket(tlsClientHello({ sni: 'direct-tls.example', alpn: ['h2'] }), { dst: '1.2.6.1', dstPort: 443, srcPort: 42100 })],
    domainMappings: [mapping('direct-tls.example', '1.2.6.1', 'TLS_SNI', ['Direct_Observation'])],
    findings: ['rare-first-seen-domain', 'no-preceding-dns'],
    parseErrors: [],
    expected: { attributions: [attribution('direct-tls.example', 'TLS_SNI', 'Direct_Observation', { directHostEvidence: true, ttlWindowValid: false })] }
  })),

  scenario('correlation-direct-http', 'F4', 'HTTP Host on the identical flow is Direct_Observation.', () => ({
    config: config(),
    packets: [tcpPacket(httpRequest('direct-http.example', '/'), { dst: '1.2.6.2', dstPort: 80, srcPort: 42101 })],
    domainMappings: [mapping('direct-http.example', '1.2.6.2', 'HTTP_HOST', ['Direct_Observation'])],
    findings: ['rare-first-seen-domain', 'no-preceding-dns'],
    parseErrors: [],
    expected: { attributions: [attribution('direct-http.example', 'HTTP_HOST', 'Direct_Observation', { directHostEvidence: true })] }
  })),

  scenario('correlation-strong', 'F4', 'Same-host DNS inside the effectiveTTL window is Strong_Correlation.', () => ({
    config: config(),
    packets: [
      ...dnsExchange({ name: 'strong.example', id: 0x4001, timestamp: 1_000_000 }, {
        timestamp: 2_000_000, records: [dnsAnswer('strong.example', 1, '1.2.6.3', 300)]
      }),
      tcpPacket(Buffer.from('not tls'), { dst: '1.2.6.3', dstPort: 443, srcPort: 42102, timestamp: 10_000_000 })
    ],
    domainMappings: [mapping('strong.example', '1.2.6.3', 'DNS_A', ['Strong_Correlation'])],
    findings: ['rare-first-seen-domain'],
    parseErrors: [],
    expected: {
      attributionCount: 2,
      attributionIncludes: [attribution('strong.example', 'DNS_A', 'Strong_Correlation', { ttlWindowValid: true, directHostEvidence: false, internalHost: CLIENT })]
    }
  })),

  scenario('correlation-weak-host', 'F4', 'DNS from a different internal host is Weak_Correlation.', () => ({
    config: config(),
    packets: [
      ...dnsExchange({ name: 'weak-host.example', id: 0x4002, src: CLIENT2, dst: DNS_SERVER, srcPort: 40001, timestamp: 1_000_000 }, {
        dst: CLIENT2, dstPort: 40001, timestamp: 2_000_000, records: [dnsAnswer('weak-host.example', 1, '1.2.6.4', 300)]
      }),
      tcpPacket(Buffer.from('x'), { dst: '1.2.6.4', dstPort: 443, srcPort: 42103, timestamp: 10_000_000 })
    ],
    domainMappings: [mapping('weak-host.example', '1.2.6.4', 'DNS_A', ['Weak_Correlation'])],
    findings: ['rare-first-seen-domain'],
    parseErrors: [],
    expected: {
      attributionCount: 2,
      attributionIncludes: [attribution('weak-host.example', 'DNS_A', 'Weak_Correlation', { ttlWindowValid: true, internalHost: CLIENT })]
    }
  })),

  scenario('correlation-weak-ttl', 'F4', 'A connection after effectiveTTL expiry is Weak_Correlation.', () => {
    const records = [dnsAnswer('weak-ttl.example', 1, '1.2.6.5', 5)];
    return {
      config: config(),
      packets: [
        ...dnsExchange({ name: 'weak-ttl.example', id: 0x4003, timestamp: 1_000_000 }, { timestamp: 2_000_000, records }),
        tcpPacket(Buffer.from('x'), { dst: '1.2.6.5', dstPort: 443, srcPort: 42104, timestamp: 10_000_000 })
      ],
      domainMappings: [mapping('weak-ttl.example', '1.2.6.5', 'DNS_A', ['Weak_Correlation'])],
      findings: ['rare-first-seen-domain'],
      parseErrors: [],
      expected: {
        attributionCount: 2,
        attributionIncludes: [attribution('weak-ttl.example', 'DNS_A', 'Weak_Correlation', { ttlWindowValid: false })]
      }
    };
  }),

  scenario('correlation-unverified', 'F4', 'A flow without DNS, TLS or HTTP evidence is Unverified with a reason.', () => ({
    config: config(),
    packets: [tcpPacket(Buffer.from('x'), { dst: '1.2.6.6', dstPort: 443, srcPort: 42105 })],
    domainMappings: [],
    findings: ['no-preceding-dns'],
    parseErrors: [],
    expected: {
      mappingCount: 0,
      attributions: [attribution(null, null, 'Unverified', { unknownReason: 'no SNI', ipAddress: '1.2.6.6' })]
    }
  })),

  scenario('correlation-ptr', 'F4', 'PTR evidence is enrichment only and never exceeds Weak_Correlation.', () => ({
    config: config(),
    packets: [
      ...dnsExchange({ name: '60.6.2.1.in-addr.arpa', id: 0x4004, qtype: 12, timestamp: 1_000_000 }, {
        qtype: 12, timestamp: 2_000_000, records: [dnsAnswer('60.6.2.1.in-addr.arpa', 12, 'ptr.example', 300)]
      }),
      tcpPacket(Buffer.from('x'), { dst: '1.2.6.60', dstPort: 443, srcPort: 42106, timestamp: 10_000_000 })
    ],
    domainMappings: [mapping('ptr.example', '1.2.6.60', 'PTR', ['Weak_Correlation'])],
    findings: ['no-preceding-dns'],
    parseErrors: [],
    expected: {
      attributionCount: 2,
      attributionIncludes: [attribution('ptr.example', 'PTR', 'Weak_Correlation', { ttlWindowValid: true, directHostEvidence: false })]
    }
  })),

  scenario('correlation-shared-ip', 'F4', 'Two domains resolving to one IP produce two side-by-side Strong candidates and no graph edge.', () => ({
    config: config(),
    packets: [
      ...dnsExchange({ name: 'shared-a.example', id: 0x4005, timestamp: 1_000_000 }, { timestamp: 2_000_000, records: [dnsAnswer('shared-a.example', 1, '1.2.6.7', 300)] }),
      ...dnsExchange({ name: 'shared-b.example', id: 0x4006, timestamp: 1_100_000 }, { timestamp: 2_100_000, records: [dnsAnswer('shared-b.example', 1, '1.2.6.7', 300)] }),
      tcpPacket(Buffer.from('x'), { dst: '1.2.6.7', dstPort: 443, srcPort: 42107, timestamp: 10_000_000 })
    ],
    domainMappings: [
      mapping('shared-a.example', '1.2.6.7', 'DNS_A', ['Strong_Correlation']),
      mapping('shared-b.example', '1.2.6.7', 'DNS_A', ['Strong_Correlation'])
    ],
    findings: ['rare-first-seen-domain'],
    parseErrors: [],
    expected: {
      mappingCount: 2,
      attributionCount: 3,
      attributionIncludes: [
        attribution('shared-a.example', 'DNS_A', 'Strong_Correlation'),
        attribution('shared-b.example', 'DNS_A', 'Strong_Correlation')
      ],
      app: { graph: { edgeCount: 0, falseSharedEdge: false } }
    }
  })),

  scenario('correlation-conflicting-host', 'F4', 'TLS SNI and HTTP Host on one flow yield two direct attributions and a mismatch indicator.', () => {
    const payload = Buffer.concat([
      tlsClientHello({ sni: 'conflict.example', alpn: ['h2'] }),
      httpRequest('conflict-host.example', '/x')
    ]);
    return {
      config: config(),
      packets: [tcpPacket(payload, { dst: '1.2.6.8', dstPort: 443, srcPort: 42108 })],
      domainMappings: [
        mapping('conflict-host.example', '1.2.6.8', 'HTTP_HOST', ['Direct_Observation']),
        mapping('conflict.example', '1.2.6.8', 'TLS_SNI', ['Direct_Observation'])
      ],
      findings: ['sni-http-host-mismatch', 'no-preceding-dns'],
      parseErrors: [],
      expected: {
        tlsCount: 1,
        httpCount: 1,
        httpIncludes: [{ version: 'HTTP11', hostValue: 'conflict-host.example' }],
        notesInclude: [{ text: 'HTTP/2 over TLS, :authority not available without key log' }],
        attributionCount: 2,
        attributionIncludes: [
          attribution('conflict.example', 'TLS_SNI', 'Direct_Observation'),
          attribution('conflict-host.example', 'HTTP_HOST', 'Direct_Observation')
        ]
      }
    };
  }),

  scenario('correlation-dual-stack', 'F4', 'A+AAAA mappings coexist while only the connected IPv4 flow is attributed.', () => ({
    config: config(),
    packets: [
      ...dnsExchange({ name: 'dual.example', id: 0x4007, timestamp: 1_000_000 }, { timestamp: 2_000_000, records: [dnsAnswer('dual.example', 1, '1.2.6.9', 300)] }),
      ...dnsExchange({ name: 'dual.example', id: 0x4008, qtype: 28, timestamp: 1_100_000 }, { qtype: 28, timestamp: 2_100_000, records: [dnsAnswer('dual.example', 28, '2001:db8::9', 300)] }),
      tcpPacket(tlsClientHello({ sni: 'dual.example', alpn: ['h2'] }), { dst: '1.2.6.9', dstPort: 443, srcPort: 42109, timestamp: 10_000_000 })
    ],
    domainMappings: [
      mapping('dual.example', '1.2.6.9', 'DNS_A', ['Strong_Correlation']),
      mapping('dual.example', '1.2.6.9', 'TLS_SNI', ['Direct_Observation']),
      mapping('dual.example', '2001:db8::9', 'DNS_AAAA', [])
    ],
    findings: [],
    parseErrors: [],
    expected: {
      mappingCount: 3,
      attributionCount: 3,
      attributionIncludes: [
        attribution('dual.example', 'TLS_SNI', 'Direct_Observation'),
        attribution('dual.example', 'DNS_A', 'Strong_Correlation')
      ]
    }
  })),

  scenario('correlation-two-hosts', 'F4', 'Two internal hosts resolving one domain to different IPs keep distinct FlowAttributions.', () => ({
    config: config(),
    packets: [
      ...dnsExchange({ name: 'two-hosts.example', id: 0x4009, src: CLIENT, dst: DNS_SERVER, srcPort: 40002, timestamp: 1_000_000 }, {
        dst: CLIENT, dstPort: 40002, timestamp: 2_000_000, records: [dnsAnswer('two-hosts.example', 1, '1.2.6.10', 300)]
      }),
      ...dnsExchange({ name: 'two-hosts.example', id: 0x400a, src: CLIENT2, dst: DNS_SERVER, srcPort: 40003, timestamp: 1_100_000 }, {
        dst: CLIENT2, dstPort: 40003, timestamp: 2_100_000, records: [dnsAnswer('two-hosts.example', 1, '1.2.6.11', 300)]
      }),
      tcpPacket(Buffer.from('x'), { src: CLIENT, dst: '1.2.6.10', dstPort: 443, srcPort: 42110, timestamp: 10_000_000 }),
      tcpPacket(Buffer.from('x'), { src: CLIENT2, dst: '1.2.6.11', dstPort: 443, srcPort: 42111, timestamp: 10_100_000 })
    ],
    domainMappings: [
      mapping('two-hosts.example', '1.2.6.10', 'DNS_A', ['Strong_Correlation']),
      mapping('two-hosts.example', '1.2.6.11', 'DNS_A', ['Strong_Correlation'])
    ],
    findings: [],
    parseErrors: [],
    expected: {
      attributionCount: 4,
      attributionIncludes: [
        attribution('two-hosts.example', 'DNS_A', 'Strong_Correlation', { internalHost: CLIENT, ipAddress: '1.2.6.10' }),
        attribution('two-hosts.example', 'DNS_A', 'Strong_Correlation', { internalHost: CLIENT2, ipAddress: '1.2.6.11' })
      ]
    }
  })),

  scenario('correlation-midstream', 'F4', 'Capture-started-mid-session is Unverified and suppresses no-preceding-DNS.', () => ({
    config: config({ captureStartedMidSession: true }),
    packets: [tcpPacket(Buffer.from('x'), { dst: '1.2.6.12', dstPort: 443, srcPort: 42112 })],
    domainMappings: [],
    findings: [],
    findingExcludes: ['no-preceding-dns'],
    parseErrors: [],
    expected: {
      attributions: [attribution(null, null, 'Unverified', { unknownReason: 'no SNI' })]
    }
  }))
);

/* -------------------------------------------------------------------------- */
/* F5 — Detection rules                                                      */
/* -------------------------------------------------------------------------- */

add(
  scenario('detect-dga', 'F5', 'A domain matching four DGA indicators raises dga-like-domain.', () => ({
    config: config(),
    packets: dnsExchange({ name: 'qzxvbnmkjhgfdertp.com', id: 0x5001 }, { records: [dnsAnswer('qzxvbnmkjhgfdertp.com', 1, '1.2.7.1', 300)] }),
    domainMappings: [mapping('qzxvbnmkjhgfdertp.com', '1.2.7.1', 'DNS_A')],
    findings: ['dga-like-domain'],
    parseErrors: [],
    expected: { dnsCount: 1 }
  })),

  scenario('detect-dga-allowlist', 'F5', 'A configured allowlist suppresses the DGA heuristic.', () => ({
    config: config({ allowlist: ['qzxvbnmkjhgfdertp.com'] }),
    packets: dnsExchange({ name: 'qzxvbnmkjhgfdertp.com', id: 0x5002 }, { records: [dnsAnswer('qzxvbnmkjhgfdertp.com', 1, '1.2.7.1', 300)] }),
    domainMappings: [mapping('qzxvbnmkjhgfdertp.com', '1.2.7.1', 'DNS_A')],
    findings: ['rare-first-seen-domain'],
    findingExcludes: ['dga-like-domain'],
    parseErrors: [],
    expected: { dnsCount: 1 }
  })),

  scenario('detect-tunnel', 'F5', 'Ten or more long, distinct TXT subdomain queries raise dns-tunneling-indicator.', () => {
    const packets = [];
    for (let index = 0; index < 12; index++) {
      const label = index.toString(16).padStart(2, '0').repeat(24);
      const name = `${label}.tunnel.example`;
      packets.push(
        dnsQueryPacket({ name, id: 0x5100 + index, qtype: 16, timestamp: 1_000_000 + index * 1_000_000 }),
        dnsResponsePacket({ name, id: 0x5100 + index, qtype: 16, timestamp: 1_050_000 + index * 1_000_000, records: [dnsAnswer(name, 16, 'ok', 60)] })
      );
    }
    return {
      config: config(),
      packets,
      domainMappings: [],
      findings: ['dns-tunneling-indicator'],
      parseErrors: [],
      expected: { dnsCount: 12, mappingCount: 0 }
    };
  }),

  scenario('detect-tunnel-dkim', 'F5', 'DKIM key queries are excluded from the tunneling heuristic.', () => {
    const packets = [];
    for (let index = 0; index < 12; index++) {
      const name = `s${index.toString().padStart(2, '0')}._domainkey.example.com`;
      packets.push(
        dnsQueryPacket({ name, id: 0x5200 + index, qtype: 16, timestamp: 1_000_000 + index * 1_000_000 }),
        dnsResponsePacket({ name, id: 0x5200 + index, qtype: 16, timestamp: 1_050_000 + index * 1_000_000, records: [dnsAnswer(name, 16, 'v=DKIM1', 60)] })
      );
    }
    return {
      config: config(),
      packets,
      domainMappings: [],
      findings: [],
      findingExcludes: ['dns-tunneling-indicator'],
      parseErrors: [],
      expected: { dnsCount: 12 }
    };
  }),

  scenario('detect-beacon', 'F5', 'Ten connections at a regular interval over one hour raise beaconing-indicator.', () => {
    const packets = [];
    for (let index = 0; index < 10; index++) {
      packets.push(tcpPacket(Buffer.from('x'), {
        dst: '1.2.7.2', dstPort: 443, srcPort: 43000 + index,
        timestamp: 1_000_000 + index * 400_000_000
      }));
    }
    return {
      config: config(),
      packets,
      domainMappings: [],
      findings: ['beaconing-indicator', 'no-preceding-dns'],
      parseErrors: [],
      expected: { flowCount: 10 }
    };
  }),

  scenario('detect-beacon-low-count', 'F5', 'Nine periodic connections are below the beacon minimum and must not raise beaconing.', () => {
    const packets = [];
    for (let index = 0; index < 9; index++) {
      packets.push(tcpPacket(Buffer.from('x'), {
        dst: '1.2.7.3', dstPort: 443, srcPort: 43100 + index,
        timestamp: 1_000_000 + index * 500_000_000
      }));
    }
    return {
      config: config(),
      packets,
      domainMappings: [],
      findings: ['no-preceding-dns'],
      findingExcludes: ['beaconing-indicator'],
      parseErrors: [],
      expected: { flowCount: 9 }
    };
  }),

  scenario('detect-nxdomain', 'F5', 'Twenty-one NXDOMAIN answers spanning the full window raise excessive-nxdomain-rate.', () => {
    const packets = [];
    for (let index = 0; index < 21; index++) {
      const name = `nx${index}.example`;
      packets.push(
        dnsQueryPacket({ name, id: 0x5300 + index, timestamp: 1_000_000 + index * 15_000_000 }),
        dnsResponsePacket({ name, id: 0x5300 + index, responseCode: 'NXDOMAIN', timestamp: 1_050_000 + index * 15_000_000 })
      );
    }
    return {
      config: config(),
      packets,
      domainMappings: [],
      findings: ['excessive-nxdomain-rate'],
      parseErrors: [],
      expected: { dnsCount: 21, mappingCount: 0 }
    };
  }),

  scenario('detect-nxdomain-low', 'F5', 'Nineteen NXDOMAIN answers are below threshold and must not raise excessive-nxdomain-rate.', () => {
    const packets = [];
    for (let index = 0; index < 19; index++) {
      const name = `low-nx${index}.example`;
      packets.push(
        dnsQueryPacket({ name, id: 0x5400 + index, timestamp: 1_000_000 + index * 16_000_000 }),
        dnsResponsePacket({ name, id: 0x5400 + index, responseCode: 'NXDOMAIN', timestamp: 1_050_000 + index * 16_000_000 })
      );
    }
    return {
      config: config(),
      packets,
      domainMappings: [],
      findings: [],
      findingExcludes: ['excessive-nxdomain-rate'],
      parseErrors: [],
      expected: { dnsCount: 19 }
    };
  }),

  scenario('detect-no-dns', 'F5', 'An external connection without a prior DNS answer raises no-preceding-dns.', () => ({
    config: config(),
    packets: [tcpPacket(Buffer.from('x'), { dst: '1.2.7.4', dstPort: 443, srcPort: 43200 })],
    domainMappings: [],
    findings: ['no-preceding-dns'],
    parseErrors: [],
    expected: { attributions: [attribution(null, null, 'Unverified')] }
  })),

  scenario('detect-prior-dns', 'F5', 'A prior DNS answer suppresses no-preceding-dns and yields Strong_Correlation.', () => ({
    config: config(),
    packets: [
      ...dnsExchange({ name: 'prior.example', id: 0x5501, timestamp: 1_000_000 }, { timestamp: 2_000_000, records: [dnsAnswer('prior.example', 1, '1.2.7.5', 300)] }),
      tcpPacket(Buffer.from('x'), { dst: '1.2.7.5', dstPort: 443, srcPort: 43201, timestamp: 10_000_000 })
    ],
    domainMappings: [mapping('prior.example', '1.2.7.5', 'DNS_A', ['Strong_Correlation'])],
    findings: ['rare-first-seen-domain'],
    findingExcludes: ['no-preceding-dns'],
    parseErrors: [],
    expected: {
      attributionCount: 2,
      attributionIncludes: [attribution('prior.example', 'DNS_A', 'Strong_Correlation')]
    }
  })),

  scenario('detect-dot', 'F5', 'A connection to TCP port 853 raises the DoT indicator and dashboard warning.', () => ({
    config: config(),
    packets: [tcpPacket(tlsClientHello({ sni: 'dot.example', alpn: ['h2'] }), { dst: '1.2.7.6', dstPort: 853, srcPort: 43202 })],
    domainMappings: [mapping('dot.example', '1.2.7.6', 'TLS_SNI', ['Direct_Observation'])],
    findings: ['dot-likely', 'rare-first-seen-domain'],
    parseErrors: [],
    expected: {
      app: {
        encryptedDns: {
          present: true,
          message: 'Encrypted DNS likely, domain mapping may be incomplete.',
          indicatorCount: 1
        }
      }
    }
  })),

  scenario('detect-doh', 'F5', 'A connection to a configured DoH resolver raises the DoH indicator.', () => ({
    config: config({ knownDohResolvers: ['1.1.1.1'] }),
    packets: [tcpPacket(tlsClientHello({ sni: 'cloudflare-dns.com', alpn: ['h2'] }), { dst: '1.1.1.1', dstPort: 443, srcPort: 43203 })],
    domainMappings: [mapping('cloudflare-dns.com', '1.1.1.1', 'TLS_SNI', ['Direct_Observation'])],
    findings: ['doh-likely', 'no-preceding-dns'],
    parseErrors: [],
    expected: { app: { encryptedDns: { present: true, indicatorCount: 1 } } }
  }))
);

/* -------------------------------------------------------------------------- */
/* F6 — Robustness                                                           */
/* -------------------------------------------------------------------------- */

function pcapRecordHeader(capturedLength, originalLength = capturedLength) {
  const header = Buffer.alloc(16);
  header.writeUInt32LE(1, 0);
  header.writeUInt32LE(0, 4);
  header.writeUInt32LE(capturedLength, 8);
  header.writeUInt32LE(originalLength, 12);
  return header;
}

const validPcapng = pcapngBytes([{ bytes: ethernet(ipv4(udp(dnsQuery('corrupt.example'), 40000, 53))) }]);

add(
  scenario('robust-truncated-pcap', 'F6', 'A PCAP record cut off mid-payload yields a Truncated error and stops cleanly.', () => ({
    config: config(),
    rawBytes: Buffer.concat([pcapGlobalHeader(), pcapRecordHeader(100), Buffer.from('0123456789')]),
    domainMappings: [], findings: [], parseErrors: ['Truncated'],
    expected: { packetCount: 0, parseErrorCodes: ['Truncated'] }
  })),

  scenario('robust-corrupt-pcapng', 'F6', 'A corrupted PCAPNG block trailer yields Malformed without throwing.', () => {
    const bytes = Buffer.from(validPcapng);
    bytes.writeUInt32LE(0xdeadbeef, bytes.length - 4);
    return {
      config: config(),
      extension: 'pcapng',
      rawBytes: bytes,
      domainMappings: [], findings: [], parseErrors: ['Malformed'],
      expected: { packetCount: 0, parseErrorCodes: ['Malformed', 'Truncated'] }
    };
  }),

  scenario('robust-empty', 'F6', 'A zero-byte capture yields the Truncated empty-file error.', () => ({
    config: config(),
    rawBytes: Buffer.alloc(0),
    domainMappings: [], findings: [], parseErrors: ['Truncated'],
    expected: { packetCount: 0, parseErrorCodes: ['Truncated'] }
  })),

  scenario('robust-oversized', 'F6', 'A captured length above maxPacketAlloc is rejected with OversizedField.', () => ({
    config: config(),
    rawBytes: Buffer.concat([pcapGlobalHeader(), pcapRecordHeader(2_000_000)]),
    domainMappings: [], findings: [], parseErrors: ['OversizedField'],
    expected: { packetCount: 0, parseErrorCodes: ['OversizedField'] }
  })),

  scenario('robust-pointer-loop', 'F6', 'A maximum-depth compression pointer loop is contained as a parse error.', () => ({
    config: config(),
    packets: [dnsQueryPacketRaw(compressionLoopMessage(0x6001))],
    domainMappings: [], findings: [], parseErrors: ['CompressionLoop'],
    expected: { packetCount: 1, dnsCount: 0 }
  }))
);

/* -------------------------------------------------------------------------- */
/* F7 — Application-level scenarios                                          */
/* -------------------------------------------------------------------------- */

add(
  scenario('app-dashboard', 'F7', 'Dashboard summary, DNS health and top domains reflect the capture.', () => ({
    config: config(),
    packets: [
      ...dnsExchange({ name: 'dashboard.example', id: 0x7001, timestamp: 1_000_000 }, { timestamp: 2_000_000, records: [dnsAnswer('dashboard.example', 1, '1.2.8.1', 300)] }),
      tcpPacket(tlsClientHello({ sni: 'dashboard.example', alpn: ['h2'] }), { dst: '1.2.8.1', dstPort: 443, srcPort: 44000, timestamp: 10_000_000 })
    ],
    domainMappings: [
      mapping('dashboard.example', '1.2.8.1', 'DNS_A', ['Strong_Correlation']),
      mapping('dashboard.example', '1.2.8.1', 'TLS_SNI', ['Direct_Observation'])
    ],
    findings: ['rare-first-seen-domain'],
    parseErrors: [],
    expected: {
      app: {
        dashboard: {
          summary: {
            totalPacketCount: 3,
            totalUniqueInternalHosts: 1,
            totalUniqueDomains: 1,
            totalMappings: 2,
            totalFlowAttributions: 3
          },
          dnsHealth: { totalQueries: 1, totalResponses: 1, unanswered: 0, unsolicited: 0 },
          topDomains: ['dashboard.example'],
          encryptedDnsMessage: null,
          allIndicatorOnly: true
        }
      }
    }
  })),

  scenario('app-explorer-filter', 'F7', 'Packet Explorer filters to the exact destination IP subset.', () => ({
    config: config(),
    packets: [
      ...dnsExchange({ name: 'explorer.example', id: 0x7002, timestamp: 1_000_000 }, { timestamp: 2_000_000, records: [dnsAnswer('explorer.example', 1, '1.2.8.2', 300)] }),
      tcpPacket(httpRequest('explorer.example', '/x'), { dst: '1.2.8.2', dstPort: 80, srcPort: 44001, timestamp: 10_000_000 }),
      tcpPacket(Buffer.from('x'), { dst: '1.2.8.3', dstPort: 443, srcPort: 44002, timestamp: 11_000_000 })
    ],
    domainMappings: [
      mapping('explorer.example', '1.2.8.2', 'DNS_A', ['Strong_Correlation']),
      mapping('explorer.example', '1.2.8.2', 'HTTP_HOST', ['Direct_Observation'])
    ],
    findings: ['rare-first-seen-domain', 'no-preceding-dns'],
    parseErrors: [],
    expected: {
      app: {
        explorer: {
          query: { filters: { dstIp: '1.2.8.2' } },
          total: 1,
          pageCount: 1,
          rowIps: ['1.2.8.2'],
          rowDomains: ['explorer.example']
        }
      }
    }
  })),

  scenario('app-three-click', 'F7', 'Dashboard → investigation → packets is reachable in at most three clicks.', () => ({
    config: config(),
    packets: [
      ...dnsExchange({ name: 'journey.example', id: 0x7003, timestamp: 1_000_000 }, { timestamp: 2_000_000, records: [dnsAnswer('journey.example', 1, '1.2.8.4', 300)] }),
      tcpPacket(tlsClientHello({ sni: 'journey.example', alpn: ['h2'] }), { dst: '1.2.8.4', dstPort: 443, srcPort: 44003, timestamp: 10_000_000 })
    ],
    domainMappings: [
      mapping('journey.example', '1.2.8.4', 'DNS_A', ['Strong_Correlation']),
      mapping('journey.example', '1.2.8.4', 'TLS_SNI', ['Direct_Observation'])
    ],
    findings: ['rare-first-seen-domain'],
    parseErrors: [],
    expected: {
      app: {
        journey: { domain: 'journey.example', maxClicks: 3, withinLimit: true, hasPacketsRoute: true, hasReturnedPackets: true },
        investigation: { domain: 'journey.example', dnsCount: 1, tlsCount: 1, attributionCount: 2, hasPacketsRoute: true }
      }
    }
  })),

  scenario('app-note-persist', 'F7', 'An analyst note survives canonical export and session restore.', () => ({
    config: config(),
    packets: dnsExchange({ name: 'note.example', id: 0x7004 }, { records: [dnsAnswer('note.example', 1, '1.2.8.5', 300)] }),
    domainMappings: [mapping('note.example', '1.2.8.5', 'DNS_A')],
    findings: ['rare-first-seen-domain'],
    parseErrors: [],
    expected: {
      app: {
        notes: {
          target: 'domain:note.example', text: 'Reviewed and benign',
          saved: true, exportContains: true, restoredCount: 1, restoredText: 'Reviewed and benign'
        }
      }
    }
  })),

  scenario('app-export-json', 'F7', 'JSON export contains every required section and indicator labels.', () => ({
    config: config(),
    packets: dnsExchange({ name: 'export-json.example', id: 0x7005 }, { records: [dnsAnswer('export-json.example', 1, '1.2.8.6', 300)] }),
    domainMappings: [mapping('export-json.example', '1.2.8.6', 'DNS_A')],
    findings: ['rare-first-seen-domain'],
    parseErrors: [],
    expected: {
      app: {
        exportJson: {
          requiredKeys: ['format', 'formatVersion', 'mappings', 'flowAttributions', 'dns', 'tls', 'quic', 'http', 'flows', 'findings', 'glossary'],
          format: 'packetscope-domain-intelligence', formatVersion: 1,
          mappingCount: 1, findingCount: 1, requiredKeysPresent: true, allIndicators: true
        }
      }
    }
  })),

  scenario('app-export-csv', 'F7', 'CSV export contains the expected mapping row and safe header.', () => ({
    config: config(),
    packets: dnsExchange({ name: 'csv.example', id: 0x7006 }, { records: [dnsAnswer('csv.example', 1, '1.2.8.7', 300)] }),
    domainMappings: [mapping('csv.example', '1.2.8.7', 'DNS_A')],
    findings: ['rare-first-seen-domain'],
    parseErrors: [],
    expected: {
      app: {
        exportCsv: {
          contains: ['csv.example', '1.2.8.7', 'DNS_A'],
          rowCount: 1, containsAll: true, headerPresent: true
        }
      }
    }
  })),

  scenario('app-graph', 'F7', 'The graph renders direct and strong edges but no inferred shared-IP edge.', () => ({
    config: config(),
    packets: [
      ...dnsExchange({ name: 'graph.example', id: 0x7007, timestamp: 1_000_000 }, { timestamp: 2_000_000, records: [dnsAnswer('graph.example', 1, '1.2.8.8', 300)] }),
      tcpPacket(httpRequest('graph.example', '/g'), { dst: '1.2.8.8', dstPort: 80, srcPort: 44004, timestamp: 10_000_000 })
    ],
    domainMappings: [
      mapping('graph.example', '1.2.8.8', 'DNS_A', ['Strong_Correlation']),
      mapping('graph.example', '1.2.8.8', 'HTTP_HOST', ['Direct_Observation'])
    ],
    findings: ['rare-first-seen-domain'],
    parseErrors: [],
    expected: {
      app: {
        graph: { edgeCount: 2, associationEdgeCount: 0, falseSharedEdge: false, noFalseEdgeRule: true }
      }
    }
  })),

  scenario('app-explanation', 'F7', 'Every flow attribution receives a non-empty explanation sentence.', () => ({
    config: config(),
    packets: [
      ...dnsExchange({ name: 'explain.example', id: 0x7008, timestamp: 1_000_000 }, { timestamp: 2_000_000, records: [dnsAnswer('explain.example', 1, '1.2.8.9', 300)] }),
      tcpPacket(Buffer.from('x'), { dst: '1.2.8.9', dstPort: 443, srcPort: 44005, timestamp: 10_000_000 }),
      tcpPacket(Buffer.from('x'), { dst: '1.2.8.10', dstPort: 443, srcPort: 44006, timestamp: 11_000_000 })
    ],
    domainMappings: [mapping('explain.example', '1.2.8.9', 'DNS_A', ['Strong_Correlation'])],
    findings: ['rare-first-seen-domain', 'no-preceding-dns'],
    parseErrors: [],
    expected: {
      app: { explanation: { count: 3, allNonEmpty: true, directMentioned: false } }
    }
  })),

  scenario('app-encrypted-dns', 'F7', 'Encrypted DNS is indicated on the dashboard when DoT is observed.', () => ({
    config: config(),
    packets: [tcpPacket(tlsClientHello({ sni: 'private-dns.example', alpn: ['h2'] }), { dst: '1.2.8.11', dstPort: 853, srcPort: 44007 })],
    domainMappings: [mapping('private-dns.example', '1.2.8.11', 'TLS_SNI', ['Direct_Observation'])],
    findings: ['dot-likely', 'possible-doh-sni'],
    parseErrors: [],
    expected: {
      app: {
        encryptedDns: { present: true, message: 'Encrypted DNS likely, domain mapping may be incomplete.', indicatorCount: 1 },
        dashboard: { encryptedDnsMessage: 'Encrypted DNS likely, domain mapping may be incomplete.' }
      }
    }
  }))
);

/* -------------------------------------------------------------------------- */
/* Additional scenarios                                                      */
/* -------------------------------------------------------------------------- */

add(
  scenario('sni-http-mismatch', 'Additional', 'SNI and HTTP Host differing on one flow raise sni-http-host-mismatch.', () => {
    const payload = Buffer.concat([
      tlsClientHello({ sni: 'mismatch.example', alpn: ['h2'] }),
      httpRequest('actual.example', '/m')
    ]);
    return {
      config: config(),
      packets: [tcpPacket(payload, { dst: '1.2.9.1', dstPort: 443, srcPort: 45000 })],
      domainMappings: [
        mapping('actual.example', '1.2.9.1', 'HTTP_HOST', ['Direct_Observation']),
        mapping('mismatch.example', '1.2.9.1', 'TLS_SNI', ['Direct_Observation'])
      ],
      findings: ['sni-http-host-mismatch', 'no-preceding-dns'],
      parseErrors: [],
      expected: {
        tlsCount: 1, httpCount: 1,
        httpIncludes: [{ version: 'HTTP11', hostValue: 'actual.example' }],
        notesInclude: [{ text: 'HTTP/2 over TLS, :authority not available without key log' }]
      }
    };
  }),

  scenario('punycode-lookalike', 'Additional', 'A mixed-script Punycode label resembling a brand raises punycode-idn-lookalike.', () => ({
    config: config(),
    packets: dnsExchange({ name: 'xn--pypal-4ve.com', id: 0x8001 }, { records: [dnsAnswer('xn--pypal-4ve.com', 1, '1.2.9.2', 300)] }),
    domainMappings: [mapping('xn--pypal-4ve.com', '1.2.9.2', 'DNS_A')],
    findings: ['punycode-idn-lookalike'],
    parseErrors: [],
    expected: { dnsCount: 1 }
  })),

  scenario('blocklist', 'Additional', 'An analyst-supplied blocklist match raises blocklist-match.', () => ({
    config: config({ blocklist: ['blocklisted.example'] }),
    packets: dnsExchange({ name: 'blocklisted.example', id: 0x8002 }, { records: [dnsAnswer('blocklisted.example', 1, '1.2.9.3', 300)] }),
    domainMappings: [mapping('blocklisted.example', '1.2.9.3', 'DNS_A')],
    findings: ['blocklist-match'],
    parseErrors: [],
    expected: { dnsCount: 1 }
  })),

  scenario('h2c-vs-tls-authority', 'Additional', 'h2c :authority is available while TLS HTTP/2 :authority is marked unavailable.', () => {
    const h2c = h2Headers('h2c-clear.example', '/h2c');
    const hello = tlsClientHello({ sni: 'tls-h2.example', alpn: ['h2'] });
    return {
      config: config(),
      packets: [
        tcpPacket(h2c, { dst: '1.2.9.4', dstPort: 80, srcPort: 45001, timestamp: 1_000_000 }),
        tcpPacket(hello, { dst: '1.2.9.5', dstPort: 443, srcPort: 45002, timestamp: 2_000_000 })
      ],
      domainMappings: [
        mapping('h2c-clear.example', '1.2.9.4', 'HTTP2_AUTHORITY', ['Direct_Observation']),
        mapping('tls-h2.example', '1.2.9.5', 'TLS_SNI', ['Direct_Observation'])
      ],
      findings: ['rare-first-seen-domain', 'no-preceding-dns'],
      parseErrors: [],
      expected: {
        httpCount: 1,
        httpIncludes: [
          { version: 'HTTP2', hostValue: 'h2c-clear.example', parseStatus: 'Complete' }
        ],
        notesInclude: [{ text: 'HTTP/2 over TLS, :authority not available without key log' }],
        tlsCount: 1
      }
    };
  })
);

/* -------------------------------------------------------------------------- */
/* Export                                                                     */
/* -------------------------------------------------------------------------- */

export const scenarioCatalog = Object.freeze(scenarios.map(({ id, category, description }) => ({ id, category, description })));
export const scenarioIds = Object.freeze(scenarios.map(item => item.id));

export function getScenario(id) {
  return scenarios.find(item => item.id === id) ?? null;
}

export function allScenarios() {
  return [...scenarios];
}

export function scenarioCounts() {
  const counts = {};
  for (const item of scenarios) counts[item.category] = (counts[item.category] ?? 0) + 1;
  return counts;
}

export default scenarios;
