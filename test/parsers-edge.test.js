import test from 'node:test';
import assert from 'node:assert/strict';
import { readCaptureBytes, decodeLink, decodeIp } from '../src/capture.js';
import { decodeTcp, decodeUdp, transportName, protocolForPorts } from '../src/transport.js';
import { parseClientHelloBytes, extractTls } from '../src/tls.js';
import { QuicExtractor, extractQuic } from '../src/quic.js';
import { extractHttpAll, extractHttp, findHttpRequestStart, http2OverTlsPartial, http3Partial } from '../src/http.js';
import { HpackDecoder, encodeHpack, huffmanDecode, huffmanEncode } from '../src/hpack.js';
import {
  ethernet, ipv4, ipv6, tcp, udp, sll, nullLoopback, tlsClientHello, quicInitial,
  quicUnsupported
} from '../src/generator.js';

const META = Object.freeze({
  srcIp: '10.0.0.5', srcPort: 40_000, dstIp: '198.51.100.7', dstPort: 443,
  packetNumber: 1, timestamp: 1_000_000, byteOffset: 0, connectionInstance: 0,
  evidence: { packetNumber: 1, byteOffset: 0, captureTimestamp: 1_000_000, layerOffset: 0, layerLength: 1 }
});

/* -------------------------------------------------------------------------- */
/* PCAPNG block construction helpers                                          */
/* -------------------------------------------------------------------------- */

const pad4 = buffer => {
  const out = Buffer.alloc(Math.ceil(buffer.length / 4) * 4);
  buffer.copy(out);
  return out;
};
const u16le = n => { const b = Buffer.alloc(2); b.writeUInt16LE(n & 0xffff); return b; };
const u32le = n => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b; };
const u16be = n => { const b = Buffer.alloc(2); b.writeUInt16BE(n & 0xffff); return b; };
const u32be = n => { const b = Buffer.alloc(4); b.writeUInt32BE(n >>> 0); return b; };

function block(type, body, { little = true, declaredLength = null, trailer = null } = {}) {
  const padded = pad4(Buffer.from(body ?? []));
  const length = 12 + padded.length;
  const head = little ? Buffer.concat([u32le(type), u32le(declaredLength ?? length)])
    : Buffer.concat([u32be(type), u32be(declaredLength ?? length)]);
  const tail = little ? u32le(trailer ?? length) : u32be(trailer ?? length);
  return Buffer.concat([head, padded, tail]);
}

function section({ little = true, bom = 0x1a2b3c4d, bodyLength = 16 } = {}) {
  const body = Buffer.alloc(bodyLength);
  if (bodyLength >= 4) little ? body.writeUInt32LE(bom, 0) : body.writeUInt32BE(bom, 0);
  if (bodyLength >= 8) { little ? body.writeUInt16LE(1, 4) : body.writeUInt16BE(1, 4); }
  for (let i = 8; i < Math.min(bodyLength, 16); i++) body[i] = 0xff;
  return block(0x0a0d0d0a, body, { little });
}

function idb({ linkType = 1, options = [], little = true } = {}) {
  const fixed = Buffer.alloc(8);
  little ? fixed.writeUInt16LE(linkType, 0) : fixed.writeUInt16BE(linkType, 0);
  little ? fixed.writeUInt32LE(65_535, 4) : fixed.writeUInt32BE(65_535, 4);
  const blocks = [];
  for (const [code, value] of options) {
    const raw = Buffer.from(value);
    const option = Buffer.alloc(4 + Math.ceil(raw.length / 4) * 4);
    little ? option.writeUInt16LE(code, 0) : option.writeUInt16BE(code, 0);
    little ? option.writeUInt16LE(raw.length, 2) : option.writeUInt16BE(raw.length, 2);
    raw.copy(option, 4);
    blocks.push(option);
  }
  blocks.push(Buffer.alloc(4));
  return block(1, Buffer.concat([fixed, ...blocks]), { little });
}

function epb(packet, {
  interfaceIndex = 0, timestamp = 1_000_000, capturedLength = null, originalLength = null,
  little = true, trailer = null
} = {}) {
  const bytes = Buffer.from(packet);
  const hi = Math.floor(timestamp / 2 ** 32);
  const lo = timestamp >>> 0;
  const body = Buffer.alloc(20 + Math.ceil(bytes.length / 4) * 4);
  little ? body.writeUInt32LE(interfaceIndex, 0) : body.writeUInt32BE(interfaceIndex, 0);
  little ? body.writeUInt32LE(hi, 4) : body.writeUInt32BE(hi, 4);
  little ? body.writeUInt32LE(lo, 8) : body.writeUInt32BE(lo, 8);
  little ? body.writeUInt32LE(capturedLength ?? bytes.length, 12) : body.writeUInt32BE(capturedLength ?? bytes.length, 12);
  little ? body.writeUInt32LE(originalLength ?? bytes.length, 16) : body.writeUInt32BE(originalLength ?? bytes.length, 16);
  bytes.copy(body, 20);
  return block(6, body, { little, trailer });
}

function spb(packet, { originalLength = null } = {}) {
  const bytes = Buffer.from(packet);
  const body = Buffer.alloc(4 + Math.ceil(bytes.length / 4) * 4);
  body.writeUInt32LE(originalLength ?? bytes.length, 0);
  bytes.copy(body, 4);
  return block(3, body);
}

function nrbRecord(type, payload) {
  const value = Buffer.from(payload);
  const record = Buffer.alloc(4 + Math.ceil(value.length / 4) * 4);
  record.writeUInt16LE(type, 0);
  record.writeUInt16LE(value.length, 2);
  value.copy(record, 4);
  return record;
}
function nrb(records) {
  return block(4, Buffer.concat([...records, Buffer.alloc(4)]));
}

const validPacket = () => ethernet(ipv4(Buffer.from('edge'), { protocol: 6 }));

/* -------------------------------------------------------------------------- */
/* Capture robustness                                                         */
/* -------------------------------------------------------------------------- */

test('PCAPNG reports malformed structures and recovers where possible', () => {
  const packet = validPacket();
  const invalidBom = Buffer.concat([
    section({ bom: 0xdeadbeef }),
    section(), idb(), epb(packet)
  ]);
  const invalidBomResult = readCaptureBytes(invalidBom);
  assert.equal(invalidBomResult.packets.length, 1);
  assert.ok(invalidBomResult.errors.some(error => error.code === 'Malformed' && /byte-order/.test(error.reason)));

  const unknown = Buffer.concat([
    section(), idb(), block(0x1234, Buffer.from('unknown')), epb(packet)
  ]);
  const unknownResult = readCaptureBytes(unknown);
  assert.equal(unknownResult.packets.length, 1);
  assert.ok(unknownResult.errors.some(error => error.code === 'UnrecognizedBlockType'));

  const shortSection = Buffer.concat([
    section({ bodyLength: 8 }), section(), idb(), epb(packet)
  ]);
  const shortSectionResult = readCaptureBytes(shortSection);
  assert.equal(shortSectionResult.packets.length, 1);
  assert.ok(shortSectionResult.errors.some(error => error.reason === 'truncated section header'));

  const malformed = Buffer.concat([
    section(),
    block(1, Buffer.alloc(4)),
    block(1, Buffer.alloc(40)),
    block(6, Buffer.alloc(16)),
    epb(Buffer.alloc(0), { capturedLength: 100, originalLength: 100 }),
    epb(Buffer.alloc(4), { capturedLength: 8, originalLength: 8 }),
    block(3, Buffer.alloc(0)),
    spb(Buffer.alloc(60), { originalLength: 100 }),
    block(4, Buffer.alloc(40)),
    epb(packet)
  ]);
  const malformedResult = readCaptureBytes(malformed, { maxPacketAlloc: 50 });
  assert.equal(malformedResult.packets.length, 1);
  const reasons = malformedResult.errors.map(error => error.reason);
  for (const reason of [
    'short interface description block',
    'interface block exceeds maxPacketAlloc',
    'short enhanced packet block',
    'captured packet exceeds maxPacketAlloc',
    'invalid enhanced packet captured length',
    'short simple packet block',
    'simple packet exceeds maxPacketAlloc',
    'name resolution block exceeds maxPacketAlloc'
  ]) assert.ok(reasons.includes(reason), `missing reason: ${reason}`);

  const trailerMismatch = Buffer.concat([
    section(), idb(), epb(packet, { trailer: 4 }),
    section(), idb(), epb(packet)
  ]);
  const trailerResult = readCaptureBytes(trailerMismatch);
  assert.equal(trailerResult.packets.length, 1);
  assert.ok(trailerResult.errors.some(error => /block length trailer mismatch/.test(error.reason)));

  const truncatedBlock = Buffer.concat([section(), idb(), block(6, Buffer.alloc(0), { declaredLength: 999 })]);
  const truncatedResult = readCaptureBytes(truncatedBlock);
  assert.ok(truncatedResult.errors.some(error => /corrupt or truncated block/.test(error.reason)));

  const trailing = Buffer.concat([section(), idb(), Buffer.from([1, 2, 3])]);
  const trailingResult = readCaptureBytes(trailing);
  assert.ok(trailingResult.errors.some(error => error.code === 'Truncated' && /trailing truncated block/.test(error.reason)));
});

test('PCAPNG parses timestamp resolution and name resolution records', () => {
  const nrbBody = [
    nrbRecord(1, Buffer.concat([Buffer.from([1, 2, 3, 4]), Buffer.from('host.example\0', 'latin1')])),
    nrbRecord(2, Buffer.concat([
      Buffer.from('20010db8000000000000000000000001', 'hex'),
      Buffer.from('v6.example\0', 'latin1')
    ])),
    nrbRecord(1, Buffer.from([9, 9, 9])),
    nrbRecord(1, Buffer.concat([Buffer.from([5, 5, 5, 5]), Buffer.from('unterminated', 'latin1')])),
    nrbRecord(1, Buffer.concat([Buffer.from([6, 6, 6, 6]), Buffer.from([0])])),
    nrbRecord(99, Buffer.from('ignored'))
  ];
  const bytes = Buffer.concat([
    section(),
    idb({ options: [[2, Buffer.from([1, 2, 3, 4])], [9, Buffer.from([0x89])]] }),
    epb(validPacket(), { timestamp: 512 }),
    nrb(nrbBody)
  ]);
  const result = readCaptureBytes(bytes);
  assert.equal(result.packets.length, 1);
  assert.equal(result.packets[0].captureTimestamp, 1_000_000, 'binary tsresol 9 uses 512 units');
  assert.deepEqual(result.nameResolution, [
    { ip: '1.2.3.4', names: ['host.example'] },
    { ip: '2001:db8::1', names: ['v6.example'] }
  ]);
});

test('decodeLink supports every advertised link type and rejects short headers', () => {
  const v4 = ipv4(Buffer.from('link'), { protocol: 17 });
  const v6 = ipv6(Buffer.from('link'), { nextHeader: 17 });

  assert.equal(decodeLink({ linkType: 'Ethernet', bytes: validPacket() }).etherType, 0x0800);
  assert.equal(decodeLink({ linkType: 'Ethernet', bytes: ethernet(v4, 0x0800, 7) }).payloadOffset, 18);
  assert.equal(decodeLink({ linkType: 'SLL', bytes: sll(v4) }).payloadOffset, 16);
  const sll2 = Buffer.alloc(20); sll2.writeUInt16BE(0x0800, 0);
  assert.equal(decodeLink({ linkType: 'SLL2', bytes: Buffer.concat([sll2, v4]) }).payloadOffset, 20);
  assert.equal(decodeLink({ linkType: 'RawIP', bytes: v4 }).etherType, 0x0800);
  assert.equal(decodeLink({ linkType: 'RawIP', bytes: v6 }).etherType, 0x86dd);
  assert.equal(decodeLink({ linkType: 'RawIP', bytes: Buffer.from([0x50]) }).error.code, 'Unsupported');
  assert.equal(decodeLink({ linkType: 'NullLoopback', bytes: nullLoopback(v4, 2) }).etherType, 0x0800);
  assert.equal(decodeLink({ linkType: 'NullLoopback', bytes: nullLoopback(v6, 10) }).etherType, 0x86dd);
  assert.equal(decodeLink({ linkType: 'NullLoopback', bytes: nullLoopback(v4, 7) }).error.code, 'Unsupported');

  assert.equal(decodeLink({ linkType: 'Ethernet', bytes: Buffer.alloc(10) }).error.code, 'Truncated');
  assert.equal(decodeLink({
    linkType: 'Ethernet',
    bytes: Buffer.concat([Buffer.alloc(12), u16be(0x8100), Buffer.alloc(2)])
  }).error.code, 'Truncated');
  assert.equal(decodeLink({ linkType: 'SLL', bytes: Buffer.alloc(10) }).error.code, 'Truncated');
  assert.equal(decodeLink({ linkType: 'SLL2', bytes: Buffer.alloc(10) }).error.code, 'Truncated');
  assert.equal(decodeLink({ linkType: 'RawIP', bytes: Buffer.alloc(0) }).error.code, 'Truncated');
  assert.equal(decodeLink({ linkType: 'NullLoopback', bytes: Buffer.alloc(2) }).error.code, 'Truncated');
  assert.equal(decodeLink({ linkType: 'TokenRing', bytes: Buffer.alloc(20) }).error.code, 'Unsupported');
  assert.equal(decodeLink({ linkType: 'Ethernet', bytes: ethernet(Buffer.alloc(0), 0x0806) }).error.code, 'Unsupported');
});

test('decodeIp validates IPv4 headers and reports truncation', () => {
  const valid = ipv4(Buffer.from('ipv4'), { protocol: 6 });
  assert.equal(decodeIp({ linkType: 'RawIP', bytes: valid }).version, 4);

  const shortHeader = Buffer.alloc(10); shortHeader[0] = 0x45;
  assert.equal(decodeIp({ linkType: 'RawIP', bytes: shortHeader }).error.code, 'Truncated');
  const version = Buffer.from(valid); version[0] = 0x65;
  assert.equal(decodeIp({ linkType: 'Ethernet', bytes: ethernet(version) }).error.reason, 'invalid IPv4 version');
  const ihl = Buffer.from(valid); ihl[0] = 0x44;
  assert.equal(decodeIp({ linkType: 'RawIP', bytes: ihl }).error.reason, 'invalid IPv4 IHL');
  const total = Buffer.from(valid); total.writeUInt16BE(10, 2);
  assert.equal(decodeIp({ linkType: 'RawIP', bytes: total }).error.reason, 'IPv4 total length shorter than header');
  const truncated = Buffer.from(valid.subarray(0, 24)); truncated.writeUInt16BE(100, 2);
  assert.equal(decodeIp({ linkType: 'RawIP', bytes: truncated }).truncated, true);
});

test('decodeIp accepts TSO zero total length and the pipeline can skip non-IP frames', () => {
  const tso = ipv4(Buffer.from('tso-payload'), { protocol: 6 });
  tso.writeUInt16BE(0, 2);
  const decoded = decodeIp({ linkType: 'RawIP', bytes: tso });
  assert.equal(decoded.error, undefined);
  assert.equal(decoded.lengthOffloaded, true);
  assert.equal(decoded.payload.toString(), 'tso-payload');

  const arp = { linkType: 'Ethernet', bytes: ethernet(Buffer.from('arp'), 0x0806) };
  assert.equal(decodeIp(arp).error.code, 'Unsupported', 'the default decoder keeps its structured error');
  const skipped = decodeIp(arp, { allowNonIp: true });
  assert.equal(skipped.skipped, true);
  assert.equal(skipped.etherType, 0x0806);
  assert.equal(skipped.error, undefined);
});

test('decodeIp walks IPv6 extension headers and rejects malformed ones', () => {
  const tcpBytes = tcp(Buffer.from('v6'), { srcPort: 1, dstPort: 2 });
  const hopByHop = Buffer.concat([Buffer.from([6, 0, 0, 0, 0, 0, 0, 0]), tcpBytes]);
  const hop = decodeIp({ linkType: 'RawIP', bytes: ipv6(hopByHop, { nextHeader: 0 }) });
  assert.equal(hop.protocol, 6);
  assert.equal(hop.payload.subarray(-2).toString(), 'v6');

  const auth = Buffer.concat([Buffer.from([6, 0, 0, 0, 0, 0, 0, 0]), tcpBytes]);
  const authenticated = decodeIp({ linkType: 'RawIP', bytes: ipv6(auth, { nextHeader: 51 }) });
  assert.equal(authenticated.protocol, 6);
  assert.equal(authenticated.payload.subarray(-2).toString(), 'v6');

  const shortV6 = Buffer.alloc(20); shortV6[0] = 0x60;
  assert.equal(decodeIp({ linkType: 'RawIP', bytes: shortV6 }).error.code, 'Truncated');
  const version = Buffer.alloc(40); version[0] = 0x40;
  assert.equal(decodeIp({ linkType: 'Ethernet', bytes: ethernet(version, 0x86dd) }).error.reason, 'invalid IPv6 version');
  assert.equal(decodeIp({ linkType: 'RawIP', bytes: ipv6(Buffer.from([6, 0, 0]), { nextHeader: 44 }) }).error.reason, 'short IPv6 fragment header');
  assert.equal(decodeIp({ linkType: 'RawIP', bytes: ipv6(Buffer.from([6]), { nextHeader: 51 }) }).error.reason, 'short authentication header');
  assert.equal(decodeIp({ linkType: 'RawIP', bytes: ipv6(Buffer.from([6, 2, 0, 0]), { nextHeader: 51 }) }).error.reason, 'truncated authentication header');
  assert.equal(decodeIp({ linkType: 'RawIP', bytes: ipv6(Buffer.from([6]), { nextHeader: 0 }) }).error.reason, 'short extension header');
  assert.equal(decodeIp({ linkType: 'RawIP', bytes: ipv6(Buffer.from([6, 1, 0, 0]), { nextHeader: 0 }) }).error.reason, 'truncated extension header');
});

/* -------------------------------------------------------------------------- */
/* Transport                                                                  */
/* -------------------------------------------------------------------------- */

test('transport decoders handle short, invalid, and truncated headers', () => {
  assert.equal(decodeUdp(Buffer.alloc(4)).error.code, 'Truncated');
  const badUdp = Buffer.alloc(8); badUdp.writeUInt16BE(4, 4);
  assert.equal(decodeUdp(badUdp).error.code, 'Malformed');
  const longUdp = Buffer.alloc(10); longUdp.writeUInt16BE(100, 4);
  assert.equal(decodeUdp(longUdp).payload.length, 2);

  assert.equal(decodeTcp(Buffer.alloc(10)).error.code, 'Truncated');
  const shortOffset = Buffer.alloc(20); shortOffset[12] = 0x40;
  assert.equal(decodeTcp(shortOffset).error.code, 'Malformed');
  const longOffset = Buffer.alloc(20); longOffset[12] = 0xf0;
  assert.equal(decodeTcp(longOffset).error.code, 'Malformed');
  const flags = Buffer.alloc(20); flags[12] = 0x50; flags[13] = 0x17;
  const decoded = decodeTcp(flags);
  assert.equal(decoded.syn, true); assert.equal(decoded.ackFlag, true);
  assert.equal(decoded.fin, true); assert.equal(decoded.rst, true);

  assert.equal(transportName(1), 'ICMP');
  assert.equal(transportName(6), 'TCP');
  assert.equal(transportName(17), 'UDP');
  assert.equal(transportName(58), 'ICMPv6');
  assert.equal(transportName(99), 'IP(99)');

  assert.equal(protocolForPorts(53, 40_000, 'UDP'), 'DNS');
  assert.equal(protocolForPorts(40_000, 5353, 'UDP'), 'DNS');
  assert.equal(protocolForPorts(40_000, 853, 'TCP'), 'DoT');
  assert.equal(protocolForPorts(40_000, 443, 'UDP'), 'QUIC');
  assert.equal(protocolForPorts(40_000, 80, 'TCP'), 'HTTP');
  assert.equal(protocolForPorts(40_000, 443, 'TCP'), 'TLS');
  assert.equal(protocolForPorts(40_000, 8080, 'TCP'), 'TCP');
});

/* -------------------------------------------------------------------------- */
/* TLS                                                                        */
/* -------------------------------------------------------------------------- */

test('TLS parser reports truncated handshakes and contained failures', () => {
  const short = parseClientHelloBytes(Buffer.alloc(3), META);
  assert.equal(short.sni.kind, 'Unavailable');
  assert.equal(short.parseStatus.reason, 'truncated TLS handshake');

  const thrown = parseClientHelloBytes(Symbol('invalid'), META);
  assert.equal(thrown.sni.kind, 'Unavailable');
  assert.match(thrown.parseStatus.reason, /Symbol|string/i);

  const oversized = parseClientHelloBytes(Buffer.from([1, 0, 0x10, 0]), META, { parseLimit: 10 });
  assert.equal(oversized.error.code, 'OversizedField');

  assert.equal(parseClientHelloBytes(Buffer.from([2, 0, 0, 0]), META), null);

  const hello = tlsClientHello({ sni: 'tls-edge.example' });
  const complete = extractTls(hello, META);
  assert.equal(complete.sni.name, 'tls-edge.example');
  assert.equal(complete.parseStatus.kind, 'Complete');

  const oversizedRecord = Buffer.concat([Buffer.from([0x16, 0x03, 0x03, 0x40, 0x00]), Buffer.alloc(10)]);
  assert.equal(extractTls(oversizedRecord, META, { maxPacketAlloc: 100 }).error.code, 'OversizedField');

  const truncatedRecord = Buffer.concat([Buffer.from([0x16, 0x03, 0x03, 0x00, 0x64]), Buffer.alloc(10)]);
  assert.equal(extractTls(truncatedRecord, META), null);
  assert.equal(extractTls(Buffer.from('not tls'), META), null);
});

/* -------------------------------------------------------------------------- */
/* QUIC                                                                       */
/* -------------------------------------------------------------------------- */

function qv(value) {
  if (value < 64) return Buffer.from([value]);
  if (value < 16_384) return Buffer.from([0x40 | (value >> 8), value & 0xff]);
  return Buffer.from([0x80 | (value >> 24), (value >> 16) & 0xff, (value >> 8) & 0xff, value & 0xff]);
}
const cryptoFrame = (offset, data) => Buffer.concat([qv(6), qv(offset), qv(data.length), Buffer.from(data)]);
const quicMeta = { ...META, dstPort: 443, srcPort: 40_000 };

test('QUIC extractor walks every supported frame shape without escaping containment', () => {
  const frames = {
    padding: Buffer.from([0]),
    ping: Buffer.from([1]),
    ack: Buffer.from([2, 0, 0, 0, 0]),
    ackEcn: Buffer.from([3, 0, 0, 0, 0, 0, 0, 0]),
    resetStream: Buffer.from([4, 0, 0, 0]),
    stopSending: Buffer.from([5, 0, 0]),
    newToken: Buffer.from([7, 3, 97, 98, 99]),
    streamOpen: Buffer.from([8, 0, 1, 2]),
    streamLength: Buffer.from([14, 0, 3, 1, 2, 3]),
    streamOffset: Buffer.from([12, 0, 0, 1, 2, 3]),
    streamOffsetLength: Buffer.from([15, 0, 0, 3, 1, 2, 3]),
    maxData: Buffer.from([16, 0]),
    newConnectionId: Buffer.from([24, 0, 0, 4, 1, 2, 3, 4, ...Array(16).fill(0)]),
    retireConnectionId: Buffer.from([25, 0]),
    pathChallenge: Buffer.from([26, ...Array(8).fill(1)]),
    pathResponse: Buffer.from([27, ...Array(8).fill(2)]),
    connectionClose: Buffer.from([28, 0, 0, 3, 97, 98, 99]),
    applicationClose: Buffer.from([29, 0, 3, 97, 98, 99]),
    handshakeDone: Buffer.from([30]),
    unsupported: Buffer.from([31]),
    truncatedAck: Buffer.from([2, 0]),
    truncatedCrypto: Buffer.from([6, 0, 10, 1, 2])
  };
  for (const [name, frame] of Object.entries(frames)) {
    const extractor = new QuicExtractor();
    const observation = extractor.add(quicInitial({ frames: [frame] }), quicMeta);
    assert.ok(observation, `${name} must produce an observation`);
    assert.equal(observation.parseStatus.kind, 'Partial', `${name} must be partial without CRYPTO`);
    if (name === 'unsupported') assert.match(observation.parseStatus.reason, /unsupported QUIC frame/);
    if (name === 'truncatedCrypto' || name === 'truncatedAck') {
      assert.ok(observation.parseStatus.reason.length > 0);
    }
  }
});

test('QUIC CRYPTO reassembly handles gaps, overlap, and duplicate packets', () => {
  const handshake = tlsClientHello({ sni: 'gap.example' }).subarray(5);
  const dcid = Buffer.from('0102030405060708', 'hex');
  const split = 10;

  const gapped = new QuicExtractor();
  const tailPacket = quicInitial({
    dcid, frames: [cryptoFrame(split, handshake.subarray(split))], packetNumber: 1
  });
  assert.equal(gapped.add(tailPacket, quicMeta), null, 'a gap cannot complete the handshake');
  const headPacket = quicInitial({
    dcid, frames: [cryptoFrame(0, handshake.subarray(0, split))], packetNumber: 2
  });
  const completed = gapped.add(headPacket, quicMeta);
  assert.ok(completed, 'the missing prefix completes the handshake');
  assert.equal(completed.sni.name, 'gap.example');
  assert.equal(gapped.add(headPacket, quicMeta), null, 'a parsed stream is not emitted twice');

  const overlapping = new QuicExtractor();
  const first = quicInitial({ dcid, frames: [cryptoFrame(0, handshake.subarray(0, split))], packetNumber: 3 });
  assert.equal(overlapping.add(first, quicMeta), null);
  const full = quicInitial({ dcid, frames: [cryptoFrame(0, handshake)], packetNumber: 4 });
  const overlapResult = overlapping.add(full, quicMeta);
  assert.ok(overlapResult);
  assert.equal(overlapResult.sni.name, 'gap.example');
});

test('QUIC extractor handles unsupported versions, non-Initial packets, and malformed input', () => {
  const unsupported = new QuicExtractor();
  const packet = quicUnsupported({ dcid: Buffer.from('0102030405060708', 'hex') });
  const observation = unsupported.add(packet, quicMeta);
  assert.equal(observation.quicVersionName, 'Unsupported (0xdeadbeef)');
  assert.equal(unsupported.add(packet, quicMeta), null, 'unsupported versions are deduplicated');
  assert.ok(extractQuic(packet, quicMeta));

  const initial = quicInitial({ sni: 'quic-edge.example' });
  const nonInitial = Buffer.from(initial); nonInitial[0] = 0xd3;
  assert.equal(new QuicExtractor().add(nonInitial, quicMeta), null);

  const malformed = [
    Buffer.from([0xc0, 0, 0, 0, 1, 21, 0]),
    Buffer.from([0xc0, 0, 0, 0, 1, 0, 21, 0]),
    Buffer.from([0xc0, 0, 0, 0, 1, 0, 0, 63]),
    Buffer.from([0xc0, 0, 0, 0, 1, 0, 0, 0, 63]),
    Buffer.from([0xc0, 0, 0, 0, 1, 0, 0, 0, 4, 0, 0, 0, 0, 0])
  ];
  for (const bytes of malformed) {
    const extractor = new QuicExtractor();
    const result = extractor.add(bytes, quicMeta);
    assert.ok(result, 'malformed packets produce a structured observation');
    assert.equal(result.parseStatus.kind, 'Partial');
    assert.equal(extractor.errors[0].code, 'Malformed');
  }

  assert.equal(new QuicExtractor().add(Buffer.alloc(4), quicMeta), null);

  const corrupted = Buffer.from(initial); corrupted[corrupted.length - 1] ^= 0xff;
  const corruptExtractor = new QuicExtractor();
  const corruptResult = corruptExtractor.add(corrupted, quicMeta);
  assert.equal(corruptResult.parseStatus.kind, 'Partial');
  assert.equal(corruptExtractor.errors.length, 0, 'authentication failures are not malformed-packet errors');
  assert.match(corruptResult.parseStatus.reason, /could not be authenticated/u);
  assert.equal(corruptExtractor.add(corrupted, quicMeta), null, 'authentication failures are deduplicated per connection');
});

/* -------------------------------------------------------------------------- */
/* HTTP/1.1, HTTP/2, and HPACK                                               */
/* -------------------------------------------------------------------------- */

function h2Frame(type, flags, streamId, payload) {
  const data = Buffer.from(payload);
  const head = Buffer.alloc(9);
  head.writeUIntBE(data.length, 0, 3);
  head[3] = type; head[4] = flags; head.writeUInt32BE(streamId & 0x7fffffff, 5);
  return Buffer.concat([head, data]);
}
const H2_PREFACE = Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n', 'latin1');

test('HTTP/1.1 parser scans requests and reports partial or malformed streams', () => {
  assert.equal(findHttpRequestStart('\x00\x01GET / HTTP/1.1\r\n'), 2);
  assert.equal(findHttpRequestStart('no request here'), -1);

  const prefixed = extractHttpAll(Buffer.from('opaque\x00GET / HTTP/1.1\r\nHost: prefix.example\r\n\r\n'), META);
  assert.equal(prefixed.length, 1);
  assert.equal(prefixed[0].hostValue, 'prefix.example');

  const malformedLine = extractHttpAll(Buffer.from('GET / HTTP/1.2\r\n\r\n'), META);
  assert.equal(malformedLine[0].parseStatus.reason, 'malformed HTTP request line');

  const incompleteLine = extractHttpAll(Buffer.from('GET / HTTP/'), META);
  assert.equal(incompleteLine[0].parseStatus.reason, 'incomplete HTTP request line');

  const incompleteHeaders = extractHttpAll(Buffer.from('GET / HTTP/1.1\r\nHost: example.com\r\n'), META);
  assert.equal(incompleteHeaders[0].parseStatus.reason, 'incomplete HTTP headers');
  assert.equal(incompleteHeaders[0].hostValue, null);

  const tooLong = extractHttpAll(Buffer.from(`GET /${'a'.repeat(8200)} HTTP/1.1\r\n\r\n`), META);
  assert.equal(tooLong[0].parseStatus.reason, 'HTTP request line exceeds limit');

  const two = Buffer.concat([
    Buffer.from('POST /one HTTP/1.1\r\nHost: first.example\r\nContent-Length: 5\r\n\r\nhello'),
    Buffer.from('GET /two HTTP/1.1\r\nHost: second.example\r\n\r\n')
  ]);
  const twoRequests = extractHttpAll(two, META);
  assert.deepEqual(twoRequests.map(request => request.hostValue), ['first.example', 'second.example']);

  const chunked = Buffer.concat([
    Buffer.from('POST /chunk HTTP/1.1\r\nHost: chunk.example\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n'),
    Buffer.from('GET /after HTTP/1.1\r\nHost: after.example\r\n\r\n')
  ]);
  const chunkedRequests = extractHttpAll(chunked, META);
  assert.deepEqual(chunkedRequests.map(request => request.hostValue), ['chunk.example']);

  const absolute = extractHttpAll(Buffer.from('GET http://absolute.example/a HTTP/1.1\r\n\r\n'), META);
  assert.equal(absolute[0].hostValue, 'absolute.example');
  const invalidAbsolute = extractHttpAll(Buffer.from('GET http://[bad HTTP/1.1\r\n\r\n'), META);
  assert.equal(invalidAbsolute[0].hostValue, null);
  assert.equal(invalidAbsolute[0].parseStatus.reason, 'missing Host header');

  const weirdHeaders = extractHttpAll(Buffer.from('GET / HTTP/1.1\r\nBrokenHeader\r\n: empty\r\nHost: first.example\r\nHost: second.example\r\n\r\n'), META);
  assert.equal(weirdHeaders[0].hostValue, 'first.example');

  assert.deepEqual(extractHttpAll(Buffer.from('nothing'), META), []);
  assert.equal(extractHttpAll(Symbol('bad'))[0].error.code, 'Malformed');
  assert.equal(extractHttp(Symbol('bad')).error.code, 'Malformed');
  assert.equal(extractHttp(Buffer.from('nothing'), META), null);
  assert.equal(extractHttp(Buffer.from('nothing'), META, { tls: true }).version, 'HTTP2');
  assert.equal(http2OverTlsPartial(META).parseStatus.kind, 'Partial');
  assert.equal(http3Partial(META, 'custom reason').parseStatus.reason, 'custom reason');
});

test('HTTP/2 parser decodes HPACK, concatenates continuations, and reports frame errors', () => {
  const block = encodeHpack([[':method', 'GET'], [':scheme', 'https'], [':authority', 'h2.example'], [':path', '/']]);
  const valid = Buffer.concat([H2_PREFACE, h2Frame(4, 0, 0, Buffer.alloc(0)), h2Frame(1, 0x05, 1, block)]);
  const decoded = extractHttpAll(valid, META);
  assert.equal(decoded[0].hostValue, 'h2.example');
  assert.equal(decoded[0].parseStatus.kind, 'Complete');

  const paddedBlock = encodeHpack([[':method', 'GET'], [':authority', 'padded.example']]);
  const padded = Buffer.concat([H2_PREFACE, h2Frame(1, 0x0c, 1, Buffer.concat([Buffer.from([0]), paddedBlock]))]);
  assert.equal(extractHttpAll(padded, META)[0].hostValue, 'padded.example');

  const priorityBlock = encodeHpack([[':method', 'GET'], [':authority', 'priority.example']]);
  const priority = Buffer.concat([H2_PREFACE, h2Frame(1, 0x24, 1, Buffer.concat([Buffer.alloc(5), priorityBlock]))]);
  assert.equal(extractHttpAll(priority, META)[0].hostValue, 'priority.example');

  const split = Math.floor(block.length / 2);
  const continued = Buffer.concat([
    H2_PREFACE,
    h2Frame(1, 0x00, 1, block.subarray(0, split)),
    h2Frame(1, 0x04, 1, block.subarray(split))
  ]);
  assert.equal(extractHttpAll(continued, META)[0].hostValue, 'h2.example');

  const hostOnly = encodeHpack([[':method', 'GET'], ['host', 'host-header.example']]);
  const hostHeader = Buffer.concat([H2_PREFACE, h2Frame(1, 0x04, 1, hostOnly)]);
  assert.equal(extractHttpAll(hostHeader, META)[0].hostValue, 'host-header.example');

  const methodOnly = encodeHpack([[':method', 'GET']]);
  const missingAuthority = Buffer.concat([H2_PREFACE, h2Frame(1, 0x04, 1, methodOnly)]);
  assert.equal(extractHttpAll(missingAuthority, META)[0].parseStatus.reason, 'missing :authority pseudo-header');

  const badHpack = Buffer.concat([H2_PREFACE, h2Frame(1, 0x04, 1, Buffer.from([0xff]))]);
  assert.match(extractHttpAll(badHpack, META)[0].parseStatus.reason, /HPACK decode failed/);

  const incomplete = Buffer.concat([H2_PREFACE, h2Frame(1, 0x00, 1, Buffer.from([0x82]))]);
  assert.equal(extractHttpAll(incomplete, META)[0].parseStatus.reason, 'incomplete HTTP/2 HEADERS block');

  assert.equal(extractHttpAll(H2_PREFACE, META)[0].parseStatus.reason, 'no HTTP/2 request headers found');

  const truncated = Buffer.concat([H2_PREFACE, Buffer.from([0, 0, 100, 1, 4, 0, 0, 0, 1]), Buffer.from([0])]);
  assert.equal(extractHttpAll(truncated, META)[0].parseStatus.reason, 'truncated HTTP/2 frame');

  const oversized = Buffer.concat([H2_PREFACE, Buffer.from([0x20, 0x00, 0x00, 1, 4, 0, 0, 0, 1])]);
  assert.equal(extractHttpAll(oversized, META)[0].parseStatus.reason, 'oversized HTTP/2 frame');

  const truncatedHeaders = Buffer.concat([H2_PREFACE, h2Frame(1, 0x0c, 1, Buffer.from([10, 0x82]))]);
  assert.equal(extractHttpAll(truncatedHeaders, META)[0].parseStatus.reason, 'truncated HTTP/2 HEADERS payload');

  const observationThenError = Buffer.concat([
    H2_PREFACE, h2Frame(1, 0x05, 1, block),
    Buffer.from([0x20, 0x00, 0x00, 1, 4, 0, 0, 0, 1])
  ]);
  const mixed = extractHttpAll(observationThenError, META);
  assert.equal(mixed.length, 1);
  assert.equal(mixed[0].parseStatus.reason, 'oversized HTTP/2 frame');

  const noHeaders = Buffer.concat([H2_PREFACE, h2Frame(4, 0, 0, Buffer.alloc(0))]);
  assert.equal(extractHttpAll(noHeaders, META)[0].parseStatus.reason, 'no HTTP/2 request headers found');
});

test('HPACK decoder and encoder cover static, dynamic, and malformed representations', () => {
  assert.equal(huffmanDecode(huffmanEncode(Buffer.from('www.example.com'))).toString(), 'www.example.com');
  assert.throws(() => huffmanDecode(Buffer.from([0xff])), /Huffman/);
  assert.throws(() => huffmanDecode(Buffer.from([0xff, 0xff, 0xff, 0xff])), /EOS/);
  assert.throws(() => huffmanDecode(huffmanEncode(Buffer.from('aaaaaa')), 2), /limit/);
  assert.equal(huffmanDecode(Buffer.alloc(0)).length, 0);
  assert.equal(huffmanEncode(Buffer.alloc(0)).length, 0);

  const decoder = new HpackDecoder();
  assert.deepEqual(decoder.decode(Buffer.from([0x82])), [{ name: ':method', value: 'GET' }]);
  assert.deepEqual(decoder.decode(Buffer.from([0x42, 3, 97, 98, 99])), [{ name: ':method', value: 'abc' }]);
  assert.deepEqual(decoder.decode(Buffer.from([0xbe])), [{ name: ':method', value: 'abc' }]);
  assert.deepEqual(decoder.decode(Buffer.from([0x20])), []);
  assert.throws(() => decoder.decode(Buffer.from([0xbe])), /out of range/);
  assert.throws(() => decoder.decode(Buffer.from([0x82, 0x20])), /after a header field/);
  assert.throws(() => decoder.decode(Buffer.from([0x3f, 0x80, 0x80, 0x80, 0x01])), /peer limit/);
  assert.throws(() => decoder.decode(Buffer.from([0x1f])), /truncated/);
  assert.throws(() => decoder.decode(Buffer.from([0x0f, 0xff, 0xff, 0xff, 0xff, 0x7f])), /overflow/);
  assert.throws(() => decoder.decode(Buffer.from([0x0f, 0x80, 0x80, 0x80, 0x80, 0x80])), /too long/);
  assert.throws(() => decoder.decode(Buffer.from([0xff, 1])), /out of range/);
  assert.throws(() => decoder.decode(Buffer.alloc(1_048_577)), /memory limit/);

  const evicting = new HpackDecoder(40);
  evicting.decode(Buffer.from([0x40, 1, 97, 1, 98]));
  assert.deepEqual(evicting.decode(Buffer.from([0x40, 1, 99, 1, 100])), [{ name: 'c', value: 'd' }]);
  assert.throws(() => evicting.decode(Buffer.from([0xbf])), /out of range/);
  assert.deepEqual(new HpackDecoder(10).decode(Buffer.from([0x40, 1, 97, 10, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107])), [
    { name: 'a', value: 'bcdefghijk' }
  ]);

  const literal = Buffer.from([0x00, 1, 120, 1, 121]);
  assert.deepEqual(new HpackDecoder().decode(literal), [{ name: 'x', value: 'y' }]);
  const neverIndexed = Buffer.from([0x10, 1, 120, 1, 121]);
  assert.deepEqual(new HpackDecoder().decode(neverIndexed), [{ name: 'x', value: 'y' }]);

  assert.deepEqual(
    new HpackDecoder().decode(encodeHpack([[':method', 'GET'], ['x-custom', 'value']], { indexing: true })),
    [{ name: ':method', value: 'GET' }, { name: 'x-custom', value: 'value' }]
  );
  assert.deepEqual(
    new HpackDecoder().decode(encodeHpack([[':method', 'GET']], { indexing: 'indexed' })),
    [{ name: ':method', value: 'GET' }]
  );
  assert.deepEqual(
    new HpackDecoder().decode(encodeHpack([['x-bin', 'a'.repeat(200)]], { huffman: true })),
    [{ name: 'x-bin', value: 'a'.repeat(200) }]
  );
});
