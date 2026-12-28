import { writeFileSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import crypto from 'node:crypto';
import { encodeHpack } from './hpack.js';
import { parseIPv4, parseIPv6 } from './ip.js';
import { QUIC_SALTS, quicInitialKeys } from './quic.js';

/* -------------------------------------------------------------------------- */
/* Byte helpers                                                                */
/* -------------------------------------------------------------------------- */

const u8 = n => Buffer.from([n & 255]);
const u16 = n => Buffer.from([(n >>> 8) & 255, n & 255]);
const u24 = n => Buffer.from([(n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
const u32 = n => Buffer.from([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
const le16 = n => Buffer.from([n & 255, (n >>> 8) & 255]);
const le32 = n => Buffer.from([n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255]);

/** QUIC variable-length integer (RFC 9000 section 16). */
function varint(n) {
  if (!Number.isSafeInteger(n) || n < 0) throw new Error('invalid QUIC varint');
  if (n < 64) return Buffer.from([n]);
  if (n < 16_384) return u16(0x4000 | n);
  if (n < 1_073_741_824) return u32(0x80000000 | n);
  return Buffer.concat([Buffer.from([0xc0 | Math.floor(n / 2 ** 56)]), u32(Math.floor(n / 2 ** 32) & 0xffffffff), u32(n & 0xffffffff)]);
}

function internetChecksum(bytes) {
  let sum = 0;
  for (let i = 0; i + 1 < bytes.length; i += 2) sum += bytes.readUInt16BE(i);
  if (bytes.length % 2) sum += bytes[bytes.length - 1] << 8;
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
  return (~sum) & 0xffff;
}

function ipv6Bytes(ip) {
  const groups = parseIPv6(ip);
  if (!groups) throw new Error(`invalid IPv6 address: ${ip}`);
  return Buffer.concat(groups.map(u16));
}

/* -------------------------------------------------------------------------- */
/* Link layers                                                                 */
/* -------------------------------------------------------------------------- */

export function ethernet(payload, etherType = 0x0800, vlan = null) {
  const head = Buffer.concat([Buffer.alloc(12), u16(vlan == null ? etherType : 0x8100)]);
  return vlan == null ? Buffer.concat([head, payload]) : Buffer.concat([head, u16(vlan), u16(etherType), payload]);
}

export function sll(payload, protocol = 0x0800) {
  // Linux cooked capture v1: packet type, ARPHRD, address length, address, protocol.
  return Buffer.concat([u16(0), u16(1), u16(6), Buffer.alloc(8), u16(protocol), payload]);
}

export function nullLoopback(payload, family = 2) {
  return Buffer.concat([le32(family), payload]);
}

/* -------------------------------------------------------------------------- */
/* IPv4 / IPv6                                                                 */
/* -------------------------------------------------------------------------- */

export function ipv4(payload, { src = '10.0.0.1', dst = '8.8.8.8', protocol = 17, id = 1, offset = 0, mf = false, dontFragment = false, ttl = 64, tos = 0 } = {}) {
  const source = parseIPv4(src), destination = parseIPv4(dst);
  if (source === null || destination === null) throw new Error('ipv4 requires valid IPv4 addresses');
  const b = Buffer.alloc(20);
  b[0] = 0x45;
  b[1] = tos & 255;
  b.writeUInt16BE(20 + payload.length, 2);
  b.writeUInt16BE(id & 0xffff, 4);
  b.writeUInt16BE((dontFragment ? 0x4000 : 0) | (mf ? 0x2000 : 0) | ((offset >>> 3) & 0x1fff), 6);
  b[8] = ttl;
  b[9] = protocol;
  b.writeUInt32BE(source, 12);
  b.writeUInt32BE(destination, 16);
  b.writeUInt16BE(internetChecksum(b), 10);
  return Buffer.concat([b, payload]);
}

export function ipv4Fragments(payload, options = {}, fragmentSize = 8) {
  if (fragmentSize % 8) throw new Error('IPv4 fragment size must be a multiple of 8');
  const out = [];
  for (let offset = 0; offset < payload.length; offset += fragmentSize) {
    const part = payload.subarray(offset, Math.min(payload.length, offset + fragmentSize));
    out.push(ipv4(part, { ...options, offset, mf: offset + fragmentSize < payload.length }));
  }
  return out;
}

export function ipv6(payload, { src = '2001:db8::1', dst = '2001:db8::2', nextHeader = 17, hopLimit = 64, trafficClass = 0, flowLabel = 0 } = {}) {
  const b = Buffer.alloc(40);
  b[0] = 0x60 | ((trafficClass >>> 4) & 15);
  b[1] = ((trafficClass & 15) << 4) | ((flowLabel >>> 16) & 15);
  b.writeUInt16BE(flowLabel & 0xffff, 2);
  b.writeUInt16BE(payload.length, 4);
  b[6] = nextHeader;
  b[7] = hopLimit;
  ipv6Bytes(src).copy(b, 8);
  ipv6Bytes(dst).copy(b, 24);
  return Buffer.concat([b, payload]);
}

export function ipv6FragmentHeader(nextHeader, { id = 1, offset = 0, mf = false } = {}) {
  if (offset % 8) throw new Error('IPv6 fragment offset must be a multiple of 8');
  const b = Buffer.alloc(8);
  b[0] = nextHeader;
  b.writeUInt16BE((((offset / 8) & 0x1fff) << 3) | (mf ? 1 : 0), 2);
  b.writeUInt32BE(id >>> 0, 4);
  return b;
}

export function ipv6Fragments(payload, options = {}, fragmentSize = 8) {
  if (fragmentSize % 8) throw new Error('IPv6 fragment size must be a multiple of 8');
  const { id = 1, nextHeader = 17, src = '2001:db8::1', dst = '2001:db8::2', hopLimit = 64 } = options;
  const out = [];
  for (let offset = 0; offset < payload.length; offset += fragmentSize) {
    const part = payload.subarray(offset, Math.min(payload.length, offset + fragmentSize));
    const fragment = ipv6FragmentHeader(nextHeader, { id, offset, mf: offset + fragmentSize < payload.length });
    out.push(ipv6(Buffer.concat([fragment, part]), { src, dst, nextHeader: 44, hopLimit }));
  }
  return out;
}

/* -------------------------------------------------------------------------- */
/* UDP / TCP                                                                   */
/* -------------------------------------------------------------------------- */

export function udp(payload, srcPort = 12345, dstPort = 53, { checksum = 0 } = {}) {
  return Buffer.concat([u16(srcPort), u16(dstPort), u16(8 + payload.length), u16(checksum), payload]);
}

export function tcp(payload, { srcPort = 12345, dstPort = 443, seq = 1, ack = 0, flags = 0x18, window = 65535, options = Buffer.alloc(0), urgent = 0 } = {}) {
  if (options.length % 4) throw new Error('TCP options must be a multiple of four bytes');
  const headerLength = 20 + options.length;
  if (headerLength > 60) throw new Error('TCP header too long');
  const b = Buffer.alloc(headerLength);
  b.writeUInt16BE(srcPort, 0);
  b.writeUInt16BE(dstPort, 2);
  b.writeUInt32BE(seq >>> 0, 4);
  b.writeUInt32BE(ack >>> 0, 8);
  b[12] = (headerLength / 4) << 4;
  b[13] = flags & 0xff;
  b.writeUInt16BE(window, 14);
  b.writeUInt16BE(urgent, 18);
  options.copy(b, 20);
  return Buffer.concat([b, payload]);
}

export function tcpSegments(payload, options = {}, size = 20, outOfOrder = false) {
  const segments = [];
  const seq = options.seq ?? 1;
  for (let offset = 0; offset < payload.length; offset += size) {
    segments.push({ offset, seq: (seq + offset) >>> 0, payload: payload.subarray(offset, offset + size) });
  }
  return outOfOrder ? segments.reverse() : segments;
}

export function fragmentPayload(payload, fragmentSize = 8) {
  const out = [];
  for (let i = 0; i < payload.length; i += fragmentSize) out.push({ offset: i, mf: i + fragmentSize < payload.length, payload: payload.subarray(i, i + fragmentSize) });
  return out;
}

export function segmentPayload(payload, size = 20, outOfOrder = false) {
  const out = [];
  for (let i = 0; i < payload.length; i += size) out.push({ offset: i, payload: payload.subarray(i, i + size) });
  return outOfOrder ? out.reverse() : out;
}

/* -------------------------------------------------------------------------- */
/* DNS                                                                         */
/* -------------------------------------------------------------------------- */

const TYPE_CODES = Object.freeze({
  A: 1, NS: 2, CNAME: 5, SOA: 6, NULL: 10, PTR: 12, MX: 15, TXT: 16, AAAA: 28,
  SRV: 33, NAPTR: 35, DS: 43, RRSIG: 46, NSEC: 47, DNSKEY: 48, SVCB: 64, HTTPS: 65, CAA: 257
});
const typeCode = value => typeof value === 'number' ? value : (TYPE_CODES[String(value).toUpperCase()] ?? Number(value));

function labelsOf(name) {
  const text = String(name ?? '').replace(/\.$/, '');
  if (!text) return [];
  return text.split('.');
}

/** Uncompressed DNS wire-format name. */
export function dnsName(name) {
  const parts = labelsOf(name).map(label => {
    const bytes = Buffer.from(label, 'utf8');
    if (!bytes.length || bytes.length > 63) throw new Error(`invalid DNS label: ${label}`);
    return Buffer.concat([u8(bytes.length), bytes]);
  });
  return Buffer.concat([...parts, Buffer.from([0])]);
}

class DnsWriter {
  constructor() {
    this.parts = [];
    this.length = 0;
    this.names = new Map();
  }
  push(buffer) { this.parts.push(buffer); this.length += buffer.length; }
  bytes() { return Buffer.concat(this.parts); }
  name(name, { compress = true } = {}) {
    const labels = labelsOf(name);
    if (!labels.length) { this.push(Buffer.from([0])); return; }
    let index = 0;
    while (index < labels.length) {
      const suffix = labels.slice(index).join('.');
      const known = this.names.get(suffix);
      if (compress && known !== undefined && known < 0x4000) {
        this.push(u16(0xc000 | known));
        return;
      }
      const offset = this.length;
      if (!this.names.has(suffix)) this.names.set(suffix, offset);
      const bytes = Buffer.from(labels[index], 'utf8');
      this.push(Buffer.concat([u8(bytes.length), bytes]));
      index++;
    }
    this.push(Buffer.from([0]));
  }
  u16(value) { this.push(u16(value)); }
  u32(value) { this.push(u32(value)); }
}

function encodeRdata(type, value, writer) {
  const code = typeCode(type);
  if (code === 1) {
    const ip = parseIPv4(value);
    if (ip === null) throw new Error(`invalid A record value: ${value}`);
    return u32(ip);
  }
  if (code === 28) {
    const groups = parseIPv6(value);
    if (!groups) throw new Error(`invalid AAAA record value: ${value}`);
    return Buffer.concat(groups.map(u16));
  }
  if ([2, 5, 12].includes(code)) {
    const nested = new DnsWriter();
    nested.name(String(value), { compress: false });
    return nested.bytes();
  }
  if (code === 15) {
    const [preference, exchange] = Array.isArray(value) ? value : String(value).split(/\s+/, 2);
    const nested = new DnsWriter();
    nested.name(exchange ?? '.', { compress: false });
    return Buffer.concat([u16(Number(preference) || 0), nested.bytes()]);
  }
  if (code === 16 || code === 99 || code === 10) {
    if (Buffer.isBuffer(value)) return Buffer.concat([u8(value.length), value]);
    const strings = Array.isArray(value) ? value : [value];
    return Buffer.concat(strings.map(text => {
      const bytes = Buffer.isBuffer(text) ? text : Buffer.from(String(text), 'utf8');
      if (bytes.length > 255) throw new Error('TXT string exceeds 255 bytes');
      return Buffer.concat([u8(bytes.length), bytes]);
    }));
  }
  if (code === 33) {
    const [priority = 0, weight = 0, port = 0, target = '.'] = Array.isArray(value) ? value : String(value).split(/\s+/);
    const nested = new DnsWriter();
    nested.name(target, { compress: false });
    return Buffer.concat([u16(priority), u16(weight), u16(port), nested.bytes()]);
  }
  if (code === 257) {
    const flags = typeof value === 'object' ? value.flags ?? 0 : 0;
    const tag = typeof value === 'object' ? value.tag ?? 'issue' : 'issue';
    const content = typeof value === 'object' ? value.value ?? '' : String(value);
    return Buffer.concat([u8(flags), u8(Buffer.byteLength(tag)), Buffer.from(tag, 'utf8'), Buffer.from(content, 'utf8')]);
  }
  if (Buffer.isBuffer(value)) return value;
  return Buffer.from(String(value ?? ''), 'utf8');
}

function dnsRecord(writer, record, defaultName) {
  writer.name(record.name ?? defaultName, { compress: record.compress !== false });
  const code = typeCode(record.type ?? 1);
  const rdata = record.rawData ? Buffer.from(record.rawData) : encodeRdata(code, record.value, writer);
  writer.u16(code);
  writer.u16(record.klass ?? record.class ?? 1);
  writer.u32(record.ttl ?? 60);
  writer.u16(rdata.length);
  writer.push(rdata);
}

/**
 * Build a complete DNS message. Every section is declarative; compression
 * pointers are emitted for repeated owner names and known suffixes.
 */
export function dnsMessage({
  id = 0x1234, response = false, opcode = 0, rcode = 0, flags = null,
  questions = [], answers = [], authority = [], additional = [],
  recursionDesired = true, authoritative = false, truncated = false
} = {}) {
  const writer = new DnsWriter();
  const responseBit = response ? 0x8000 : 0;
  const opcodeBits = (opcode & 15) << 11;
  let flagBits = responseBit | opcodeBits | (recursionDesired ? 0x0100 : 0) | (authoritative ? 0x0400 : 0) | (truncated ? 0x0200 : 0);
  if (response) flagBits |= 0x0080;
  flagBits |= (rcode & 15);
  if (flags != null) flagBits = flags;
  writer.push(u16(id));
  writer.push(u16(flagBits));
  writer.push(u16(questions.length));
  writer.push(u16(answers.length));
  writer.push(u16(authority.length));
  writer.push(u16(additional.length));
  for (const question of questions) {
    writer.name(question.name, { compress: false });
    writer.u16(typeCode(question.type ?? 1));
    writer.u16(question.klass ?? question.class ?? 1);
  }
  const defaultName = questions[0]?.name ?? '.';
  for (const record of answers) dnsRecord(writer, record, defaultName);
  for (const record of authority) dnsRecord(writer, record, defaultName);
  for (const record of additional) dnsRecord(writer, record, defaultName);
  return writer.bytes();
}

export function dnsQuery(name, type = 1, id = 0x1234, options = {}) {
  return dnsMessage({ id, questions: [{ name, type }], ...options });
}

export function dnsResponse(name, records = [{ type: 1, value: '1.2.3.4', ttl: 60 }], options = {}) {
  const {
    id = 0x1234, rcode = 0, responseCode = null, qtype = null,
    questions = null, authority = [], additional = [], flags = null, authoritative = true
  } = options;
  const normalizedRcode = responseCode == null ? rcode
    : typeof responseCode === 'number' ? responseCode
      : ({ NOERROR: 0, FORMERR: 1, SERVFAIL: 2, NXDOMAIN: 3, NOTIMP: 4, REFUSED: 5 }[String(responseCode).toUpperCase()] ?? 0);
  const questionType = qtype ?? (Array.isArray(records) && records[0]?.type ? typeCode(records[0].type) : 1);
  const querySection = questions ?? [{ name, type: questionType }];
  return dnsMessage({
    id, response: true, rcode: normalizedRcode, questions: querySection,
    answers: normalizedRcode === 0 ? records : [], authority, additional,
    authoritative, flags
  });
}

export function dnsTxtResponse(name, texts, options = {}) {
  const records = (Array.isArray(texts) ? texts : [texts]).map(value => ({ type: 16, value, ttl: options.ttl ?? 60 }));
  return dnsResponse(name, records, options);
}

/** A response whose question name points to itself; the parser must stop at the loop limit. */
export function dnsCompressionLoop(name = 'loop.example.com', id = 0x1234) {
  const suffix = Buffer.concat([u16(1), u16(1)]);
  return Buffer.concat([u16(id), u16(0x0100), u16(1), Buffer.alloc(6), u16(0xc00c), suffix]);
}

/** A length-prefixed DNS payload for TCP port 53. */
export function tcpDns(payload) {
  if (payload.length > 65535) throw new Error('TCP DNS payload exceeds 65535 bytes');
  return Buffer.concat([u16(payload.length), payload]);
}

/* -------------------------------------------------------------------------- */
/* TLS                                                                         */
/* -------------------------------------------------------------------------- */

const DEFAULT_CIPHERS = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f];
const DEFAULT_CURVES = [0x001d, 0x0017, 0x0018];
const DEFAULT_SIGNATURES = [0x0403, 0x0804, 0x0401];

function deterministicBytes(length, seed = 0x5a) {
  return Buffer.from(Array.from({ length }, (_, i) => (seed + i * 37) & 255));
}

function s16(value) { return u16(value); }

function extension(type, data) {
  return Buffer.concat([u16(type), u16(data.length), data]);
}

function sniExtension(name) {
  const bytes = Buffer.from(name, 'utf8');
  const entry = Buffer.concat([u8(0), u16(bytes.length), bytes]);
  return extension(0, Buffer.concat([u16(entry.length), entry]));
}

function alpnExtension(protocols) {
  const items = protocols.map(value => Buffer.concat([u8(Buffer.byteLength(value)), Buffer.from(value)]));
  return extension(16, Buffer.concat([u16(items.reduce((sum, item) => sum + item.length, 0)), ...items]));
}

/** Build the TLS handshake bytes (not the TLS record wrapper) for a ClientHello. */
export function clientHelloHandshake({
  sni = 'example.com', outerSni = null, alpn = ['h2'], ech = false,
  ciphers = DEFAULT_CIPHERS, curves = DEFAULT_CURVES, pointFormats = [0],
  signatureAlgorithms = DEFAULT_SIGNATURES, supportedVersions = [0x0304, 0x0303],
  legacyVersion = 0x0303, sessionId = null, random = null, grease = false,
  extraExtensions = []
} = {}) {
  const extensions = [];
  if (ech) {
    const outer = outerSni ?? sni;
    if (outer) extensions.push(sniExtension(outer));
    extensions.push(extension(0xfe0d, Buffer.concat([u8(0), u16(4), Buffer.from('ech!')])));
  } else if (sni !== null && sni !== undefined) {
    extensions.push(sniExtension(sni));
  }
  if (Array.isArray(alpn) && alpn.length) extensions.push(alpnExtension(alpn));
  if (curves.length) extensions.push(extension(10, Buffer.concat([u16(curves.length * 2), ...curves.map(u16)])));
  if (pointFormats.length) extensions.push(extension(11, Buffer.concat([u8(pointFormats.length), Buffer.from(pointFormats)])));
  if (signatureAlgorithms.length) extensions.push(extension(13, Buffer.concat([u16(signatureAlgorithms.length * 2), ...signatureAlgorithms.map(u16)])));
  if (supportedVersions.length) extensions.push(extension(43, Buffer.concat([u8(supportedVersions.length * 2), ...supportedVersions.map(u16)])));
  for (const item of extraExtensions) extensions.push(Buffer.from(item));
  const ciphersList = grease ? [0x0a0a, ...ciphers] : ciphers;
  const session = sessionId == null ? deterministicBytes(32, 0x31) : Buffer.from(sessionId);
  const randomBytes = random == null ? deterministicBytes(32, 0x11) : Buffer.from(random);
  const body = Buffer.concat([
    u16(legacyVersion),
    randomBytes,
    u8(session.length), session,
    u16(ciphersList.length * 2), ...ciphersList.map(u16),
    u8(1), u8(0),
    u16(extensions.reduce((sum, item) => sum + item.length, 0)), ...extensions
  ]);
  return Buffer.concat([u8(1), u24(body.length), body]);
}

export function tlsRecord(handshake, { contentType = 22, version = 0x0301, declaredLength = null } = {}) {
  const length = declaredLength ?? handshake.length;
  return Buffer.concat([u8(contentType), u16(version), u16(length), handshake]);
}

/** Default ClientHello record used by the fixtures. Deterministic by construction. */
export function tlsClientHello(options = {}) {
  const handshake = clientHelloHandshake(options);
  return tlsRecord(handshake, { version: options.recordVersion ?? 0x0301 });
}

/** A complete TLS record whose ClientHello is deliberately cut short. */
export function tlsPartialClientHello(options = {}) {
  const full = tlsClientHello(options);
  const handshakeLength = full.length - 5;
  const keep = Math.max(8, Math.floor(handshakeLength / 2));
  const truncated = full.subarray(0, 5 + keep);
  truncated.writeUInt16BE(keep, 3);
  return truncated;
}

export function tlsHandshakeFragments(options = {}, fragmentSize = 8) {
  const record = tlsClientHello(options);
  return segmentPayload(record, fragmentSize);
}

/* -------------------------------------------------------------------------- */
/* QUIC                                                                        */
/* -------------------------------------------------------------------------- */

/**
 * Build a client QUIC Initial packet containing a CRYPTO frame with a
 * ClientHello. Encryption and header protection match RFC 9001 / draft-29.
 */
export function quicInitial({ version = 1, sni = 'quic.example', alpn = ['h3'], dcid = null, scid = null, packetNumber = 0, hello = {}, frames = null } = {}) {
  const numericVersion = typeof version === 'string' ? ({ '1': 1, 'v1': 1, 'draft-29': 0xff00001d }[version] ?? Number(version)) : version;
  const saltInfo = QUIC_SALTS.get(numericVersion);
  if (!saltInfo) throw new Error(`unsupported QUIC version for Initial encryption: ${version}`);
  const destination = dcid == null ? deterministicBytes(8, 0xa1) : Buffer.from(dcid);
  const source = scid == null ? deterministicBytes(8, 0xb2) : Buffer.from(scid);
  if (destination.length > 20 || source.length > 20) throw new Error('QUIC connection IDs must be at most 20 bytes');
  const handshake = clientHelloHandshake({ sni, alpn, ...hello });
  const cryptoFrame = Buffer.concat([u8(0x06), varint(0), varint(handshake.length), handshake]);
  const payload = frames == null ? cryptoFrame : Buffer.concat(frames.map(frame => Buffer.from(frame)));
  const pn = Buffer.alloc(4);
  pn.writeUInt32BE(packetNumber >>> 0, 0);
  const unprotectedFirst = 0xc0 | 0x03;
  const headerWithoutLength = Buffer.concat([
    u8(unprotectedFirst), u32(numericVersion),
    u8(destination.length), destination,
    u8(source.length), source,
    varint(0)
  ]);
  const length = pn.length + payload.length + 16;
  const lengthField = varint(length);
  const aad = Buffer.concat([headerWithoutLength, lengthField, pn]);
  const keys = quicInitialKeys(destination, saltInfo.salt);
  const nonce = Buffer.from(keys.iv);
  for (let i = 0; i < 4; i++) nonce[nonce.length - 1 - i] ^= pn[pn.length - 1 - i];
  const cipher = crypto.createCipheriv('aes-128-gcm', keys.key, nonce);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(payload), cipher.final(), cipher.getAuthTag()]);
  const protectedPacket = Buffer.concat([aad, ciphertext]);
  const pnOffset = aad.length - pn.length;
  const sample = protectedPacket.subarray(pnOffset + 4, pnOffset + 20);
  const hpCipher = crypto.createCipheriv('aes-128-ecb', keys.hp, null);
  hpCipher.setAutoPadding(false);
  const mask = hpCipher.update(sample);
  protectedPacket[0] = unprotectedFirst ^ (mask[0] & 0x0f);
  for (let i = 0; i < pn.length; i++) protectedPacket[pnOffset + i] ^= mask[1 + i];
  return protectedPacket;
}

export function quicUnsupported({ version = 0xdeadbeef, dcid = null, scid = null } = {}) {
  const destination = dcid == null ? deterministicBytes(8, 0xa1) : Buffer.from(dcid);
  const source = scid == null ? deterministicBytes(8, 0xb2) : Buffer.from(scid);
  return Buffer.concat([u8(0xc3), u32(version), u8(destination.length), destination, u8(source.length), source, Buffer.alloc(64, 0x5a)]);
}

/* -------------------------------------------------------------------------- */
/* HTTP                                                                        */
/* -------------------------------------------------------------------------- */

function headerLines(headers) {
  if (!headers) return [];
  if (Array.isArray(headers)) return headers.map(([name, value]) => `${name}: ${value}`);
  return Object.entries(headers).map(([name, value]) => `${name}: ${value}`);
}

export function httpRequest(host, path = '/', method = 'GET', options = {}) {
  const version = options.version ?? '1.1';
  const lines = [`${method} ${path} HTTP/${version}`];
  if (host !== null && host !== undefined) lines.push(`Host: ${host}`);
  lines.push(...headerLines(options.headers));
  if (options.contentLength != null) lines.push(`Content-Length: ${options.contentLength}`);
  if (options.chunked) lines.push('Transfer-Encoding: chunked');
  const body = options.body == null ? Buffer.alloc(0) : Buffer.from(options.body);
  return Buffer.concat([Buffer.from(`${lines.join('\r\n')}\r\n\r\n`, 'latin1'), body]);
}

export function httpResponse(host, status = 200, options = {}) {
  const lines = [`HTTP/1.1 ${status} ${options.reason ?? 'OK'}`];
  if (host) lines.push(`Host: ${host}`);
  lines.push(...headerLines(options.headers));
  if (options.contentLength != null) lines.push(`Content-Length: ${options.contentLength}`);
  const body = options.body == null ? Buffer.alloc(0) : Buffer.from(options.body);
  return Buffer.concat([Buffer.from(`${lines.join('\r\n')}\r\n\r\n`, 'latin1'), body]);
}

function h2Frame(type, flags, streamId, payload) {
  return Buffer.concat([u24(payload.length), u8(type), u8(flags), u32(streamId & 0x7fffffff), payload]);
}

/**
 * HTTP/2 cleartext request: connection preface, an empty SETTINGS frame, and a
 * HEADERS frame with a real HPACK-encoded request header block.
 */
export function h2Headers(authority, path = '/', method = 'GET', options = {}) {
  const preface = Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n', 'latin1');
  const headers = [
    [':method', method], [':scheme', options.scheme ?? 'http'], [':path', path],
    ...(authority ? [[':authority', authority]] : []),
    ...(options.headers ?? [])
  ];
  const block = encodeHpack(headers, { huffman: options.huffman ?? false, indexing: options.indexing ?? false });
  const streamId = options.streamId ?? 1;
  const settings = options.settings === false ? Buffer.alloc(0) : h2Frame(4, 0, 0, Buffer.alloc(0));
  const flags = 0x04 | (options.endStream === false ? 0 : 0x01);
  return Buffer.concat([preface, settings, h2Frame(1, flags, streamId, block)]);
}

export function h2HeadersMulti(requests) {
  const preface = Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n', 'latin1');
  const settings = h2Frame(4, 0, 0, Buffer.alloc(0));
  const frames = requests.map((request, index) => {
    const headers = [
      [':method', request.method ?? 'GET'], [':scheme', request.scheme ?? 'http'],
      [':path', request.path ?? '/'], [':authority', request.authority],
      ...(request.headers ?? [])
    ];
    const block = encodeHpack(headers, { huffman: request.huffman ?? false, indexing: request.indexing ?? false });
    return h2Frame(1, 0x05, request.streamId ?? index * 2 + 1, block);
  });
  return Buffer.concat([preface, settings, ...frames]);
}

/* -------------------------------------------------------------------------- */
/* Capture files                                                               */
/* -------------------------------------------------------------------------- */

export function writePcap(path, packets, linkType = 1) {
  mkdirSync(dirname(path), { recursive: true });
  const parts = [Buffer.from([0xd4, 0xc3, 0xb2, 0xa1]), le16(2), le16(4), Buffer.alloc(8), le32(65535), le32(linkType)];
  for (const packet of packets) {
    const bytes = Buffer.from(packet.bytes ?? packet);
    const ts = packet.timestamp ?? 1_000_000;
    parts.push(le32(Math.floor(ts / 1_000_000)), le32(ts % 1_000_000), le32(bytes.length), le32(packet.originalLength ?? bytes.length), bytes);
  }
  writeFileSync(path, Buffer.concat(parts));
}

export function pcapGlobalHeader(linkType = 1) {
  return Buffer.concat([Buffer.from([0xd4, 0xc3, 0xb2, 0xa1]), le16(2), le16(4), Buffer.alloc(8), le32(65535), le32(linkType)]);
}

export function pcapRecordBytes(bytes, timestamp = 1_000_000, { capturedLength = null, originalLength = null } = {}) {
  const data = Buffer.from(bytes);
  return Buffer.concat([
    le32(Math.floor(timestamp / 1_000_000)), le32(timestamp % 1_000_000),
    le32(capturedLength ?? data.length), le32(originalLength ?? data.length), data
  ]);
}

export function writePcapBytes(packets, linkType = 1) {
  const parts = [pcapGlobalHeader(linkType)];
  for (const packet of packets) {
    const bytes = Buffer.from(packet.bytes ?? packet);
    const ts = packet.timestamp ?? 1_000_000;
    parts.push(le32(Math.floor(ts / 1_000_000)), le32(ts % 1_000_000), le32(packet.capturedLength ?? bytes.length), le32(packet.originalLength ?? bytes.length), bytes);
  }
  return Buffer.concat(parts);
}

function block(type, body) {
  const len = body.length + 12;
  return Buffer.concat([le32(type), le32(len), body, le32(len)]);
}

export function pcapngBytes(packets, interfaces = [{ linkType: 1, tsresol: 6 }]) {
  const out = [block(0x0a0d0d0a, Buffer.concat([Buffer.from([0x4d, 0x3c, 0x2b, 0x1a]), le16(1), le16(0), Buffer.alloc(8, 0xff)]))];
  for (const iface of interfaces) {
    const option = Buffer.concat([le16(9), le16(1), Buffer.from([iface.tsresol ?? 6]), Buffer.alloc(3), le16(0), le16(0)]);
    out.push(block(1, Buffer.concat([le16(iface.linkType), Buffer.alloc(2), le32(65535), option])));
  }
  for (const packet of packets) {
    const bytes = Buffer.from(packet.bytes ?? packet);
    if (packet.simple) {
      out.push(block(3, Buffer.concat([le32(bytes.length), bytes, Buffer.alloc((4 - bytes.length % 4) % 4)])));
    } else {
      const ts = packet.timestamp ?? 1_000_000;
      const body = Buffer.concat([
        le32(packet.interfaceIndex ?? 0), le32(Math.floor(ts / 0x100000000)), le32(ts >>> 0),
        le32(bytes.length), le32(packet.originalLength ?? bytes.length), bytes,
        Buffer.alloc((4 - bytes.length % 4) % 4)
      ]);
      out.push(block(6, body));
    }
  }
  return Buffer.concat(out);
}

export function writePcapng(path, packets, interfaces = [{ linkType: 1, tsresol: 6 }]) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, pcapngBytes(packets, interfaces));
}

export function generateScenario(scenario, path) {
  if (scenario.rawBytes) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, Buffer.from(scenario.rawBytes));
    return;
  }
  if (scenario.format === 'pcapng') writePcapng(path, scenario.packets, scenario.interfaces);
  else writePcap(path, scenario.packets, scenario.linkType ?? 1);
}

export { u8 as uint8, u16 as uint16, u24 as uint24, u32 as uint32, le16 as little16, le32 as little32, varint as quicVarint };
