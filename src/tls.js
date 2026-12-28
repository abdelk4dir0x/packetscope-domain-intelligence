import crypto from 'node:crypto';
import { LIMITS, evidenceList, parseError } from './models.js';

const GREASE = new Set([0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa]);
const u16 = (b, o) => b.readUInt16BE(o);
const u24 = (b, o) => b.readUIntBE(o, 3);

function header(bytes, offset) {
  if (offset + 5 > bytes.length) return null;
  if (bytes[offset] !== 0x16) return null;
  if (bytes[offset + 1] !== 0x03) return null;
  if (bytes[offset + 2] > 0x04) return null;
  return { length: u16(bytes, offset + 3) };
}

function findTlsRecord(bytes) {
  if (header(bytes, 0)) return 0;
  const limit = Math.min(bytes.length, 65_536);
  for (let offset = 1; offset + 5 <= limit; offset++) {
    if (bytes[offset] === 0x16 && bytes[offset + 1] === 0x03 && bytes[offset + 2] <= 0x04) {
      const h = header(bytes, offset);
      if (h && h.length > 0) return offset;
    }
  }
  return -1;
}

function versionLabel(version) {
  return ({ 0x0300: 'SSL3', 0x0301: 'TLS1.0', 0x0302: 'TLS1.1', 0x0303: 'TLS1.2', 0x0304: 'TLS1.3' }[version] ?? `0x${Number(version).toString(16).padStart(4, '0')}`);
}

function tlsEvidence(meta) {
  if (Array.isArray(meta.evidence)) return evidenceList(meta.evidence);
  return evidenceList(meta.evidence ?? []);
}

function parseExtensions(body, cursor, record) {
  if (cursor + 2 > body.length) { record.partial = 'missing extensions length'; return; }
  const total = u16(body, cursor); cursor += 2;
  const end = Math.min(body.length, cursor + total);
  if (cursor + total > body.length) record.partial = 'truncated extensions';
  while (cursor + 4 <= end) {
    const type = u16(body, cursor), length = u16(body, cursor + 2);
    cursor += 4;
    if (cursor + length > end) { record.partial = `truncated extension 0x${type.toString(16)}`; break; }
    const data = body.subarray(cursor, cursor + length);
    record.extensions.push(type);
    if (type === 0) {
      try {
        if (data.length < 5) throw new Error('short SNI');
        const listLength = u16(data, 0);
        let p = 2;
        const names = [];
        while (p + 3 <= Math.min(data.length, 2 + listLength)) {
          const nameType = data[p++];
          const nameLength = u16(data, p); p += 2;
          if (p + nameLength > data.length) throw new Error('truncated SNI name');
          if (nameType === 0) names.push(data.subarray(p, p + nameLength).toString('utf8').replaceAll('\0', ''));
          p += nameLength;
        }
        if (names.length) record.sniName = names[0];
      } catch { record.partial = 'malformed SNI extension'; }
    } else if (type === 16) {
      let p = 2;
      while (p < data.length) {
        const l = data[p++];
        if (p + l > data.length) break;
        record.alpn.push(data.subarray(p, p + l).toString('utf8').replaceAll('\0', ''));
        p += l;
      }
    } else if (type === 43) {
      let p = 0;
      if (data.length && data[0] + 1 <= data.length) p = 1;
      while (p + 2 <= data.length) {
        const v = u16(data, p); p += 2;
        if (!GREASE.has(v)) record.supportedVersions.push(v);
      }
    } else if (type === 10) {
      if (data.length >= 2) {
        const n = u16(data, 0);
        for (let p = 2; p + 2 <= Math.min(data.length, 2 + n); p += 2) {
          const curve = u16(data, p);
          if (!GREASE.has(curve)) record.curves.push(curve);
        }
      }
    } else if (type === 11) {
      if (data.length >= 1) {
        const n = data[0];
        for (let p = 1; p < Math.min(data.length, 1 + n); p++) record.pointFormats.push(data[p]);
      }
    } else if (type === 13) {
      if (data.length >= 2) {
        const n = u16(data, 0);
        for (let p = 2; p + 2 <= Math.min(data.length, 2 + n); p += 2) record.signatureAlgorithms.push(u16(data, p));
      }
    } else if (type === 0xfe0d) {
      record.ech = true;
    }
    cursor += length;
  }
  if (cursor < end && !record.partial) record.partial = 'incomplete extension block';
}

function parseClientHelloBody(body, record) {
  let cursor = 0;
  if (body.length < 2) { record.partial = 'truncated ClientHello version'; return; }
  record.legacyVersion = u16(body, cursor); cursor += 2;
  if (cursor + 32 > body.length) { record.partial = 'truncated ClientHello random'; return; }
  cursor += 32;
  if (cursor >= body.length) { record.partial = 'truncated session id'; return; }
  const sessionLength = body[cursor++];
  if (cursor + sessionLength > body.length) { record.partial = 'truncated session id'; return; }
  cursor += sessionLength;
  if (cursor + 2 > body.length) { record.partial = 'truncated cipher suite length'; return; }
  const cipherLength = u16(body, cursor); cursor += 2;
  if (cipherLength % 2 !== 0 || cursor + cipherLength > body.length) { record.partial = 'truncated cipher suites'; return; }
  for (let i = 0; i < cipherLength; i += 2) record.ciphers.push(u16(body, cursor + i));
  cursor += cipherLength;
  if (cursor >= body.length) { record.partial = 'truncated compression methods'; return; }
  const compressionLength = body[cursor++];
  if (cursor + compressionLength > body.length) { record.partial = 'truncated compression methods'; return; }
  cursor += compressionLength;
  if (cursor >= body.length) return;
  parseExtensions(body, cursor, record);
}

export function parseClientHelloBytes(handshake, meta = {}, { source = 'TLS', quicVersion = null, parseLimit = LIMITS.MAX_TLS_RECORD } = {}) {
  try {
    if (!Buffer.isBuffer(handshake)) handshake = Buffer.from(handshake ?? []);
    if (handshake.length < 4) {
      return {
        id: `${source === 'QUIC' ? 'quic' : 'tls'}-${meta.packetNumber ?? 0}`, ...meta, quicVersion,
        sni: { kind: 'Unavailable', reason: 'truncated TLS handshake' }, tlsVersion: null, tlsVersionLabel: null,
        alpnValues: [], ja3Hash: null, ja4Hash: null, clientRandom: null, evidence: tlsEvidence(meta),
        parseStatus: { kind: 'Partial', reason: 'truncated TLS handshake' }
      };
    }
    if (handshake[0] !== 1) return null;
    const declared = u24(handshake, 1);
    if (declared > parseLimit) return { error: parseError(source, 0, 'oversized ClientHello length', 'OversizedField', { actualSize: declared, maxSize: parseLimit }) };
    const complete = handshake.length >= 4 + declared;
    const body = handshake.subarray(4, Math.min(handshake.length, 4 + declared));
    const record = {
      legacyVersion: null, ciphers: [], extensions: [], alpn: [], curves: [], pointFormats: [],
      signatureAlgorithms: [], supportedVersions: [], sniName: null, ech: false, partial: complete ? null : 'truncated ClientHello'
    };
    parseClientHelloBody(body, record);
    const supported = record.supportedVersions.length ? Math.max(...record.supportedVersions.filter(v => v >= 0x0300 && v <= 0x0304), 0) : 0;
    const version = supported || record.legacyVersion || null;
    let sni;
    if (record.ech) sni = { kind: 'Encrypted', reason: 'ECH', outerName: record.sniName ?? null };
    else if (record.sniName) sni = { kind: 'Present', name: record.sniName };
    else sni = { kind: 'Absent' };
    const ja3String = `${record.legacyVersion ?? 0},${record.ciphers.join('-')},${record.extensions.join('-')},${record.curves.join('-')},${record.pointFormats.join('-')}`;
    const ja3Hash = crypto.createHash('md5').update(ja3String).digest('hex');
    const versionCode = version === 0x0304 ? '13' : version === 0x0303 ? '12' : version === 0x0302 ? '11' : version === 0x0301 ? '10' : '00';
    const sniCode = sni.kind === 'Present' ? 'd' : 'i';
    const alpnCode = record.alpn.length ? `${record.alpn[0][0] ?? '0'}${record.alpn[0].at(-1) ?? '0'}` : '00';
    const cipherHash = crypto.createHash('sha256').update(record.ciphers.filter(c => !GREASE.has(c)).join(',')).digest('hex').slice(0, 12);
    const extHashInput = [...record.extensions, ...record.signatureAlgorithms]
      .filter(x => !GREASE.has(x))
      .join(',');
    const extHash = crypto.createHash('sha256').update(extHashInput).digest('hex').slice(0, 12);
    const ja4Hash = `${source === 'QUIC' ? 'q' : 't'}${versionCode}${sniCode}${String(record.ciphers.filter(c => !GREASE.has(c)).length).padStart(2, '0')}${String(record.extensions.filter(x => !GREASE.has(x) && x !== 0 && x !== 16).length).padStart(2, '0')}${alpnCode}_${cipherHash}_${extHash}`;
    return {
      id: `${source === 'QUIC' ? 'quic' : 'tls'}-${meta.packetNumber ?? 0}`,
      srcIp: meta.srcIp, srcPort: meta.srcPort, dstIp: meta.dstIp, dstPort: meta.dstPort,
      connectionInstance: meta.connectionInstance ?? 0, flowId: meta.flowId ?? null, quicVersion,
      sni, tlsVersion: version, tlsVersionLabel: versionLabel(version),
      alpnValues: record.alpn, cipherSuites: record.ciphers, extensions: record.extensions,
      ja3String, ja3Hash, ja4Hash,
      clientRandom: body.length >= 34 ? body.subarray(2, 34).toString('hex') : null,
      captureTimestamp: meta.timestamp ?? null,
      evidence: tlsEvidence(meta),
      parseStatus: record.partial || !complete ? { kind: 'Partial', reason: record.partial ?? 'truncated ClientHello' } : { kind: 'Complete' }
    };
  } catch (error) {
    return {
      id: `${source === 'QUIC' ? 'quic' : 'tls'}-${meta.packetNumber ?? 0}`, ...meta,
      sni: { kind: 'Unavailable', reason: error.message }, alpnValues: [], ja3Hash: null, ja4Hash: null,
      evidence: tlsEvidence(meta), parseStatus: { kind: 'Partial', reason: error.message }
    };
  }
}

/** Locate and concatenate TLS handshake records, then parse a ClientHello. */
export function extractTls(bytes, meta = {}, config = {}) {
  try {
    if (!Buffer.isBuffer(bytes)) bytes = Buffer.from(bytes ?? []);
    const offset = findTlsRecord(bytes);
    if (offset < 0) return null;
    const handshakeParts = [];
    let position = offset;
    while (position + 5 <= bytes.length) {
      const recordHeader = header(bytes, position);
      if (!recordHeader) break;
      if (recordHeader.length > (config.maxPacketAlloc ?? LIMITS.MAX_TLS_RECORD)) {
        return { error: parseError('TLS', position, 'oversized TLS record', 'OversizedField', { actualSize: recordHeader.length, maxSize: config.maxPacketAlloc ?? LIMITS.MAX_TLS_RECORD }) };
      }
      if (position + 5 + recordHeader.length > bytes.length) break;
      handshakeParts.push(bytes.subarray(position + 5, position + 5 + recordHeader.length));
      position += 5 + recordHeader.length;
      const sofar = Buffer.concat(handshakeParts);
      if (sofar.length >= 4) {
        const declared = u24(sofar, 1);
        if (sofar.length >= 4 + declared) break;
      }
    }
    if (!handshakeParts.length) return null;
    return parseClientHelloBytes(Buffer.concat(handshakeParts), meta, { source: 'TLS', parseLimit: config.maxPacketAlloc ?? LIMITS.MAX_TLS_RECORD });
  } catch (error) {
    return { error: parseError('TLS', 0, error.message, 'Malformed') };
  }
}
