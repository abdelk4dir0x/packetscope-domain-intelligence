import crypto from 'node:crypto';
import { parseError } from './models.js';
import { parseClientHelloBytes } from './tls.js';

const SALTS = new Map([
  [0x00000001, { name: 'QUIC v1', salt: Buffer.from('38762cf7f55934b34d179ae6a4c80cadccbb7f0a', 'hex') }],
  [0xff00001d, { name: 'QUIC draft-29', salt: Buffer.from('afbfec289993d24c9e9786f19c6111e04390a899', 'hex') }]
]);

function readVarint(bytes, offset) {
  if (offset >= bytes.length) throw new Error('truncated QUIC varint');
  const first = bytes[offset];
  const length = 1 << (first >> 6);
  if (offset + length > bytes.length) throw new Error('truncated QUIC varint');
  let value = first & 0x3f;
  for (let i = 1; i < length; i++) value = value * 256 + bytes[offset + i];
  return { value, next: offset + length };
}

function hkdfExtract(salt, ikm) {
  return crypto.createHmac('sha256', salt).update(ikm).digest();
}

function hkdfExpandLabel(secret, label, context, length) {
  const info = Buffer.concat([
    Buffer.from([(length >>> 8) & 255, length & 255]),
    Buffer.from(`tls13 ${label}`),
    Buffer.from([context.length]),
    context
  ]);
  let output = Buffer.alloc(0), block = Buffer.alloc(0);
  for (let counter = 1; output.length < length; counter++) {
    block = crypto.createHmac('sha256', secret).update(Buffer.concat([block, info, Buffer.from([counter])])).digest();
    output = Buffer.concat([output, block]);
  }
  return output.subarray(0, length);
}

function initialKeys(dcid, salt) {
  const initialSecret = hkdfExtract(salt, dcid);
  const clientSecret = hkdfExpandLabel(initialSecret, 'client in', Buffer.alloc(0), 32);
  return {
    key: hkdfExpandLabel(clientSecret, 'quic key', Buffer.alloc(0), 16),
    iv: hkdfExpandLabel(clientSecret, 'quic iv', Buffer.alloc(0), 12),
    hp: hkdfExpandLabel(clientSecret, 'quic hp', Buffer.alloc(0), 16)
  };
}

function removeHeaderProtection(bytes, pnOffset, hp) {
  if (pnOffset + 4 + 16 > bytes.length) throw new Error('truncated QUIC header protection sample');
  // RFC 9001 section 5.4.2: the sample starts four bytes after the packet number
  // field begins, independent of the encoded packet-number length.
  const sample = bytes.subarray(pnOffset + 4, pnOffset + 20);
  const cipher = crypto.createCipheriv('aes-128-ecb', hp, null);
  cipher.setAutoPadding(false);
  const mask = cipher.update(sample);
  const first = bytes[0] ^ (mask[0] & 0x0f);
  const pnLength = (first & 0x03) + 1;
  if (pnOffset + pnLength > bytes.length) throw new Error('truncated QUIC packet number');
  const pnBytes = Buffer.alloc(pnLength);
  for (let i = 0; i < pnLength; i++) pnBytes[i] = bytes[pnOffset + i] ^ mask[1 + i];
  const header = Buffer.from(bytes.subarray(0, pnOffset + pnLength));
  header[0] = first;
  for (let i = 0; i < pnLength; i++) header[pnOffset + i] = pnBytes[i];
  let packetNumber = 0;
  for (const byte of pnBytes) packetNumber = packetNumber * 256 + byte;
  return { first, header, packetNumber, headerLength: pnOffset + pnLength };
}

function decryptPayload(bytes, keys, protectedInfo, packetEnd) {
  const ciphertext = bytes.subarray(protectedInfo.headerLength, packetEnd);
  if (ciphertext.length < 16) throw new Error('short QUIC AEAD ciphertext');
  const nonce = Buffer.from(keys.iv);
  let pn = BigInt(protectedInfo.packetNumber);
  for (let i = 11; i >= 0 && pn > 0n; i--) { nonce[i] ^= Number(pn & 0xffn); pn >>= 8n; }
  const decipher = crypto.createDecipheriv('aes-128-gcm', keys.key, nonce);
  decipher.setAAD(protectedInfo.header);
  decipher.setAuthTag(ciphertext.subarray(ciphertext.length - 16));
  return Buffer.concat([decipher.update(ciphertext.subarray(0, ciphertext.length - 16)), decipher.final()]);
}

function skipVarint(bytes, offset) { return readVarint(bytes, offset).next; }

function parseFrames(payload) {
  const cryptoFrames = [];
  let offset = 0;
  let partial = null;
  while (offset < payload.length) {
    try {
      const type = readVarint(payload, offset);
      offset = type.next;
      if (type.value === 0x00) continue;
      if (type.value === 0x01) continue;
      if (type.value === 0x06) {
        const cryptoOffset = readVarint(payload, offset); offset = cryptoOffset.next;
        const length = readVarint(payload, offset); offset = length.next;
        if (offset + length.value > payload.length) throw new Error('truncated QUIC CRYPTO frame');
        cryptoFrames.push({ offset: cryptoOffset.value, data: payload.subarray(offset, offset + length.value) });
        offset += length.value;
        continue;
      }
      if (type.value === 0x02 || type.value === 0x03) {
        offset = skipVarint(payload, offset);
        offset = skipVarint(payload, offset);
        const ranges = readVarint(payload, offset); offset = ranges.next;
        offset = skipVarint(payload, offset);
        for (let i = 0; i < ranges.value; i++) { offset = skipVarint(payload, offset); offset = skipVarint(payload, offset); }
        if (type.value === 0x03) for (let i = 0; i < 3; i++) offset = skipVarint(payload, offset);
        continue;
      }
      if (type.value === 0x04) { offset = skipVarint(payload, offset); offset = skipVarint(payload, offset); offset = skipVarint(payload, offset); continue; }
      if (type.value === 0x05) { offset = skipVarint(payload, offset); offset = skipVarint(payload, offset); continue; }
      if (type.value === 0x07) { const length = readVarint(payload, offset); offset = length.next + length.value; continue; }
      if (type.value >= 0x08 && type.value <= 0x0f) {
        offset = skipVarint(payload, offset);
        if (type.value & 0x04) offset = skipVarint(payload, offset);
        if (type.value & 0x02) { const length = readVarint(payload, offset); offset = length.next + length.value; }
        continue;
      }
      if ([0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17].includes(type.value)) { offset = skipVarint(payload, offset); continue; }
      if (type.value === 0x18) { offset = skipVarint(payload, offset); offset = skipVarint(payload, offset); const cidLength = payload[offset]; offset += 1 + cidLength; offset += 16; continue; }
      if (type.value === 0x19) { offset = skipVarint(payload, offset); continue; }
      if (type.value === 0x1a || type.value === 0x1b) { offset += 8; continue; }
      if (type.value === 0x1c || type.value === 0x1d) { offset = skipVarint(payload, offset); offset = skipVarint(payload, offset); const reason = readVarint(payload, offset); offset = reason.next + reason.value; continue; }
      if (type.value === 0x1e) continue;
      partial = `unsupported QUIC frame 0x${type.value.toString(16)}`;
      break;
    } catch (error) {
      partial = error.message;
      break;
    }
  }
  return { cryptoFrames, partial };
}

function assembleCryptoParts(parts) {
  if (!parts.length) return Buffer.alloc(0);
  const sorted = [...parts].sort((a, b) => a.offset - b.offset);
  let end = 0;
  for (const part of sorted) if (part.offset <= end) end = Math.max(end, part.offset + part.data.length);
  if (end === 0) return Buffer.alloc(0);
  const out = Buffer.alloc(end);
  const filled = new Uint8Array(end);
  for (const part of sorted) {
    for (let i = 0; i < part.data.length; i++) {
      const at = part.offset + i;
      if (filled[at]) continue;
      out[at] = part.data[i]; filled[at] = 1;
    }
  }
  let contiguous = 0;
  while (contiguous < out.length && filled[contiguous]) contiguous++;
  return out.subarray(0, contiguous);
}

export class QuicExtractor {
  constructor(config = {}) {
    this.config = config;
    this.streams = new Map();
    this.observations = [];
    this.errors = [];
    this.emitted = new Set();
  }

  add(bytes, meta = {}) {
    if (!Buffer.isBuffer(bytes)) bytes = Buffer.from(bytes ?? []);
    if (bytes.length < 7 || (bytes[0] & 0x80) === 0) return null;
    let version = null;
    let dcid = null;
    try {
      version = bytes.readUInt32BE(1);
      const supported = SALTS.get(version);
      let offset = 5;
      const dcidLength = bytes[offset++];
      if (dcidLength > 20 || offset + dcidLength > bytes.length) throw new Error('invalid QUIC destination connection id');
      dcid = bytes.subarray(offset, offset + dcidLength); offset += dcidLength;
      const scidLength = bytes[offset++];
      if (scidLength > 20 || offset + scidLength > bytes.length) throw new Error('invalid QUIC source connection id');
      offset += scidLength;
      const packetType = (bytes[0] & 0x30) >> 4;
      if (!supported) {
        const key = `unsupported:${dcid.toString('hex')}:${version}`;
        if (this.emitted.has(key)) return null;
        this.emitted.add(key);
        const observation = {
          id: `quic-${meta.packetNumber ?? 0}`, srcIp: meta.srcIp, srcPort: meta.srcPort,
          dstIp: meta.dstIp, dstPort: meta.dstPort, connectionInstance: meta.connectionInstance ?? 0,
          quicVersion: version, quicVersionName: `Unsupported (0x${version.toString(16)})`,
          sni: { kind: 'Unavailable', reason: 'unsupported QUIC version' },
          tlsVersion: null, alpnValues: [], ja3Hash: null, ja4Hash: null,
          captureTimestamp: meta.timestamp ?? null, evidence: meta.evidence ? [meta.evidence] : [],
          parseStatus: { kind: 'Partial', reason: 'unsupported QUIC version' }
        };
        this.observations.push(observation);
        return observation;
      }
      if (packetType !== 0) return null;
      const tokenLength = readVarint(bytes, offset); offset = tokenLength.next;
      if (offset + tokenLength.value > bytes.length) throw new Error('truncated QUIC token');
      offset += tokenLength.value;
      const lengthField = readVarint(bytes, offset); offset = lengthField.next;
      const packetEnd = offset + lengthField.value;
      if (packetEnd > bytes.length) throw new Error('truncated QUIC Initial packet');
      const keys = initialKeys(dcid, supported.salt);
      const info = removeHeaderProtection(bytes, offset, keys.hp);
      const payload = decryptPayload(bytes, keys, info, packetEnd);
      const frames = parseFrames(payload);
      if (!frames.cryptoFrames.length) {
        const key = `nocrypto:${dcid.toString('hex')}`;
        if (this.emitted.has(key)) return null;
        this.emitted.add(key);
        const observation = {
          id: `quic-${meta.packetNumber ?? 0}`, srcIp: meta.srcIp, srcPort: meta.srcPort, dstIp: meta.dstIp, dstPort: meta.dstPort,
          connectionInstance: meta.connectionInstance ?? 0, quicVersion: version, quicVersionName: supported.name,
          sni: { kind: 'Unavailable', reason: frames.partial ?? 'no CRYPTO frame in Initial packet' },
          tlsVersion: null, alpnValues: [], ja3Hash: null, ja4Hash: null,
          captureTimestamp: meta.timestamp ?? null, evidence: meta.evidence ? [meta.evidence] : [],
          parseStatus: { kind: 'Partial', reason: frames.partial ?? 'no CRYPTO frame in Initial packet' }
        };
        this.observations.push(observation);
        return observation;
      }
      const streamKey = dcid.toString('hex');
      let stream = this.streams.get(streamKey);
      if (!stream) { stream = { parts: [], parsed: false }; this.streams.set(streamKey, stream); }
      stream.parts.push(...frames.cryptoFrames);
      if (stream.parsed) return null;
      const handshake = assembleCryptoParts(stream.parts);
      if (handshake.length < 4) return null;
      const declared = handshake.readUIntBE(1, 3);
      if (handshake.length < 4 + declared) return null;
      stream.parsed = true;
      const observation = parseClientHelloBytes(handshake, { ...meta, connectionInstance: meta.connectionInstance ?? 0 }, {
        source: 'QUIC', quicVersion: version, parseLimit: this.config.maxPacketAlloc ?? 1_048_576
      });
      if (observation?.error) { this.errors.push(observation.error); return null; }
      if (observation) {
        observation.quicVersionName = supported.name;
        if (frames.partial) observation.parseStatus = { kind: 'Partial', reason: frames.partial };
        this.observations.push(observation);
      }
      return observation;
    } catch (error) {
      const authenticationFailure = /unable to authenticate|unsupported state/iu.test(String(error?.message ?? ''));
      if (authenticationFailure) {
        // A server Initial (or an Initial protected with keys we cannot
        // derive) fails AES-GCM authentication by design. It is not a
        // malformed packet. Report one partial observation per connection
        // instead of one malformed error per datagram.
        const key = `auth:${dcid?.toString('hex') ?? ''}:${version ?? ''}`;
        if (this.emitted.has(key)) return null;
        this.emitted.add(key);
        const reason = 'QUIC Initial could not be authenticated (server-side keys or protected variant)';
        const observation = {
          id: `quic-${meta.packetNumber ?? 0}`, srcIp: meta.srcIp, srcPort: meta.srcPort, dstIp: meta.dstIp, dstPort: meta.dstPort,
          connectionInstance: meta.connectionInstance ?? 0, flowId: meta.flowId ?? null, quicVersion: version,
          sni: { kind: 'Unavailable', reason }, tlsVersion: null, alpnValues: [], ja3Hash: null, ja4Hash: null,
          captureTimestamp: meta.timestamp ?? null, evidence: meta.evidence ? [meta.evidence] : [],
          parseStatus: { kind: 'Partial', reason }
        };
        this.observations.push(observation);
        return observation;
      }
      this.errors.push(parseError('QUIC', meta.byteOffset ?? 0, error.message, 'Malformed'));
      const key = `error:${meta.packetNumber ?? 0}`;
      if (this.emitted.has(key)) return null;
      this.emitted.add(key);
      const observation = {
        id: `quic-${meta.packetNumber ?? 0}`, srcIp: meta.srcIp, srcPort: meta.srcPort, dstIp: meta.dstIp, dstPort: meta.dstPort,
        connectionInstance: meta.connectionInstance ?? 0, flowId: meta.flowId ?? null, quicVersion: version,
        sni: { kind: 'Unavailable', reason: error.message }, tlsVersion: null, alpnValues: [], ja3Hash: null, ja4Hash: null,
        captureTimestamp: meta.timestamp ?? null, evidence: meta.evidence ? [meta.evidence] : [],
        parseStatus: { kind: 'Partial', reason: error.message }
      };
      this.observations.push(observation);
      return observation;
    }
  }
}

export function extractQuic(bytes, meta, config = {}) {
  return new QuicExtractor(config).add(bytes, meta);
}

export { SALTS as QUIC_SALTS, initialKeys as quicInitialKeys, readVarint as readQuicVarint };
