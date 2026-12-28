import { closeSync, fstatSync, openSync, readSync } from 'node:fs';
import { parseError } from './models.js';
import { formatIPv4, formatIPv6 } from './ip.js';

const LINK_TYPES = Object.freeze({ 0: 'NullLoopback', 1: 'Ethernet', 101: 'RawIP', 113: 'SLL', 276: 'SLL2' });
const KNOWN_PCAPNG = new Set([0x0a0d0d0a, 1, 2, 3, 4, 5, 6]);
const PCAP_MAGIC_US = 0xa1b2c3d4;
const PCAP_MAGIC_NS = 0xa1b23c4d;

const linkName = n => LINK_TYPES[n] ?? `LinkType(${n})`;
const n16 = (b, off, little) => little ? b.readUInt16LE(off) : b.readUInt16BE(off);
const n32 = (b, off, little) => little ? b.readUInt32LE(off) : b.readUInt32BE(off);

function fileReader(fd, size) {
  return {
    size,
    read(position, length) {
      const out = Buffer.alloc(length);
      let done = 0;
      while (done < length) {
        const n = readSync(fd, out, done, length - done, position + done);
        if (n <= 0) break;
        done += n;
      }
      return done === length ? out : out.subarray(0, done);
    }
  };
}
function memoryReader(bytes) {
  return { size: bytes.length, read: (position, length) => bytes.subarray(position, position + length) };
}

export function readCapture(path, config = {}) {
  let fd;
  try {
    fd = openSync(path, 'r');
    const size = fstatSync(fd).size;
    if (!size) return emptyResult();
    const first = Buffer.alloc(4);
    const got = readSync(fd, first, 0, 4, 0);
    if (got < 4) return { packets: [], errors: [parseError('CaptureReader', 0, 'truncated file magic', 'Truncated')], nameResolution: [], sections: 0 };
    const isNg = first.readUInt32LE(0) === 0x0a0d0d0a;
    return isNg ? pcapngFrom(fileReader(fd, size), config) : pcapFrom(fileReader(fd, size), config);
  } catch (error) {
    return { packets: [], errors: [parseError('CaptureReader', 0, error.message, 'IOError')], nameResolution: [], sections: 0 };
  } finally {
    if (fd !== undefined) try { closeSync(fd); } catch { /* ignore close races */ }
  }
}

export function readCaptureBytes(bytes, config = {}) {
  if (!bytes?.length) return emptyResult();
  try {
    return bytes.readUInt32LE(0) === 0x0a0d0d0a ? pcapngFrom(memoryReader(bytes), config) : pcapFrom(memoryReader(bytes), config);
  } catch (error) {
    return { packets: [], errors: [parseError('CaptureReader', 0, error.message, 'Malformed')], nameResolution: [], sections: 0 };
  }
}

function emptyResult() {
  return { packets: [], errors: [parseError('CaptureReader', 0, 'empty file', 'Truncated')], nameResolution: [], sections: 0 };
}

function pcapFrom(reader, config) {
  const packets = [], errors = [];
  const maxAlloc = config.maxPacketAlloc ?? 1_048_576;
  if (reader.size < 24) return { packets, errors: [parseError('PCAP', 0, 'truncated global header', 'Truncated')], nameResolution: [], sections: 1 };
  const header = reader.read(0, 24);
  const le = header.readUInt32LE(0);
  let little, nanoseconds = false;
  if (le === PCAP_MAGIC_US) little = true;
  else if (header.readUInt32BE(0) === PCAP_MAGIC_US) little = false;
  else if (le === PCAP_MAGIC_NS) { little = true; nanoseconds = true; }
  else if (header.readUInt32BE(0) === PCAP_MAGIC_NS) { little = false; nanoseconds = true; }
  else return { packets, errors: [parseError('PCAP', 0, 'unrecognized magic', 'Malformed')], nameResolution: [], sections: 1 };
  const major = n16(header, 4, little), minor = n16(header, 6, little);
  if (major !== 2) return { packets, errors: [parseError('PCAP', 0, `unsupported PCAP version ${major}.${minor}`, 'Malformed')], nameResolution: [], sections: 1 };
  const linkType = linkName(n32(header, 20, little));
  let offset = 24, packetNumber = 0;
  while (offset < reader.size) {
    if (offset + 16 > reader.size) { errors.push(parseError('PCAP', offset, 'truncated packet header', 'Truncated')); break; }
    const record = reader.read(offset, 16);
    const sec = n32(record, 0, little), fraction = n32(record, 4, little);
    const capturedLength = n32(record, 8, little), originalLength = n32(record, 12, little);
    packetNumber++;
    if (capturedLength > maxAlloc) {
      errors.push(parseError('PCAP', offset, 'captured packet exceeds maxPacketAlloc', 'OversizedField', { actualSize: capturedLength, maxSize: maxAlloc }));
      if (offset + 16 + capturedLength > reader.size) break;
      offset += 16 + capturedLength;
      continue;
    }
    if (offset + 16 + capturedLength > reader.size) {
      errors.push(parseError('PCAP', offset, 'truncated packet payload', 'Truncated'));
      break;
    }
    const bytes = reader.read(offset + 16, capturedLength);
    packets.push({
      packetNumber, captureTimestamp: sec * 1e6 + (nanoseconds ? Math.floor(fraction / 1000) : fraction),
      interfaceIndex: 0, linkType, originalLength, capturedLength, byteOffset: offset, bytes
    });
    offset += 16 + capturedLength;
  }
  return { packets, errors, nameResolution: [], sections: 1, format: 'pcap' };
}

function pcapngFrom(reader, config) {
  const packets = [], errors = [], nameResolution = [];
  const maxAlloc = config.maxPacketAlloc ?? 1_048_576;
  let offset = 0, packetNumber = 0, little = true, interfaces = [], sections = 0;
  while (offset + 12 <= reader.size) {
    const head = reader.read(offset, 12);
    const isSection = head.readUInt32LE(0) === 0x0a0d0d0a;
    if (isSection) {
      const bomLE = head.readUInt32LE(8);
      little = bomLE === 0x1a2b3c4d;
      if (bomLE !== 0x1a2b3c4d && head.readUInt32BE(8) !== 0x1a2b3c4d) {
        errors.push(parseError('PCAPNG', offset, 'invalid section byte-order magic', 'Malformed'));
        offset = scanForBlock(reader, offset + 4, little);
        if (offset < 0) break;
        continue;
      }
      sections++;
      interfaces = [];
    }
    const type = isSection ? 0x0a0d0d0a : n32(head, 0, little);
    const length = n32(head, 4, little);
    const structurallyValid = length >= 12 && length % 4 === 0 && offset + length <= reader.size;
    const trailingValid = structurallyValid && n32(reader.read(offset + length - 4, 4), 0, little) === length;
    if (!structurallyValid || !trailingValid) {
      errors.push(parseError('PCAPNG', offset, structurallyValid ? 'block length trailer mismatch' : 'corrupt or truncated block', 'Malformed', { blockType: type }));
      const next = scanForBlock(reader, offset + 4, little);
      if (next < 0) break;
      offset = next;
      continue;
    }
    if (!KNOWN_PCAPNG.has(type)) {
      errors.push(parseError('PCAPNG', offset, `unrecognized block type ${type}`, 'UnrecognizedBlockType', { blockType: type }));
      offset += length;
      continue;
    }
    const bodyStart = offset + 8, bodyLength = length - 12;
    if (type === 0x0a0d0d0a) {
      if (bodyLength < 16) errors.push(parseError('PCAPNG', offset, 'truncated section header', 'Truncated'));
    } else if (type === 1) {
      if (bodyLength < 8) {
        errors.push(parseError('PCAPNG', offset, 'short interface description block', 'Malformed'));
      } else if (length > maxAlloc) {
        errors.push(parseError('PCAPNG', offset, 'interface block exceeds maxPacketAlloc', 'OversizedField', { actualSize: length, maxSize: maxAlloc }));
      } else {
        const body = reader.read(bodyStart, bodyLength);
        const resolution = readTimestampResolution(body, little);
        interfaces.push({ linkType: linkName(n16(body, 0, little)), snaplen: n32(body, 4, little), ...resolution });
      }
    } else if (type === 6) {
      if (bodyLength < 20) {
        errors.push(parseError('PCAPNG', offset, 'short enhanced packet block', 'Malformed'));
      } else {
        const body = reader.read(bodyStart, 20);
        const interfaceIndex = n32(body, 0, little);
        const hi = n32(body, 4, little), lo = n32(body, 8, little);
        const capturedLength = n32(body, 12, little), originalLength = n32(body, 16, little);
        if (capturedLength > maxAlloc) {
          errors.push(parseError('PCAPNG', offset, 'captured packet exceeds maxPacketAlloc', 'OversizedField', { actualSize: capturedLength, maxSize: maxAlloc }));
        } else if (20 + capturedLength > bodyLength) {
          errors.push(parseError('PCAPNG', offset, 'invalid enhanced packet captured length', 'Malformed'));
        } else {
          const iface = interfaces[interfaceIndex] ?? { linkType: 'Unknown', tsresol: 6, tsresolBinary: false };
          packets.push({
            packetNumber: ++packetNumber,
            captureTimestamp: pcapngTimestamp(hi, lo, iface.tsresol, iface.tsresolBinary),
            interfaceIndex, linkType: iface.linkType, originalLength, capturedLength,
            byteOffset: offset, bytes: reader.read(bodyStart + 20, capturedLength)
          });
        }
      }
    } else if (type === 3) {
      if (bodyLength < 4) errors.push(parseError('PCAPNG', offset, 'short simple packet block', 'Malformed'));
      else {
        const originalLength = n32(reader.read(bodyStart, 4), 0, little);
        const capturedLength = Math.min(originalLength, bodyLength - 4);
        if (capturedLength > maxAlloc) {
          errors.push(parseError('PCAPNG', offset, 'simple packet exceeds maxPacketAlloc', 'OversizedField', { actualSize: capturedLength, maxSize: maxAlloc }));
        } else {
          packets.push({
            packetNumber: ++packetNumber, captureTimestamp: null, interfaceIndex: 0,
            linkType: interfaces[0]?.linkType ?? 'Unknown', originalLength, capturedLength,
            byteOffset: offset, bytes: reader.read(bodyStart + 4, capturedLength)
          });
        }
      }
    } else if (type === 4) {
      if (length <= maxAlloc) {
        const body = reader.read(bodyStart, bodyLength);
        nameResolution.push(...parseNameResolutionBlock(body, little));
      } else {
        errors.push(parseError('PCAPNG', offset, 'name resolution block exceeds maxPacketAlloc', 'OversizedField'));
      }
    }
    offset += length;
  }
  if (offset < reader.size) errors.push(parseError('PCAPNG', offset, 'trailing truncated block', 'Truncated'));
  return { packets, errors, nameResolution, sections, format: 'pcapng' };
}

function pcapngTimestamp(hi, lo, resolution = 6, binary = false) {
  const units = binary ? (2 ** (resolution & 0x7f)) : (10 ** (resolution & 0x7f));
  if (!Number.isFinite(units) || units <= 0) return null;
  const raw = (BigInt(hi) << 32n) + BigInt(lo);
  return Number((raw * 1_000_000n) / BigInt(Math.round(units)));
}

function readTimestampResolution(body, little) {
  let offset = 8;
  while (offset + 4 <= body.length) {
    const code = n16(body, offset, little), length = n16(body, offset + 2, little);
    if (code === 0) break;
    if (code === 9 && length >= 1) {
      const value = body[offset + 4];
      return { tsresol: value & 0x7f, tsresolBinary: Boolean(value & 0x80) };
    }
    offset += 4 + Math.ceil(length / 4) * 4;
  }
  return { tsresol: 6, tsresolBinary: false };
}

function parseNameResolutionBlock(body, little) {
  const out = [];
  let offset = 0;
  while (offset + 4 <= body.length) {
    const type = n16(body, offset, little), length = n16(body, offset + 2, little);
    if (type === 0) break;
    const start = offset + 4;
    if (start + length > body.length) break;
    if (type === 1 || type === 2) {
      const ipLength = type === 1 ? 4 : 16;
      if (length >= ipLength) {
        const ip = type === 1
          ? Array.from(body.subarray(start, start + 4)).join('.')
          : formatIPv6(Array.from({ length: 8 }, (_, i) => body.readUInt16BE(start + i * 2)));
        const names = [];
        let p = start + ipLength;
        while (p < start + length) {
          const end = body.indexOf(0, p);
          if (end < 0 || end >= start + length) break;
          const name = body.subarray(p, end).toString('utf8');
          if (!name) break;
          names.push(name);
          p = end + 1;
        }
        if (names.length) out.push({ ip, names });
      }
    }
    offset = start + Math.ceil(length / 4) * 4;
  }
  return out;
}

function scanForBlock(reader, start, little) {
  for (let offset = start; offset + 12 <= reader.size; offset += 4) {
    const head = reader.read(offset, 12);
    if (head.length < 12) return -1;
    let candidateLittle = little;
    const maybeSection = head.readUInt32LE(0) === 0x0a0d0d0a;
    if (maybeSection) {
      const bom = head.readUInt32LE(8);
      if (bom === 0x1a2b3c4d) candidateLittle = true;
      else if (head.readUInt32BE(8) === 0x1a2b3c4d) candidateLittle = false;
      else continue;
    }
    const type = maybeSection ? 0x0a0d0d0a : n32(head, 0, candidateLittle);
    const length = n32(head, 4, candidateLittle);
    if (!KNOWN_PCAPNG.has(type)) continue;
    if (length < 12 || length % 4 !== 0 || offset + length > reader.size) continue;
    const trailer = reader.read(offset + length - 4, 4);
    if (n32(trailer, 0, candidateLittle) === length) return offset;
  }
  return -1;
}

export function decodeLink(packet, options = {}) {
  const bytes = packet.bytes;
  let offset = 0, type;
  if (packet.linkType === 'Ethernet') {
    if (bytes.length < 14) return { error: parseError('LinkLayer', 0, 'short Ethernet frame', 'Truncated') };
    type = bytes.readUInt16BE(12); offset = 14;
    for (let tags = 0; tags < 4 && (type === 0x8100 || type === 0x88a8 || type === 0x9100); tags++) {
      if (bytes.length < offset + 4) return { error: parseError('LinkLayer', offset, 'short VLAN tag', 'Truncated') };
      type = bytes.readUInt16BE(offset + 2); offset += 4;
    }
  } else if (packet.linkType === 'SLL') {
    if (bytes.length < 16) return { error: parseError('LinkLayer', 0, 'short SLL header', 'Truncated') };
    type = bytes.readUInt16BE(14); offset = 16;
  } else if (packet.linkType === 'SLL2') {
    if (bytes.length < 20) return { error: parseError('LinkLayer', 0, 'short SLL2 header', 'Truncated') };
    type = bytes.readUInt16BE(0); offset = 20;
  } else if (packet.linkType === 'RawIP') {
    if (!bytes.length) return { error: parseError('LinkLayer', 0, 'empty raw IP packet', 'Truncated') };
    const version = bytes[0] >> 4;
    type = version === 6 ? 0x86dd : version === 4 ? 0x0800 : 0;
  } else if (packet.linkType === 'NullLoopback') {
    if (bytes.length < 4) return { error: parseError('LinkLayer', 0, 'short loopback header', 'Truncated') };
    const family = bytes.readUInt32LE(0);
    type = family === 2 ? 0x0800 : family === 10 || family === 24 || family === 28 || family === 30 ? 0x86dd : 0;
    offset = 4;
  } else {
    return { error: parseError('LinkLayer', 0, `unsupported link type ${packet.linkType}`, 'Unsupported') };
  }
  if (type !== 0x0800 && type !== 0x86dd) {
    // Link-layer protocols that are not IP (ARP, LLDP, home-plug, ...) are
    // expected traffic, not malformed captures. The normal decoder keeps its
    // historical structured error; the analysis pipeline opts into treating
    // them as skipped frames so they do not inflate parse-error counts.
    if (options.allowNonIp) {
      return {
        skipped: true,
        etherType: type,
        payloadOffset: offset,
        reason: `non-IP etherType 0x${type.toString(16)}`
      };
    }
    return { error: parseError('LinkLayer', offset, `non-IP etherType 0x${type.toString(16)}`, 'Unsupported') };
  }
  return { etherType: type, payload: bytes.subarray(offset), payloadOffset: offset };
}

export function decodeIp(packet, options = {}) {
  const link = decodeLink(packet, options);
  if (link.error) return link;
  if (link.skipped) return link;
  const bytes = link.payload;
  if (link.etherType === 0x0800) {
    if (bytes.length < 20) return { error: parseError('IPv4', 0, 'short IPv4 header', 'Truncated') };
    if ((bytes[0] >> 4) !== 4) return { error: parseError('IPv4', 0, 'invalid IPv4 version', 'Malformed') };
    const headerLength = (bytes[0] & 0x0f) * 4;
    if (headerLength < 20 || bytes.length < headerLength) return { error: parseError('IPv4', 0, 'invalid IPv4 IHL', 'Malformed') };
    const totalLength = bytes.readUInt16BE(2);
    // TCP Segmentation Offload (TSO) captures can leave the IPv4 total-length
    // field at zero because the NIC fills it in later. Wireshark accepts these
    // frames; using the captured length keeps the TCP payload analyzable.
    const lengthOffloaded = totalLength === 0;
    if (!lengthOffloaded && totalLength < headerLength) return { error: parseError('IPv4', 0, 'IPv4 total length shorter than header', 'Malformed') };
    const effectiveLength = lengthOffloaded ? bytes.length : totalLength;
    const flags = bytes.readUInt16BE(6);
    const end = Math.min(bytes.length, effectiveLength);
    return {
      version: 4,
      src: formatIPv4(bytes.readUInt32BE(12)), dst: formatIPv4(bytes.readUInt32BE(16)),
      protocol: bytes[9], id: bytes.readUInt16BE(4),
      fragmentOffset: (flags & 0x1fff) * 8, mf: Boolean(flags & 0x2000),
      dontFragment: Boolean(flags & 0x4000),
      payload: bytes.subarray(headerLength, end),
      payloadOffset: link.payloadOffset + headerLength,
      originalLength: effectiveLength,
      lengthOffloaded,
      truncated: end < effectiveLength
    };
  }
  if (bytes.length < 40) return { error: parseError('IPv6', 0, 'short IPv6 header', 'Truncated') };
  if ((bytes[0] >> 4) !== 6) return { error: parseError('IPv6', 0, 'invalid IPv6 version', 'Malformed') };
  const payloadLength = bytes.readUInt16BE(4);
  const end = Math.min(bytes.length, 40 + payloadLength);
  let nextHeader = bytes[6], offset = 40, fragment = null;
  for (let hops = 0; hops < 16 && [0, 43, 44, 51, 60].includes(nextHeader); hops++) {
    if (nextHeader === 44) {
      if (bytes.length < offset + 8) return { error: parseError('IPv6', offset, 'short IPv6 fragment header', 'Truncated') };
      const next = bytes[offset], value = bytes.readUInt16BE(offset + 2);
      fragment = { id: bytes.readUInt32BE(offset + 4), offset: (value >>> 3) * 8, mf: Boolean(value & 1) };
      nextHeader = next; offset += 8;
    } else if (nextHeader === 51) {
      if (bytes.length < offset + 2) return { error: parseError('IPv6', offset, 'short authentication header', 'Truncated') };
      const next = bytes[offset], length = (bytes[offset + 1] + 2) * 4;
      if (bytes.length < offset + length) return { error: parseError('IPv6', offset, 'truncated authentication header', 'Truncated') };
      nextHeader = next; offset += length;
    } else {
      if (bytes.length < offset + 2) return { error: parseError('IPv6', offset, 'short extension header', 'Truncated') };
      const next = bytes[offset], length = (bytes[offset + 1] + 1) * 8;
      if (bytes.length < offset + length) return { error: parseError('IPv6', offset, 'truncated extension header', 'Truncated') };
      nextHeader = next; offset += length;
    }
  }
  const src = formatIPv6(Array.from({ length: 8 }, (_, i) => bytes.readUInt16BE(8 + i * 2)));
  const dst = formatIPv6(Array.from({ length: 8 }, (_, i) => bytes.readUInt16BE(24 + i * 2)));
  return {
    version: 6, src, dst, protocol: nextHeader, id: fragment?.id ?? null,
    fragmentOffset: fragment?.offset ?? 0, mf: fragment?.mf ?? false,
    payload: bytes.subarray(offset, end), payloadOffset: link.payloadOffset + offset,
    originalLength: 40 + payloadLength, truncated: end < 40 + payloadLength
  };
}
