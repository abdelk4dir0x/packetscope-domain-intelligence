import { HttpEvidenceType, HttpVersion, LIMITS, evidenceList, parseError } from './models.js';
import { HpackDecoder } from './hpack.js';

const METHODS = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const MAX_HEADER_BYTES = LIMITS.MAX_HTTP_HEADER;
const H2_PREFACE = Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n', 'latin1');

function base(meta) {
  return {
    srcIp: meta.srcIp, srcPort: meta.srcPort, dstIp: meta.dstIp, dstPort: meta.dstPort,
    connectionInstance: meta.connectionInstance ?? 0, captureTimestamp: meta.timestamp ?? null
  };
}
function metaEvidence(meta) {
  if (Array.isArray(meta.evidence)) return evidenceList(meta.evidence);
  return evidenceList(meta.evidence ?? []);
}
function observationId(meta, index = 0) {
  return `http-${meta.packetNumber ?? 0}${meta.connectionInstance ? `-${meta.connectionInstance}` : ''}${index ? `-${index}` : ''}`;
}

const CREDENTIAL_FIELD = /(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|authorization|auth|bearer|cookie|session|otp|pin|credit[_-]?card|card[_-]?number|cvv|ssn)(?:=|:)/i;
const NON_PRINTABLE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/u;

/**
 * Optional, heavily restricted message excerpt. Content is never retained by
 * default; callers must opt in with a positive character budget.
 */
function bodyExcerpt(bytes, contentType, options = {}) {
  const limit = Math.max(0, Math.min(80, Number(options.excerptChars) || 0));
  if (!limit || !bytes?.length) return null;
  const type = String(contentType ?? '').toLowerCase();
  if (type && !/^(?:text\/|application\/(?:json|x-www-form-urlencoded|xml)|)/i.test(type)) return null;
  const slice = bytes.subarray(0, Math.min(bytes.length, 4096));
  if (slice.includes(0) || NON_PRINTABLE.test(slice.toString('latin1'))) return null;
  const text = slice.toString('utf8').replace(NON_PRINTABLE, ' ').replace(/\s+/g, ' ').trim();
  if (!text || CREDENTIAL_FIELD.test(text)) return null;
  if (/(?:[A-Za-z0-9+/]{40,}={0,2}|\b[0-9a-f]{32,}\b)/i.test(text)) return null;
  return text.length > limit ? `${text.slice(0, limit - 1)}…` : text;
}

/**
 * Locate the first readable HTTP/1.request line in a byte stream. The request
 * need not start at byte zero: a stream may carry opaque protocol bytes (for
 * example a TLS ClientHello on a misconfigured proxy port) before the readable
 * request. The parser only trusts tokens that pass its normal request-line
 * grammar; this scan merely finds the candidate offset.
 */
export function findHttpRequestStart(text) {
  const match = /[!#$%&'*+\-.^_`|~0-9A-Za-z]+ \S+ HTTP\/1\.[01]\r\n/.exec(text.slice(0, 65_536));
  return match ? match.index : -1;
}

function parseHttp11All(bytes, meta, options = {}) {
  const text = bytes.toString('latin1');
  const observations = [];
  // A stream may carry opaque protocol bytes before a request (for example a
  // TLS ClientHello on a misconfigured proxy port); locate the first request
  // line rather than silently discarding the readable HTTP evidence.
  const located = findHttpRequestStart(text);
  let cursor = located < 0 ? 0 : located;
  let requestIndex = 0;
  let partial = null;
  while (cursor < text.length && requestIndex < 1024) {
    while (text.startsWith('\r\n', cursor)) cursor += 2;
    if (cursor >= text.length) break;
    const firstBreak = text.indexOf('\r\n', cursor);
    if (firstBreak < 0) {
      if (/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+ \S+ HTTP\//.test(text.slice(cursor))) partial = 'incomplete HTTP request line';
      break;
    }
    if (firstBreak - cursor > 8192) { partial = 'HTTP request line exceeds limit'; break; }
    const requestLine = text.slice(cursor, firstBreak);
    const match = /^([^\s]+) (\S+) HTTP\/(1\.[01])$/.exec(requestLine);
    if (!match || !METHODS.test(match[1])) {
      if (/^[A-Z]+ \S+ HTTP\//.test(requestLine)) partial = 'malformed HTTP request line';
      break;
    }
    const headerEnd = text.startsWith('\r\n', firstBreak + 2)
      ? firstBreak + 2
      : text.indexOf('\r\n\r\n', firstBreak + 2);
    const headerNames = [];
    let hasBasicAuthorization = false;
    if (headerEnd < 0 || headerEnd - firstBreak > MAX_HEADER_BYTES) {
      observations.push({
        id: observationId(meta, requestIndex), version: HttpVersion.HTTP11, ...base(meta),
        hostValue: null, method: match[1], path: match[2], evidenceType: HttpEvidenceType.HTTP11,
        headerNames, hasBasicAuthorization,
        evidence: metaEvidence(meta), parseStatus: { kind: 'Partial', reason: 'incomplete HTTP headers' }
      });
      break;
    }
    const headerBlock = text.slice(firstBreak + 2, headerEnd);
    let host = null;
    let contentLength = 0;
    let chunked = false;
    let contentType = null;
    for (const line of headerBlock.split('\r\n')) {
      const colon = line.indexOf(':');
      if (colon <= 0) continue;
      const name = line.slice(0, colon).trim().toLowerCase();
      const value = line.slice(colon + 1).trim();
      // Only names and the presence of Basic auth are retained: never copy
      // credential values into exports.
      if (headerNames.length < 200) headerNames.push(name);
      if (name === 'authorization' && /^basic\s/iu.test(value)) hasBasicAuthorization = true;
      if (name === 'host' && !host) host = value;
      else if (name === 'content-type' && !contentType) contentType = value.split(';')[0].trim();
      else if (name === 'content-length' && /^\d+$/.test(value)) contentLength = Number(value);
      else if (name === 'transfer-encoding' && /chunked/i.test(value)) chunked = true;
    }
    if (!host && /^https?:\/\//i.test(match[2])) {
      try { host = new URL(match[2]).host; } catch { host = null; }
    }
    const bodyStart = headerEnd + 4;
    const bodyLength = contentLength > 0 ? contentLength : (chunked ? 4096 : 0);
    const bodyBytes = bodyLength > 0 ? bytes.subarray(bodyStart, Math.min(bytes.length, bodyStart + Math.min(bodyLength, 4096))) : null;
    observations.push({
      id: observationId(meta, requestIndex), version: HttpVersion.HTTP11, ...base(meta),
      hostValue: host || null, method: match[1], path: match[2], evidenceType: HttpEvidenceType.HTTP11,
      headerNames, hasBasicAuthorization,
      contentType: contentType || null,
      bodyBytes: contentLength > 0 ? contentLength : (chunked ? null : 0),
      bodyExcerpt: bodyExcerpt(bodyBytes, contentType, options),
      evidence: metaEvidence(meta),
      parseStatus: host ? { kind: 'Complete' } : { kind: 'Partial', reason: 'missing Host header' }
    });
    requestIndex++;
    cursor = headerEnd + 4;
    if (contentLength > 0) cursor += contentLength;
    else if (chunked) break; // chunk framing is not needed to recover host evidence
  }
  if (!observations.length && partial) {
    observations.push({
      id: observationId(meta, 0), version: HttpVersion.HTTP11, ...base(meta),
      hostValue: null, method: null, path: null, evidenceType: HttpEvidenceType.HTTP11,
      evidence: metaEvidence(meta), parseStatus: { kind: 'Partial', reason: partial }
    });
  }
  return observations;
}

/** Parse HTTP/1.1 status lines from a server-to-client stream. */
export function extractHttpResponses(bytes, meta = {}) {
  const text = bytes.toString('latin1');
  const observations = [];
  const statusLine = /HTTP\/1\.[01]\s+(\d{3})(?:\s+([^\r\n]*))?/g;
  let match;
  let index = 0;
  while ((match = statusLine.exec(text)) && index < 1024) {
    const statusCode = Number(match[1]);
    const reason = String(match[2] ?? '').trim();
    const headerEnd = text.indexOf('\r\n\r\n', statusLine.lastIndex);
    let contentLength = 0;
    let chunked = false;
    let contentType = null;
    if (headerEnd >= 0) {
      const headerBlock = text.slice(statusLine.lastIndex, headerEnd);
      for (const line of headerBlock.split('\r\n')) {
        const colon = line.indexOf(':');
        if (colon <= 0) continue;
        const name = line.slice(0, colon).trim().toLowerCase();
        const value = line.slice(colon + 1).trim();
        if (name === 'content-length' && /^\d+$/.test(value)) contentLength = Number(value);
        else if (name === 'content-type' && !contentType) contentType = value.split(';')[0].trim();
        else if (name === 'transfer-encoding' && /chunked/i.test(value)) chunked = true;
      }
      // Advance past these headers so body bytes are not mistaken for a status line.
      statusLine.lastIndex = headerEnd + 4 + (chunked ? 0 : contentLength);
    }
    observations.push({
      id: `http-response-${meta.packetNumber ?? 0}${meta.connectionInstance ? `-${meta.connectionInstance}` : ''}-${index++}`,
      ...base(meta),
      statusCode,
      reason,
      contentType: contentType || null,
      contentLength: contentLength > 0 ? contentLength : null,
      method: null, path: null, hostValue: null,
      evidenceType: HttpEvidenceType.HTTP11_STATUS,
      evidence: metaEvidence(meta),
      parseStatus: { kind: 'Complete' }
    });
  }
  return observations;
}

function parseH2All(bytes, meta, options = {}) {
  const hasPreface = bytes.length >= H2_PREFACE.length && bytes.subarray(0, H2_PREFACE.length).equals(H2_PREFACE);
  if (!hasPreface && !options.assumeH2) return null;
  const decoder = new HpackDecoder();
  const blocks = new Map();
  const dataByStream = new Map();
  const observations = [];
  let offset = hasPreface ? H2_PREFACE.length : 0;
  let partialReason = null;
  for (let frameCount = 0; frameCount < 4096 && offset + 9 <= bytes.length; frameCount++) {
    const length = bytes.readUIntBE(offset, 3);
    const type = bytes[offset + 3], flags = bytes[offset + 4];
    const streamId = bytes.readUInt32BE(offset + 5) & 0x7fffffff;
    offset += 9;
    if (length > LIMITS.MAX_TLS_RECORD) { partialReason = 'oversized HTTP/2 frame'; break; }
    if (offset + length > bytes.length) { partialReason = 'truncated HTTP/2 frame'; break; }
    const frame = bytes.subarray(offset, offset + length);
    offset += length;
    if (type === 0) {
      if (streamId && dataByStream.size < 256) {
        const prior = dataByStream.get(streamId) ?? [];
        if (prior.length < 4096) prior.push(frame.subarray(0, Math.min(frame.length, 4096 - prior.length)));
        dataByStream.set(streamId, prior);
      }
      continue;
    }
    if (type !== 1 && type !== 9) continue;
    let data = frame;
    if (type === 1) {
      let p = 0;
      if (flags & 0x08) p += 1 + (frame[0] ?? 0);
      if (flags & 0x20) p += 5;
      if (p > frame.length) { partialReason = 'truncated HTTP/2 HEADERS payload'; break; }
      data = frame.subarray(p);
    }
    const prior = blocks.get(streamId) ?? Buffer.alloc(0);
    const block = Buffer.concat([prior, data]);
    if (!(flags & 0x04)) { blocks.set(streamId, block); continue; }
    blocks.delete(streamId);
    try {
      const headers = decoder.decode(block);
      const authority = headers.find(header => header.name === ':authority')?.value ?? null;
      const method = headers.find(header => header.name === ':method')?.value ?? null;
      const path = headers.find(header => header.name === ':path')?.value ?? null;
      const hostHeader = headers.find(header => header.name === 'host')?.value ?? null;
      const hostValue = authority || hostHeader;
      const contentType = headers.find(header => header.name === 'content-type')?.value?.split(';')[0].trim() ?? null;
      const contentLengthValue = headers.find(header => header.name === 'content-length')?.value;
      const bodyBytes = /^\d+$/.test(String(contentLengthValue ?? '')) ? Number(contentLengthValue) : null;
      if (hostValue || method) {
        observations.push({
          id: observationId(meta, observations.length), version: HttpVersion.HTTP2, ...base(meta),
          hostValue, method, path, headers,
          contentType: contentType || null,
          bodyBytes,
          bodyExcerpt: null,
          _streamId: streamId,
          evidenceType: HttpEvidenceType.HTTP2, evidence: metaEvidence(meta),
          parseStatus: hostValue ? { kind: 'Complete' } : { kind: 'Partial', reason: 'missing :authority pseudo-header' }
        });
      }
    } catch (error) {
      observations.push({
        id: observationId(meta, observations.length), version: HttpVersion.HTTP2, ...base(meta),
        hostValue: null, method: null, path: null, evidenceType: HttpEvidenceType.HTTP2,
        evidence: metaEvidence(meta), parseStatus: { kind: 'Partial', reason: `HPACK decode failed: ${error.message}` }
      });
    }
  }
  if (!observations.length) {
    if (blocks.size) partialReason = partialReason ?? 'incomplete HTTP/2 HEADERS block';
    observations.push({
      id: observationId(meta, 0), version: HttpVersion.HTTP2, ...base(meta),
      hostValue: null, method: null, path: null, evidenceType: HttpEvidenceType.HTTP2,
      evidence: metaEvidence(meta), parseStatus: { kind: 'Partial', reason: partialReason ?? 'no HTTP/2 request headers found' }
    });
  } else if (partialReason) {
    observations[observations.length - 1].parseStatus = { kind: 'Partial', reason: partialReason };
  }
  for (const observation of observations) {
    const streamId = observation._streamId;
    delete observation._streamId;
    if (!streamId || observation.bodyExcerpt) continue;
    const chunks = dataByStream.get(streamId);
    if (!chunks?.length) continue;
    observation.bodyExcerpt = bodyExcerpt(Buffer.concat(chunks), observation.contentType, options);
  }
  return observations;
}

/** All HTTP requests visible in a reassembled stream. */
export function extractHttpAll(bytes, meta = {}, options = {}) {
  try {
    if (!Buffer.isBuffer(bytes)) bytes = Buffer.from(bytes ?? []);
    const h2 = parseH2All(bytes, meta, options);
    if (h2) return h2;
    const http1 = parseHttp11All(bytes, meta, options);
    if (http1.length) return http1;
    if (options.tls) return [http2OverTlsPartial(meta, options.reason)];
    return [];
  } catch (error) {
    return [{ error: parseError('HTTP', 0, error.message, 'Malformed') }];
  }
}

export function extractHttp(bytes, meta = {}, options = {}) {
  const all = extractHttpAll(bytes, meta, options);
  const first = all.find(item => !item.error);
  if (first) return first;
  const failure = all.find(item => item.error);
  return failure ?? null;
}

export function http2OverTlsPartial(meta, reason = 'HTTP/2 over TLS, :authority not available without key log') {
  return {
    id: observationId(meta, 0), version: HttpVersion.HTTP2, ...base(meta),
    hostValue: null, method: null, path: null, evidenceType: HttpEvidenceType.HTTP2,
    evidence: metaEvidence(meta), parseStatus: { kind: 'Partial', reason }
  };
}

export function http3Partial(meta, reason = 'unavailable: requires key log') {
  return {
    id: `http3-${meta.packetNumber ?? 0}${meta.connectionInstance ? `-${meta.connectionInstance}` : ''}`,
    version: HttpVersion.HTTP3, ...base(meta),
    hostValue: null, method: null, path: null, evidenceType: HttpEvidenceType.HTTP3,
    evidence: metaEvidence(meta), parseStatus: { kind: 'Partial', reason }
  };
}
