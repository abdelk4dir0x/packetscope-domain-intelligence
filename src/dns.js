import { DnsSourceType, LIMITS, budgetExceeded, parseError } from './models.js';
import { normalizeDomain } from './normalize.js';
import { formatIPv4, formatIPv6, parseIPv4, parseIPv6 } from './ip.js';

const RR_TYPES = Object.freeze({
  1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA',
  33: 'SRV', 35: 'NAPTR', 43: 'DS', 46: 'RRSIG', 47: 'NSEC', 48: 'DNSKEY', 64: 'SVCB', 65: 'HTTPS',
  10: 'NULL', 13: 'HINFO', 17: 'RP', 18: 'AFSDB', 25: 'KEY', 52: 'TLSA', 99: 'SPF', 257: 'CAA'
});
const RESPONSE_CODES = ['NOERROR', 'FORMERR', 'SERVFAIL', 'NXDOMAIN', 'NOTIMP', 'REFUSED'];
const typeName = code => RR_TYPES[code] ?? `TYPE${code}`;

function domainString(raw) {
  const normalized = normalizeDomain(raw);
  if (normalized.error) return { canonical: null, original: raw, unicodeForm: null };
  return normalized.value;
}

class DnsFailure extends Error {
  constructor(code, reason, offset = 0) { super(reason); this.code = code; this.offset = offset; }
}

function readName(bytes, offset, state) {
  const labels = [];
  // Pointer-visit tracking is per name decode: two sibling records may both
  // legitimately point at the same question name.
  const visited = new Set();
  let position = offset, jumped = false, next = offset, hops = 0, totalLength = 0;
  while (true) {
    if (position >= bytes.length) throw new DnsFailure('Truncated', 'truncated domain name', position);
    const length = bytes[position];
    if (length === 0) {
      if (!jumped) next = position + 1;
      return { name: labels.join('.'), next };
    }
    if ((length & 0xc0) === 0xc0) {
      if (position + 1 >= bytes.length) throw new DnsFailure('Truncated', 'truncated compression pointer', position);
      const destination = ((length & 0x3f) << 8) | bytes[position + 1];
      if (destination >= bytes.length) throw new DnsFailure('Malformed', 'compression pointer outside message', position);
      if (visited.has(destination)) throw new DnsFailure('CompressionLoop', 'compression pointer loop', position);
      visited.add(destination);
      if (!jumped) next = position + 2;
      position = destination;
      jumped = true;
      if (++hops > LIMITS.MAX_DNS_POINTER_HOPS) throw new DnsFailure('CompressionLoop', 'compression pointer loop', position);
      continue;
    }
    if (length > 63) throw new DnsFailure('Malformed', 'invalid label length', position);
    if (position + 1 + length > bytes.length) throw new DnsFailure('Truncated', 'truncated label', position);
    if (++state.steps > state.maxSteps) throw new DnsFailure('BudgetExceeded', 'DNS parsing step budget exceeded', position);
    labels.push(bytes.subarray(position + 1, position + 1 + length).toString('utf8'));
    totalLength += length + 1;
    if (totalLength > LIMITS.MAX_DOMAIN_LENGTH) throw new DnsFailure('Malformed', 'domain name exceeds 253 characters', position);
    position += 1 + length;
    if (!jumped) next = position;
  }
}

function readRR(bytes, offset, state) {
  ++state.rrCount;
  const owner = readName(bytes, offset, state);
  if (owner.next + 10 > bytes.length) throw new DnsFailure('Truncated', 'truncated resource record', owner.next);
  const type = bytes.readUInt16BE(owner.next);
  const klass = bytes.readUInt16BE(owner.next + 2);
  const ttl = bytes.readUInt32BE(owner.next + 4);
  const length = bytes.readUInt16BE(owner.next + 8);
  const start = owner.next + 10;
  if (start + length > bytes.length) throw new DnsFailure('Truncated', 'truncated resource record data', start);
  const dataEnd = start + length;
  let value;
  if (type === 1 && length === 4) value = formatIPv4(bytes.readUInt32BE(start));
  else if (type === 28 && length === 16) value = formatIPv6(Array.from({ length: 8 }, (_, i) => bytes.readUInt16BE(start + i * 2)));
  else if ([2, 5, 12].includes(type)) value = readName(bytes, start, state).name;
  else if (type === 15 && length >= 3) value = `${bytes.readUInt16BE(start)} ${readName(bytes, start + 2, state).name}`;
  else if (type === 16 || type === 99) {
    const strings = [];
    let p = start;
    while (p < dataEnd) {
      const l = bytes[p++];
      if (p + l > dataEnd) throw new DnsFailure('Truncated', 'truncated TXT string', p);
      strings.push(bytes.subarray(p, p + l).toString('utf8'));
      p += l;
    }
    value = strings.join('');
  } else if (type === 33 && length >= 7) {
    value = `${bytes.readUInt16BE(start)} ${bytes.readUInt16BE(start + 2)} ${bytes.readUInt16BE(start + 4)} ${readName(bytes, start + 6, state).name}`;
  } else value = bytes.subarray(start, dataEnd).toString('hex');
  return {
    name: domainString(owner.name),
    rrType: typeName(type), rrTypeCode: type, class: klass, ttl,
    rdata: value, section: state.section,
    rdataOffset: start, rdataLength: length
  };
}

function reverseNameToIp(name) {
  const lower = String(name ?? '').toLowerCase();
  if (lower.endsWith('.in-addr.arpa')) {
    const parts = lower.slice(0, -'.in-addr.arpa'.length).split('.').reverse();
    if (parts.length === 4) {
      const value = parseIPv4(parts.join('.'));
      return value === null ? null : formatIPv4(value);
    }
  }
  if (lower.endsWith('.ip6.arpa')) {
    const nibbles = lower.slice(0, -'.ip6.arpa'.length).split('.').reverse();
    if (nibbles.length === 32 && nibbles.every(n => /^[0-9a-f]$/.test(n))) {
      const groups = [];
      for (let i = 0; i < 32; i += 4) groups.push(parseInt(nibbles.slice(i, i + 4).join(''), 16));
      return formatIPv6(groups);
    }
  }
  return null;
}

export class DnsExtractor {
  constructor(config = {}) {
    this.config = {
      maxParsingSteps: config.maxParsingSteps ?? 100_000,
      maxDnsObservationsPerSession: config.maxDnsObservationsPerSession ?? 100_000,
      maxStackDepth: config.maxStackDepth ?? 128
    };
    this.pending = new Map();
    this.observations = [];
    this.errors = [];
    this.streamBuffers = new Map();
  }

  parse(bytes, meta = {}) {
    try {
      if (!Buffer.isBuffer(bytes)) bytes = Buffer.from(bytes ?? []);
      if (bytes.length > LIMITS.MAX_DNS_MESSAGE) throw new DnsFailure('OversizedField', 'DNS message exceeds 65535 bytes', 0);
      if (bytes.length < 12) throw new DnsFailure('Truncated', 'truncated DNS header', 0);
      if (this.observations.length >= this.config.maxDnsObservationsPerSession) {
        this.errors.push(budgetExceeded('DNS', this.observations.length, this.config.maxDnsObservationsPerSession));
        return null;
      }
      const transactionId = bytes.readUInt16BE(0);
      const flags = bytes.readUInt16BE(2);
      const counts = { questions: bytes.readUInt16BE(4), answers: bytes.readUInt16BE(6), authority: bytes.readUInt16BE(8), additional: bytes.readUInt16BE(10) };
      if (Object.values(counts).reduce((a, b) => a + b, 0) > 4096) throw new DnsFailure('BudgetExceeded', 'DNS record count budget exceeded', 4);
      const isResponse = Boolean(flags & 0x8000);
      const rcodeValue = flags & 0x0f;
      const responseCode = RESPONSE_CODES[rcodeValue] ?? `RCODE${rcodeValue}`;
      const state = { steps: 0, maxSteps: this.config.maxParsingSteps, rrCount: 0, section: 'question' };
      let offset = 12;
      const questions = [];
      for (let i = 0; i < counts.questions; i++) {
        const parsed = readName(bytes, offset, state);
        if (parsed.next + 4 > bytes.length) throw new DnsFailure('Truncated', 'truncated question', parsed.next);
        questions.push({ name: domainString(parsed.name), qtype: bytes.readUInt16BE(parsed.next), qclass: bytes.readUInt16BE(parsed.next + 2) });
        offset = parsed.next + 4;
      }
      const answerRecords = [], authorityRecords = [], additionalRecords = [];
      const readRecords = (count, target, section) => {
        state.section = section;
        for (let i = 0; i < count; i++) {
          const start = offset;
          const parsed = readRR(bytes, offset, state);
          // Find the true end of the record including the owner name encoding.
          let p = start;
          while (p < bytes.length) {
            const l = bytes[p];
            if (l === 0) { p++; break; }
            if ((l & 0xc0) === 0xc0) { p += 2; break; }
            p += 1 + l;
          }
          const length = bytes.readUInt16BE(p + 8);
          offset = p + 10 + length;
          target.push(parsed);
        }
      };
      readRecords(counts.answers, answerRecords, 'answer');
      readRecords(counts.authority, authorityRecords, 'authority');
      readRecords(counts.additional, additionalRecords, 'additional');

      const sourceType = [5353].includes(meta.srcPort) || [5353].includes(meta.dstPort) ? DnsSourceType.MDNS
        : [5355].includes(meta.srcPort) || [5355].includes(meta.dstPort) ? DnsSourceType.LLMNR : DnsSourceType.DNS;
      const question = questions[0] ?? { name: domainString(answerRecords[0]?.name?.original ?? ''), qtype: answerRecords[0]?.rrTypeCode ?? 1 };
      const qname = question.name;
      const key = `${transactionId}|${qname.canonical ?? qname.original}|${question.qtype}`;
      const queryKey = `${meta.srcIp}|${meta.dstIp}|${key}`;
      const responseKey = `${meta.dstIp}|${meta.srcIp}|${key}`;
      if (!isResponse) {
        const observation = {
          id: `dns-${this.observations.length + 1}`,
          sourceType, clientIp: meta.srcIp, serverIp: meta.dstIp,
          transactionId, queryName: qname, queryType: question.qtype,
          questions, responseCode: null,
          queryTimestamp: meta.timestamp ?? null, responseTimestamp: null,
          answerRecords: [], cnameChain: [], authorityRecords: [], additionalRecords: [],
          flags: { unanswered: true, unsolicited: false },
          rawWireBytes: Buffer.from(bytes), rawQueryBytes: Buffer.from(bytes), rawResponseBytes: null,
          queryEvidence: meta.evidence ?? null, responseEvidence: null
        };
        this.observations.push(observation);
        this.pending.set(queryKey, observation);
        return observation;
      }
      const existing = this.pending.get(responseKey);
      const observation = existing ?? {
        id: `dns-${this.observations.length + 1}`,
        sourceType, clientIp: meta.dstIp, serverIp: meta.srcIp,
        transactionId, queryName: qname, queryType: question.qtype,
        questions, responseCode: null,
        queryTimestamp: null, responseTimestamp: null,
        answerRecords: [], cnameChain: [], authorityRecords: [], additionalRecords: [],
        flags: { unanswered: false, unsolicited: true },
        rawWireBytes: null, rawQueryBytes: null, rawResponseBytes: null,
        queryEvidence: null, responseEvidence: null
      };
      observation.responseCode = responseCode;
      observation.responseTimestamp = meta.timestamp ?? null;
      observation.answerRecords = answerRecords;
      observation.authorityRecords = authorityRecords;
      observation.additionalRecords = additionalRecords;
      observation.cnameChain = answerRecords.filter(rr => rr.rrType === 'CNAME');
      observation.rawResponseBytes = Buffer.from(bytes);
      observation.rawWireBytes = Buffer.from(bytes);
      observation.responseEvidence = meta.evidence ?? null;
      if (existing) {
        existing.flags.unanswered = false;
        existing.flags.unsolicited = false;
        this.pending.delete(responseKey);
      } else {
        this.observations.push(observation);
      }
      return observation;
    } catch (error) {
      const code = error instanceof DnsFailure ? error.code : 'Malformed';
      const reason = error.message ?? String(error);
      this.errors.push(parseError('DNS', (meta.byteOffset ?? 0) + (error.offset ?? 0), reason, code));
      return null;
    }
  }

  /** Parse the two-byte length-prefixed DNS stream framing used over TCP. */
  parseStream(bytes, meta = {}) {
    const outputs = [];
    const key = `${meta.srcIp}|${meta.srcPort}|${meta.dstIp}|${meta.dstPort}|${meta.connectionInstance ?? 0}`;
    let buffer = this.streamBuffers.get(key) ?? Buffer.alloc(0);
    buffer = Buffer.concat([buffer, Buffer.from(bytes ?? [])]);
    let offset = 0;
    while (offset + 2 <= buffer.length) {
      const length = buffer.readUInt16BE(offset);
      if (length === 0) { offset += 2; continue; }
      if (offset + 2 + length > buffer.length) break;
      outputs.push(this.parse(buffer.subarray(offset + 2, offset + 2 + length), { ...meta, byteOffset: (meta.byteOffset ?? 0) + offset }));
      offset += 2 + length;
    }
    this.streamBuffers.set(key, buffer.subarray(offset));
    if (this.streamBuffers.get(key).length > 2) {
      this.errors.push(parseError('DNS', (meta.byteOffset ?? 0) + offset, 'truncated TCP DNS message', 'Truncated'));
    }
    return outputs;
  }

  finalize() {
    for (const observation of this.pending.values()) observation.flags.unanswered = true;
    this.pending.clear();
    return this.observations;
  }

  /** IP-to-domain mappings carried by A/AAAA records; effective TTL includes the CNAME chain. */
  mappings(observation) {
    if (!observation?.queryName?.canonical) return [];
    const byOwner = new Map();
    for (const rr of observation.answerRecords ?? []) {
      if (rr.rrType === 'CNAME' && rr.name?.canonical && rr.rdata) {
        const target = domainString(rr.rdata);
        if (target.canonical) byOwner.set(rr.name.canonical, { target, ttl: rr.ttl });
      }
    }
    const results = new Map();
    for (const rr of observation.answerRecords ?? []) {
      if (rr.rrType !== 'A' && rr.rrType !== 'AAAA') continue;
      if (!rr.name?.canonical) continue;
      const chainTtls = [];
      let current = observation.queryName.canonical;
      let connected = false;
      const seen = new Set();
      for (let depth = 0; depth < 16; depth++) {
        if (seen.has(current)) break;
        seen.add(current);
        if (current === rr.name.canonical) { connected = true; break; }
        const link = byOwner.get(current);
        if (!link) break;
        chainTtls.push(link.ttl);
        current = link.target.canonical;
      }
      if (!connected) continue;
      const ttl = Math.min(rr.ttl, ...(chainTtls.length ? chainTtls : [rr.ttl]));
      const evidenceSourceType = rr.rrType === 'A' ? 'DNS_A' : 'DNS_AAAA';
      const key = `${rr.rdata}|${evidenceSourceType}`;
      const windowStart = observation.responseTimestamp ?? null;
      const windowEnd = windowStart === null ? null : windowStart + ttl * 1e6;
      const prior = results.get(key);
      if (prior) { prior.ttl = Math.min(prior.ttl, ttl); prior.observationWindowEnd = prior.observationWindowStart === null ? null : prior.observationWindowStart + prior.ttl * 1e6; continue; }
      results.set(key, {
        domain: observation.queryName,
        ipAddress: rr.rdata,
        evidenceSourceType,
        ttl,
        effectiveTtl: ttl,
        observationWindowStart: windowStart,
        observationWindowEnd: windowEnd,
        observationsUsed: [observation.id],
        evidenceRefs: [observation.responseEvidence].filter(Boolean)
      });
    }
    return [...results.values()];
  }

  /** PTR associations observed in the capture. Never promoted to high confidence by correlation. */
  ptrMappings(observation) {
    const results = [];
    const ip = reverseNameToIp(observation?.queryName?.canonical ?? '');
    if (!ip) return results;
    for (const rr of observation?.answerRecords ?? []) {
      if (rr.rrType !== 'PTR' || !rr.rdata) continue;
      const domain = domainString(rr.rdata);
      if (!domain.canonical) continue;
      results.push({
        domain, ipAddress: ip, evidenceSourceType: 'PTR', ttl: rr.ttl, effectiveTtl: rr.ttl,
        observationWindowStart: observation.responseTimestamp ?? null,
        observationWindowEnd: observation.responseTimestamp == null ? null : observation.responseTimestamp + rr.ttl * 1e6,
        observationsUsed: [observation.id],
        evidenceRefs: [observation.responseEvidence].filter(Boolean)
      });
    }
    return results;
  }
}

export { typeName, reverseNameToIp, domainString as normalizeDnsName };
