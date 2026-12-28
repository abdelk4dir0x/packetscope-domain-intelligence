import { OverlapPolicy } from './models.js';

const overlap = (aStart, aLength, bStart, bLength) => {
  const start = Math.max(aStart, bStart);
  const end = Math.min(aStart + aLength, bStart + bLength);
  return end > start ? { start, end } : null;
};

function sequenceDelta(a, b) {
  return (((a >>> 0) - (b >>> 0) + 0x80000000) >>> 0) - 0x80000000;
}

export class FragmentReassembler {
  constructor(config = {}) {
    this.config = {
      timeoutUs: (config.streamTimeoutMs ?? 60_000) * 1000,
      maxFragmentBuffer: config.maxFragmentBuffer ?? 1_048_576
    };
    this.entries = new Map();
    this.events = [];
  }

  add(ip, timestamp = 0, packetNumber = 0) {
    if (!ip.mf && !ip.fragmentOffset) return { payload: ip.payload, complete: true };
    const key = `${ip.version}|${ip.src}|${ip.dst}|${ip.protocol}|${ip.id}`;
    let entry = this.entries.get(key);
    if (!entry) {
      entry = { parts: [], final: null, last: timestamp, bytes: 0, arrival: 0 };
      this.entries.set(key, entry);
    }
    entry.last = timestamp;
    let data = Buffer.from(ip.payload);
    if (ip.fragmentOffset + data.length > this.config.maxFragmentBuffer) {
      this.entries.delete(key);
      this.events.push({ type: 'Incomplete', reason: 'memory limit exceeded', fragmentKey: key });
      return null;
    }
    for (const prior of entry.parts) {
      const hit = overlap(prior.offset, prior.data.length, ip.fragmentOffset, data.length);
      if (!hit) continue;
      const oldBytes = prior.data.subarray(hit.start - prior.offset, hit.end - prior.offset);
      const newBytes = data.subarray(hit.start - ip.fragmentOffset, hit.end - ip.fragmentOffset);
      if (!oldBytes.equals(newBytes)) {
        this.events.push({ type: 'OverlapDetected', fragmentKey: key, seqRange: [hit.start, hit.end], policy: OverlapPolicy.FIRST });
      }
    }
    if (entry.bytes + data.length > this.config.maxFragmentBuffer) {
      this.entries.delete(key);
      this.events.push({ type: 'Incomplete', reason: 'memory limit exceeded', fragmentKey: key });
      return null;
    }
    if (!ip.mf) entry.final = ip.fragmentOffset + data.length;
    if (entry.final !== null && ip.fragmentOffset + data.length > entry.final) data = data.subarray(0, entry.final - ip.fragmentOffset);
    entry.parts.push({ offset: ip.fragmentOffset, data, order: entry.arrival++ });
    entry.bytes += data.length;
    if (entry.final === null) return null;

    const intervals = entry.parts
      .map(p => ({ start: p.offset, end: p.offset + p.data.length }))
      .sort((a, b) => a.start - b.start || a.end - b.end);
    let covered = 0;
    for (const interval of intervals) {
      if (interval.start > covered) break;
      covered = Math.max(covered, interval.end);
    }
    if (covered < entry.final) return null;

    const out = Buffer.alloc(entry.final);
    const filled = new Uint8Array(entry.final);
    for (const part of [...entry.parts].sort((a, b) => a.order - b.order)) {
      for (let i = 0; i < part.data.length; i++) {
        const at = part.offset + i;
        if (at >= out.length || filled[at]) continue;
        out[at] = part.data[i];
        filled[at] = 1;
      }
    }
    this.entries.delete(key);
    return { payload: out, complete: true };
  }

  expire(now) {
    for (const [key, entry] of this.entries) {
      if (now - entry.last > this.config.timeoutUs) {
        this.entries.delete(key);
        this.events.push({ type: 'Incomplete', reason: 'timeout', fragmentKey: key });
      }
    }
  }

  flush(reason = 'end of capture') {
    for (const key of [...this.entries.keys()]) {
      this.entries.delete(key);
      this.events.push({ type: 'Incomplete', reason, fragmentKey: key });
    }
    return this.events;
  }
}

export class TcpReassembler {
  constructor(config = {}) {
    this.config = {
      maxConcurrentStreams: config.maxConcurrentStreams ?? 4096,
      maxStreamBuffer: config.maxStreamBuffer ?? 1_048_576,
      timeoutUs: (config.streamTimeoutMs ?? 60_000) * 1000,
      overlapPolicy: config.overlapPolicy === OverlapPolicy.LAST ? OverlapPolicy.LAST : OverlapPolicy.FIRST,
      // Incremental assembly on every segment is quadratic for chatty streams.
      // The pipeline only needs assembled data at finalize time.
      lazyData: config.lazyData === true
    };
    this.streams = new Map();
    this.completed = [];
    this.instances = new Map();
    this.events = [];
  }

  base(s) { return `${s.srcIp}:${s.srcPort}>${s.dstIp}:${s.dstPort}`; }

  add(segment) {
    const base = this.base(segment);
    let state = this.instances.get(base);
    if (!state) { state = { instance: 0, closed: false, synSeen: false, lastSynSeq: null }; this.instances.set(base, state); }
    const syn = Boolean(segment.flags & 0x02);
    if (syn) {
      const sameRetransmission = state.synSeen && state.lastSynSeq === (segment.seq >>> 0);
      if (!sameRetransmission && state.closed) { state.instance++; state.closed = false; }
      else if (!sameRetransmission && state.synSeen) {
        const existing = this.streams.get(`${base}#${state.instance}`);
        if (existing && existing.segments.length) { state.instance++; state.closed = false; }
      }
      state.synSeen = true;
      state.lastSynSeq = segment.seq >>> 0;
    }
    const key = `${base}#${state.instance}`;
    let stream = this.streams.get(key);
    if (!stream) {
      if (this.streams.size >= this.config.maxConcurrentStreams) this.evict();
      if (this.streams.size >= this.config.maxConcurrentStreams) {
        return { key, data: Buffer.alloc(0), complete: false, reason: 'evicted: concurrent stream limit' };
      }
      stream = {
        key, base, instance: state.instance, segments: [], last: segment.timestamp ?? 0,
        firstTimestamp: segment.timestamp ?? 0, bytes: 0, closed: false, sawSyn: false,
        synSeq: null, evidence: [], packetCount: 0, truncated: false,
        meta: {
          srcIp: segment.srcIp, srcPort: segment.srcPort, dstIp: segment.dstIp, dstPort: segment.dstPort,
          connectionInstance: state.instance, timestamp: segment.timestamp ?? null,
          flowId: segment.flowId ?? null, internalHost: segment.internalHost ?? null
        }
      };
      this.streams.set(key, stream);
    }
    stream.last = segment.timestamp ?? stream.last;
    stream.packetCount++;
    if (segment.truncated) stream.truncated = true;
    if (!stream.evidence.some(e => e && e.packetNumber === segment.evidence?.packetNumber && e?.layerOffset === segment.evidence?.layerOffset)) {
      if (segment.evidence) stream.evidence.push(segment.evidence);
    }
    if (syn && !stream.sawSyn) { stream.sawSyn = true; stream.synSeq = segment.seq >>> 0; }
    if ((segment.flags & 0x05)) { stream.closed = true; state.closed = true; }

    const data = Buffer.from(segment.payload ?? []);
    const incremental = () => this.config.lazyData ? Buffer.alloc(0) : this.assemble(stream);
    if (!data.length) return { key, data: incremental(), complete: stream.closed, instance: stream.instance };
    const seq = segment.seq >>> 0;
    for (const prior of stream.segments) {
      const relative = sequenceDelta(seq, prior.seq);
      const hit = overlap(relative, data.length, 0, prior.data.length);
      if (!hit) continue;
      const oldBytes = prior.data.subarray(hit.start, hit.end);
      const newBytes = data.subarray(hit.start - relative, hit.end - relative);
      if (!oldBytes.equals(newBytes)) {
        this.events.push({
          type: 'OverlapDetected', streamId: key,
          seqRange: [(seq + hit.start) >>> 0, (seq + hit.end) >>> 0],
          policy: this.config.overlapPolicy,
          droppedBytes: hit.end - hit.start
        });
      }
    }
    if (stream.bytes + data.length > this.config.maxStreamBuffer) {
      this.streams.delete(key);
      const snapshot = this.snapshotStream(stream);
      this.events.push({ type: 'Incomplete', reason: 'memory limit exceeded', streamId: key });
      this.completed.push({ ...snapshot, complete: false, reason: 'memory limit exceeded' });
      return { key, data: snapshot.data, complete: false, reason: 'memory limit exceeded', instance: stream.instance };
    }
    stream.segments.push({ seq, data, packetNumber: segment.packetNumber ?? 0, arrival: stream.segments.length });
    stream.bytes += data.length;
    return { key, data: incremental(), complete: stream.closed, instance: stream.instance };
  }

  rangesOf(stream) {
    const reference = stream.segments[0]?.seq ?? 0;
    return stream.segments.map(segment => ({
      start: sequenceDelta(segment.seq, reference),
      length: segment.data.length,
      data: segment.data,
      arrival: segment.arrival
    }));
  }

  /** Sequence coverage spans the whole stream, not only its contiguous prefix. */
  coverage(stream) {
    if (!stream.segments.length) return { span: 0, contiguous: 0, hasGap: false };
    const ranges = this.rangesOf(stream);
    const minimum = Math.min(...ranges.map(range => range.start));
    const maximum = Math.max(...ranges.map(range => range.start + range.length));
    const span = maximum - minimum;
    if (span > this.config.maxStreamBuffer) return { span, contiguous: 0, hasGap: true };
    const filled = new Uint8Array(span);
    for (const range of ranges) {
      const start = range.start - minimum;
      for (let i = 0; i < range.length; i++) filled[start + i] = 1;
    }
    let contiguous = 0;
    while (contiguous < span && filled[contiguous]) contiguous++;
    let covered = 0;
    for (let index = 0; index < span; index++) if (filled[index]) covered++;
    return { span, contiguous, hasGap: covered < span };
  }

  assemble(stream) {
    if (!stream.segments.length) return Buffer.alloc(0);
    const ranges = this.rangesOf(stream);
    const minimum = Math.min(...ranges.map(range => range.start));
    const maximum = Math.max(...ranges.map(range => range.start + range.length));
    const span = maximum - minimum;
    if (span > this.config.maxStreamBuffer) return Buffer.alloc(0);
    const output = Buffer.alloc(span);
    const filled = new Uint8Array(span);
    const ordered = [...ranges].sort((a, b) => a.arrival - b.arrival);
    for (const range of ordered) {
      const start = range.start - minimum;
      for (let i = 0; i < range.length; i++) {
        if (this.config.overlapPolicy === OverlapPolicy.FIRST && filled[start + i]) continue;
        output[start + i] = range.data[i];
        filled[start + i] = 1;
      }
    }
    let contiguous = 0;
    while (contiguous < output.length && filled[contiguous]) contiguous++;
    return output.subarray(0, contiguous);
  }

  /**
   * A stream closed by FIN or RST is complete. Only a real sequence gap,
   * a truncated captured segment, or the absence of a close makes it
   * incomplete.
   */
  incompleteReason(stream, coverage = this.coverage(stream)) {
    if (stream.truncated) return 'truncated TCP segment';
    if (coverage.hasGap) return 'gap in TCP sequence space';
    if (!stream.closed) return 'no FIN or RST observed';
    return null;
  }

  snapshotStream(stream) {
    // Coverage and assembly are both linear in the stream size; compute
    // coverage once and reuse it instead of deriving it twice per snapshot.
    const coverage = this.coverage(stream);
    const reason = this.incompleteReason(stream, coverage);
    return {
      key: stream.key, base: stream.base, instance: stream.instance,
      data: this.assemble(stream), complete: reason === null, reason,
      hasGap: coverage.hasGap, truncated: Boolean(stream.truncated),
      meta: { ...stream.meta, evidence: stream.evidence, packetCount: stream.packetCount },
      evidence: stream.evidence, bytes: stream.bytes, firstTimestamp: stream.firstTimestamp, lastTimestamp: stream.last
    };
  }

  pendingStreams() { return [...this.streams.values()].map(s => this.snapshotStream(s)); }
  allStreams() { return [...this.completed, ...this.pendingStreams()]; }

  evict() {
    // A full sort on every eviction is significant when many concurrent flows
    // are open; a single ordered scan selects the same victim deterministically.
    let oldest = null;
    for (const stream of this.streams.values()) {
      if (!oldest || stream.last < oldest.last
        || (stream.last === oldest.last && stream.key.localeCompare(oldest.key) < 0)) {
        oldest = stream;
      }
    }
    if (!oldest) return;
    this.streams.delete(oldest.key);
    this.events.push({ type: 'Incomplete', reason: 'evicted: concurrent stream limit', streamId: oldest.key });
    this.completed.push({ ...this.snapshotStream(oldest), complete: false, reason: 'evicted: concurrent stream limit' });
  }

  expire(now) {
    // Deleting the current entry during Map iteration is safe and avoids
    // allocating a snapshot array on every expiry tick.
    for (const [key, stream] of this.streams) {
      // A stream that already saw FIN/RST must not be reported as a timeout,
      // even when later ACKs keep its timestamp inside the capture window.
      if (stream.closed) continue;
      if (now - stream.last > this.config.timeoutUs) {
        this.streams.delete(key);
        this.events.push({ type: 'Incomplete', reason: 'timeout', streamId: key });
        this.completed.push({ ...this.snapshotStream(stream), complete: false, reason: 'timeout' });
      }
    }
  }

  finalize() {
    for (const [key, stream] of this.streams) {
      const reason = this.incompleteReason(stream);
      if (!reason) continue;
      const eventReason = !stream.closed ? 'end of capture' : reason;
      this.events.push({ type: 'Incomplete', reason: eventReason, streamId: key });
    }
    return this.allStreams();
  }
}
