/**
 * Incremental SHA-256 file artifact metadata. The payload is streamed into a
 * hash and discarded; only filenames, sizes, hashes and evidence references
 * are retained. Truncated or capped streams never receive a hash.
 */
import { createHash } from 'node:crypto';
import { sanitize } from './normalize.js';

export const FILE_HASH_LIMITS = Object.freeze({
  maxFileHashBytes: 64 * 1024 * 1024,
  maxFileHashStreams: 512
});

export class FileHasher {
  constructor(config = {}) {
    this.maxBytes = Number(config.maxFileHashBytes) || FILE_HASH_LIMITS.maxFileHashBytes;
    this.maxStreams = Number(config.maxFileHashStreams) || FILE_HASH_LIMITS.maxFileHashStreams;
    this.streams = new Map();
  }

  add(key, bytes, meta = {}, values = {}) {
    if (!key || !bytes?.length) return null;
    let state = this.streams.get(key);
    if (!state) {
      if (this.streams.size >= this.maxStreams) return null;
      state = {
        hash: createHash('sha256'), bytes: 0, capped: false,
        meta: { ...meta }, values: { ...values }, evidence: []
      };
      this.streams.set(key, state);
    }
    for (const ref of (meta.evidence ?? []).flat(4)) {
      if (ref && Number.isInteger(ref.packetNumber) && state.evidence.length < 16) state.evidence.push(ref);
    }
    const remaining = this.maxBytes - state.bytes;
    if (remaining <= 0) { state.capped = true; return null; }
    const slice = bytes.subarray(0, Math.min(bytes.length, remaining));
    state.hash.update(slice);
    state.bytes += slice.length;
    if (bytes.length > slice.length) state.capped = true;
    return state;
  }

  finalize() {
    const artifacts = [];
    for (const [key, state] of [...this.streams.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
      const complete = Boolean(state.values.complete) && !state.capped;
      const expected = Number(state.values.expectedSize) || null;
      const sizeMatches = expected == null || expected === state.bytes;
      artifacts.push({
        id: `file-${artifacts.length + 1}`,
        streamKey: key,
        flowId: state.meta.flowId ?? null,
        sourceIp: state.meta.internalHost ?? state.meta.srcIp ?? null,
        dstIp: state.meta.dstIp ?? null,
        srcPort: state.meta.srcPort ?? null,
        dstPort: state.meta.dstPort ?? null,
        direction: state.values.direction ?? 'received',
        source: state.values.source ?? 'unknown',
        fileName: state.values.fileName ? sanitize(state.values.fileName, 255) : null,
        contentType: state.values.contentType ? sanitize(state.values.contentType, 128) : null,
        sizeBytes: state.bytes,
        expectedSize: expected,
        sha256: complete && sizeMatches ? state.hash.digest('hex') : null,
        hashStatus: complete && sizeMatches ? 'Complete' : (state.capped ? 'Truncated' : 'Incomplete'),
        firstSeen: state.meta.timestamp ?? null,
        evidenceRefs: state.evidence
      });
    }
    return artifacts;
  }
}
