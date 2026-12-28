import { canonicalJson } from './models.js';

const evidenceKey = ref => `${ref.packetNumber}|${ref.byteOffset}|${ref.captureTimestamp}|${ref.layerOffset ?? 0}|${ref.layerLength ?? 0}`;

// Merging evidence refs one insert at a time is quadratic if the dedupe set is
// rebuilt from the target array on every call. Keep the set with the array and
// rebuild only when the array length no longer matches (for example after an
// external mutation), so the common incremental path stays O(incoming).
const mergedKeys = new WeakMap();

function mergeUnique(existing, incoming, keyFn) {
  let state = mergedKeys.get(existing);
  if (!state || state.length !== existing.length) {
    state = { length: existing.length, keys: new Set(existing.map(keyFn)) };
    mergedKeys.set(existing, state);
  }
  for (const item of incoming) {
    const key = keyFn(item);
    if (state.keys.has(key)) continue;
    existing.push(item);
    state.keys.add(key);
    state.length += 1;
  }
}

export class DomainDB {
  constructor(packetStore = [], config = {}) {
    this.packets = new Map(packetStore.map(packet => [packet.packetNumber, packet]));
    this.config = config;
    this.mappings = new Map();
    this.flowAttributions = [];
    this.assignments = [];
    this.dns = [];
    this.tls = [];
    this.http = [];
    this.httpResponses = [];
    this.quic = [];
    this.findings = [];
    this.notes = [];
    this.tags = [];
    this.errors = [];
    this.reassemblyEvents = [];
    this.protocolEvents = [];
    this.decryption = null;
    this.files = [];
    this.storyline = null;
    this.analysis = null;
    this.nameResolution = [];
    this.packetRows = [];
    this.flows = [];
    this.byIp = new Map();
    this.byDomain = new Map();
    this.noteSequence = 0;
    this.tagSequence = 0;
  }

  checkEvidence(refs = []) {
    for (const ref of refs.flat(4)) {
      if (!ref) continue;
      const packet = this.packets.get(ref.packetNumber);
      if (!packet) throw new Error(`invalid EvidenceReference: packet ${ref.packetNumber} does not exist`);
      if (packet.byteOffset !== ref.byteOffset) throw new Error(`invalid EvidenceReference: byte offset mismatch for packet ${ref.packetNumber}`);
      if ((packet.captureTimestamp ?? null) !== (ref.captureTimestamp ?? null)) throw new Error(`invalid EvidenceReference: timestamp mismatch for packet ${ref.packetNumber}`);
    }
  }

  insertMapping(record) {
    if (!record?.domain?.canonical) throw new Error('mapping requires a canonical domain');
    if (!record.ipAddress) throw new Error('mapping requires an IP address');
    if (this.mappings.size >= (this.config.maxDomainRecordsPerSession ?? 100_000)) throw new Error('maxDomainRecordsPerSession exceeded');
    const refs = (record.evidenceRefs ?? []).flat(4).filter(Boolean);
    this.checkEvidence(refs);
    const key = `${record.domain.canonical}|${record.ipAddress}|${record.evidenceSourceType}`;
    const old = this.mappings.get(key);
    if (old) {
      old.firstSeen = Math.min(old.firstSeen ?? record.firstSeen ?? 0, record.firstSeen ?? 0);
      old.lastSeen = Math.max(old.lastSeen ?? record.lastSeen ?? 0, record.lastSeen ?? 0);
      mergeUnique(old.evidenceRefs, refs, evidenceKey);
      mergeUnique(old.internalHosts, record.internalHosts ?? [], x => x);
      mergeUnique(old.observationsUsed, record.observationsUsed ?? [], x => x);
      if (record.ttl != null) old.ttl = old.ttl == null ? record.ttl : Math.min(old.ttl, record.ttl);
      if (record.effectiveTtl != null) old.effectiveTtl = old.effectiveTtl == null ? record.effectiveTtl : Math.min(old.effectiveTtl, record.effectiveTtl);
      if (record.observationWindowStart != null && old.observationWindowStart == null) old.observationWindowStart = record.observationWindowStart;
      if (record.observationWindowEnd != null) old.observationWindowEnd = old.observationWindowEnd == null ? record.observationWindowEnd : Math.max(old.observationWindowEnd, record.observationWindowEnd);
      return old;
    }
    const recordOut = {
      id: record.id ?? `map-${this.mappings.size + 1}`,
      domain: record.domain,
      ipAddress: record.ipAddress,
      evidenceSourceType: record.evidenceSourceType,
      observationsUsed: [...(record.observationsUsed ?? [])],
      internalHosts: [...new Set(record.internalHosts ?? [])],
      ttl: record.ttl ?? null,
      effectiveTtl: record.effectiveTtl ?? record.ttl ?? null,
      observationWindowStart: record.observationWindowStart ?? null,
      observationWindowEnd: record.observationWindowEnd ?? null,
      firstSeen: record.firstSeen ?? 0,
      lastSeen: record.lastSeen ?? record.firstSeen ?? 0,
      evidenceRefs: refs,
      investigationRef: record.investigationRef ?? null,
      isUserCreated: Boolean(record.isUserCreated),
      notes: [...(record.notes ?? [])],
      tags: [...(record.tags ?? [])]
    };
    this.mappings.set(key, recordOut);
    this.index(recordOut);
    return recordOut;
  }

  index(record) {
    for (const [map, key] of [[this.byIp, record.ipAddress], [this.byDomain, record.domain.canonical]]) {
      if (!map.has(key)) map.set(key, []);
      map.get(key).push(record);
    }
  }

  updateLastSeen(id, timestamp, ref) {
    const record = [...this.mappings.values()].find(mapping => mapping.id === id);
    if (!record) throw new Error(`mapping ${id} not found`);
    if (ref) { this.checkEvidence([ref]); mergeUnique(record.evidenceRefs, [ref], evidenceKey); }
    record.lastSeen = Math.max(record.lastSeen, timestamp);
    return record;
  }

  insertFlowAttribution(attribution) {
    this.flowAttributions.push(attribution);
    return attribution;
  }
  insertAssignment(assignment) {
    this.assignments.push(assignment);
    return assignment;
  }

  queryByIp(ip) { return [...(this.byIp.get(ip) ?? [])]; }
  queryByDomain(domain) { return [...(this.byDomain.get(domain) ?? [])]; }
  queryByConfidenceClass(confidenceClass) { return this.flowAttributions.filter(x => x.confidenceClass === confidenceClass); }
  queryByTimeRange(start, end) { return [...this.mappings.values()].filter(x => x.lastSeen >= start && x.firstSeen <= end); }
  queryByHost(host) { return this.flowAttributions.filter(x => x.internalHost === host); }
  searchDomains(text) {
    const query = String(text ?? '').toLowerCase();
    if (!query) return [...this.mappings.values()];
    return [...this.mappings.values()].filter(record => record.domain.canonical.includes(query) || String(record.domain.original ?? '').toLowerCase().includes(query));
  }
  mappingsForIp(ip) { return this.queryByIp(ip); }
  mappingsForDomain(domain) { return this.queryByDomain(domain); }

  addUserMapping(domain, ipAddress, values = {}) {
    return this.insertMapping({
      domain, ipAddress, evidenceSourceType: 'UserCreated',
      observationsUsed: [], internalHosts: values.internalHosts ?? [],
      ttl: null, observationWindowStart: null, observationWindowEnd: null,
      firstSeen: values.firstSeen ?? 0, lastSeen: values.lastSeen ?? values.firstSeen ?? 0,
      evidenceRefs: values.evidenceRefs ?? [], isUserCreated: true,
      notes: values.notes ?? [], tags: values.tags ?? []
    });
  }

  createNote(target, text, timestamp = 0) {
    const note = { id: `note-${++this.noteSequence}`, targetId: target, text: String(text ?? ''), createdAt: timestamp, updatedAt: timestamp };
    this.notes.push(note);
    return note;
  }
  updateNote(id, text, timestamp = 0) {
    const note = this.notes.find(x => x.id === id);
    if (!note) throw new Error(`note ${id} not found`);
    note.text = String(text ?? '');
    note.updatedAt = timestamp;
    return note;
  }
  deleteNote(id) {
    const index = this.notes.findIndex(x => x.id === id);
    if (index < 0) return false;
    this.notes.splice(index, 1);
    return true;
  }
  applyTag(target, value) {
    const existing = this.tags.find(x => x.targetId === target && x.value === value);
    if (existing) return existing;
    const tag = { id: `tag-${++this.tagSequence}`, targetId: target, value: String(value ?? '') };
    this.tags.push(tag);
    return tag;
  }
  removeTag(idOrValue) {
    const index = this.tags.findIndex(x => x.id === idOrValue || x.value === idOrValue);
    if (index < 0) return false;
    this.tags.splice(index, 1);
    return true;
  }
  notesFor(target) { return this.notes.filter(x => x.targetId === target); }
  tagsFor(target) { return this.tags.filter(x => x.targetId === target); }

  /**
   * Rebuild a session from a canonical export. Notes, tags, and user-created
   * mappings survive a capture-session reload while evidence references are
   * revalidated against the supplied packet store.
   */
  static fromExport(serialized, packets = [], config = {}) {
    const value = typeof serialized === 'string' ? JSON.parse(serialized) : (serialized ?? {});
    return DomainDB.restore(value, packets, config);
  }

  /**
   * Rebuild a live session from a structured snapshot (for example the
   * postMessage result of a worker thread). Unlike a JSON export, a snapshot
   * retains packet rows, name resolution, and raw observation bytes.
   */
  static fromSnapshot(snapshot, packets = [], config = {}) {
    const value = snapshot ?? {};
    const store = packets.length
      ? packets
      : value.packets instanceof Map ? [...value.packets.values()] : (value.packets ?? []);
    return DomainDB.restore(value, store, config ?? value.config ?? {});
  }

  static restore(value, packets = [], config = {}) {
    const db = new DomainDB(packets, config);
    const mappings = value.mappings instanceof Map ? value.mappings.values() : (value.mappings ?? []);
    for (const record of mappings) db.insertMapping(record);
    db.flowAttributions = [...(value.flowAttributions ?? [])];
    db.assignments = [...(value.assignments ?? [])];
    db.dns = [...(value.dns ?? [])];
    db.tls = [...(value.tls ?? [])];
    db.quic = [...(value.quic ?? [])];
    db.http = [...(value.http ?? [])];
    db.httpResponses = [...(value.httpResponses ?? [])];
    db.flows = [...(value.flows ?? [])];
    db.findings = [...(value.findings ?? [])];
    db.notes = [...(value.notes ?? [])];
    db.tags = [...(value.tags ?? [])];
    db.errors = [...(value.errors ?? [])];
    db.reassemblyEvents = [...(value.reassemblyEvents ?? [])];
    db.protocolEvents = [...(value.protocolEvents ?? [])];
    db.decryption = value.decryption ?? null;
    db.files = [...(value.files ?? [])];
    db.storyline = value.storyline ?? null;
    db.analysis = value.analysis ?? null;
    db.packetRows = [...(value.packetRows ?? [])];
    db.nameResolution = [...(value.nameResolution ?? [])];
    db.noteSequence = db.notes.reduce((max, note) => Math.max(max, Number(String(note.id ?? '').replace(/^note-/, '')) || 0), 0);
    db.tagSequence = db.tags.reduce((max, tag) => Math.max(max, Number(String(tag.id ?? '').replace(/^tag-/, '')) || 0), 0);
    return db;
  }

  canonicalExport() {
    const sortBy = (items, key) => [...items].sort((a, b) => String(key(a)).localeCompare(String(key(b))));
    return canonicalJson({
      mappings: sortBy(this.mappings.values(), x => `${x.domain.canonical}|${x.ipAddress}|${x.evidenceSourceType}`),
      flowAttributions: sortBy(this.flowAttributions, x => x.id),
      assignments: sortBy(this.assignments, x => x.flowAttributionId),
      dns: sortBy(this.dns, x => x.id),
      tls: sortBy(this.tls, x => x.id),
      quic: sortBy(this.quic, x => x.id),
      http: sortBy(this.http, x => x.id),
      httpResponses: sortBy(this.httpResponses, x => x.id),
      flows: sortBy(this.flows, x => x.id),
      findings: sortBy(this.findings, x => x.id),
      notes: sortBy(this.notes, x => x.id),
      tags: sortBy(this.tags, x => x.id),
      errors: [...this.errors],
      reassemblyEvents: [...this.reassemblyEvents],
      protocolEvents: [...this.protocolEvents].sort((a, b) => String(a.id).localeCompare(String(b.id))),
      decryption: this.decryption,
      files: [...this.files].sort((a, b) => String(a.id).localeCompare(String(b.id))),
      storyline: this.storyline
    });
  }
}
