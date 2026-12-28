import { unlink } from 'node:fs/promises';
import { analyzeInBackground, progressIndicator } from '../background.js';
import { publicError } from './presentation.js';

const defaultProgress = () => progressIndicator({ phase: 'packets', current: 0, total: 0 });

export class SessionError extends Error {
  constructor(message, code = 'SESSION_NOT_FOUND', status = 404) {
    super(message);
    this.name = 'SessionError';
    this.code = code;
    this.status = status;
  }
}

function summarize(result) {
  const db = result.db;
  const rows = db.packetRows ?? [];
  const timestamps = rows.map(row => row.timestamp).filter(value => value != null);
  return {
    packetCount: result.capture.packets.length,
    dnsObservations: db.dns.length,
    domainRecords: db.mappings.size,
    findings: db.findings.length,
    flows: db.flows.length,
    internalHosts: new Set(db.flows.map(flow => flow.internalHost).filter(Boolean)).size,
    errorCount: result.errors.length,
    firstTimestamp: timestamps.length ? Math.min(...timestamps) : null,
    lastTimestamp: timestamps.length ? Math.max(...timestamps) : null
  };
}

function analysisView(record) {
  return {
    id: record.id,
    filename: record.filename,
    status: record.status,
    createdAt: record.createdAt,
    completedAt: record.completedAt,
    progress: record.progress,
    summary: record.summary,
    error: record.error,
    errors: (record.errors ?? []).map(publicError).filter(Boolean)
  };
}

/**
 * In-memory analysis/session store. Completed analyses are immutable; only
 * analyst notes, tags, and user-created mappings may be added later.
 */
export class SessionStore {
  constructor({ tempRoot, config = {}, maxSessions = 20, onEvent = null } = {}) {
    this.tempRoot = tempRoot;
    this.config = config;
    this.maxSessions = Math.max(1, maxSessions);
    this.onEvent = typeof onEvent === 'function' ? onEvent : null;
    this.records = new Map();
    this.sequence = 0;
  }

  emit(record, event) {
    if (this.onEvent) {
      try { this.onEvent({ event, analysis: analysisView(record) }); } catch { /* presentation listener */ }
    }
  }

  list() {
    return [...this.records.values()]
      .sort((a, b) => b.sequence - a.sequence)
      .map(analysisView);
  }

  get(id) {
    const record = this.records.get(String(id));
    if (!record) throw new SessionError(`analysis ${id} not found`);
    return record;
  }

  getAnalysis(id) {
    return analysisView(this.get(id));
  }

  getResult(id) {
    const record = this.get(id);
    if (record.status !== 'complete') {
      throw new SessionError(`analysis ${id} is ${record.status}`, 'ANALYSIS_NOT_COMPLETE', 409);
    }
    return record.result;
  }

  evictIfNeeded() {
    while (this.records.size >= this.maxSessions) {
      const candidate = [...this.records.values()]
        .filter(record => record.status !== 'running')
        .sort((a, b) => a.sequence - b.sequence)[0];
      if (!candidate) return;
      this.remove(candidate.id);
    }
  }

  async cleanupFile(record) {
    if (!record.tempPath) return;
    const path = record.tempPath;
    record.tempPath = null;
    try { await unlink(path); } catch { /* already removed or never created */ }
  }

  startAnalysis({ path, filename }) {
    this.evictIfNeeded();
    const id = `a${++this.sequence}`;
    const record = {
      id,
      sequence: this.sequence,
      filename,
      status: 'running',
      createdAt: Date.now(),
      completedAt: null,
      progress: defaultProgress(),
      errors: [],
      summary: null,
      error: null,
      result: null,
      job: null,
      tempPath: path
    };
    this.records.set(id, record);
    this.emit(record, 'started');

    record.job = analyzeInBackground(path, {
      config: this.config,
      sourceName: filename,
      onProgress: progress => {
        record.progress = progress;
        this.emit(record, 'progress');
      }
    });

    record.job.promise
      .then(async result => {
        if (record.status === 'cancelled') return;
        record.result = result;
        record.errors = result.errors ?? [];
        record.summary = summarize(result);
        record.status = 'complete';
        record.completedAt = Date.now();
        if (!record.progress?.done) record.progress = progressIndicator({ phase: 'complete', current: result.capture.packets.length, total: result.capture.packets.length });
        await this.cleanupFile(record);
        this.emit(record, 'complete');
      })
      .catch(async error => {
        if (record.status === 'cancelled') {
          await this.cleanupFile(record);
          return;
        }
        record.status = 'failed';
        record.completedAt = Date.now();
        record.error = {
          name: error?.name ?? 'Error',
          code: error?.code ?? null,
          message: error?.message ?? String(error)
        };
        await this.cleanupFile(record);
        this.emit(record, 'failed');
      });

    return analysisView(record);
  }

  cancel(id, reason = 'analysis cancelled by the analyst') {
    const record = this.get(id);
    if (record.status !== 'running') return analysisView(record);
    record.status = 'cancelled';
    record.completedAt = Date.now();
    record.error = { name: 'AbortError', code: 'CANCELLED', message: reason };
    record.job?.cancel(reason);
    this.cleanupFile(record);
    this.emit(record, 'cancelled');
    return analysisView(record);
  }

  remove(id) {
    const record = this.records.get(String(id));
    if (!record) return false;
    if (record.status === 'running') record.job?.cancel('analysis removed');
    this.records.delete(String(id));
    this.cleanupFile(record);
    return true;
  }

  dispose() {
    for (const record of this.records.values()) {
      if (record.status === 'running') record.job?.cancel('server shutting down');
      this.cleanupFile(record);
    }
    this.records.clear();
  }

  /** Session metadata used by every screen. */
  meta(id) {
    const record = this.get(id);
    const result = record.result;
    const config = result?.db?.config ?? this.config ?? {};
    return {
      ...analysisView(record),
      settings: {
        internalCIDR: [...(config.internalCIDR ?? [])],
        knownDohResolvers: [...(config.knownDohResolvers ?? [])],
        knownDohEndpoints: [...(config.knownDohEndpoints ?? [])],
        baselineName: config.baselineName ?? null,
        blocklistCount: (config.blocklist ?? []).length
      },
      timeRange: record.summary ? {
        start: record.summary.firstTimestamp,
        end: record.summary.lastTimestamp
      } : null
    };
  }
}
