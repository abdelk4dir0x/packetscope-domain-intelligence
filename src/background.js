import { Worker } from 'node:worker_threads';
import { DomainDB } from './db.js';

const PHASE_LABELS = Object.freeze({
  packets: 'Reading packets',
  reassembly: 'Reassembling streams',
  correlation: 'Correlating domains',
  detection: 'Evaluating detection rules',
  storyline: 'Reconstructing activity storyline',
  complete: 'Analysis complete'
});

const PHASE_ORDER = Object.freeze(['packets', 'reassembly', 'correlation', 'detection', 'storyline', 'complete']);

export function progressIndicator(progress = {}) {
  const total = Number(progress.total) || 0;
  const current = Number(progress.current) || 0;
  const phase = PHASE_ORDER.includes(progress.phase) ? progress.phase : 'packets';
  const packetFraction = total > 0 ? Math.min(1, current / total) : 0;
  const phasePercent = {
    packets: Math.round(packetFraction * 70),
    reassembly: 70,
    correlation: 85,
    detection: 95,
    storyline: 98,
    complete: 100
  }[phase];
  return {
    phase,
    label: PHASE_LABELS[phase],
    current,
    total,
    percent: phasePercent,
    text: `${PHASE_LABELS[phase]}: ${current}/${total} (${phasePercent}%)`,
    done: phase === 'complete',
    extra: progress.extra ?? {}
  };
}

function normalizeInput(input) {
  if (typeof input === 'string' || input instanceof URL) return { kind: 'path', value: String(input) };
  if (Buffer.isBuffer(input) || input instanceof Uint8Array || input instanceof ArrayBuffer) {
    return { kind: 'bytes', value: input };
  }
  if (input && typeof input === 'object') {
    if (typeof input.path === 'string') return { kind: 'path', value: input.path };
    if (Buffer.isBuffer(input.bytes) || input.bytes instanceof Uint8Array || input.bytes instanceof ArrayBuffer) {
      return { kind: 'bytes', value: input.bytes };
    }
  }
  throw new TypeError('background analysis input must be a capture path, byte buffer, {path}, or {bytes}');
}

function abortError(reason) {
  const error = new Error(reason || 'background analysis cancelled');
  error.name = 'AbortError';
  error.code = 'CANCELLED';
  return error;
}

/** Worker structured clone turns Buffer instances into Uint8Array. */
function reviveBytes(value) {
  if (Buffer.isBuffer(value)) return value;
  if (value instanceof Uint8Array) return Buffer.from(value);
  if (Array.isArray(value)) return value.map(reviveBytes);
  if (value instanceof Map) return new Map([...value].map(([key, item]) => [key, reviveBytes(item)]));
  if (value && typeof value === 'object') {
    for (const key of Object.keys(value)) value[key] = reviveBytes(value[key]);
    return value;
  }
  return value;
}

/** Rebuild the DomainDB class so callers keep the foreground API. */
function hydrateResult(result) {
  if (!result?.db) return result;
  const snapshot = reviveBytes(result.db);
  const packets = snapshot.packets instanceof Map ? [...snapshot.packets.values()] : [];
  const db = DomainDB.fromSnapshot(snapshot, packets, snapshot.config ?? {});
  return { ...result, db };
}

/**
 * Run the full analyzer in a worker thread (R23.4).
 *
 * @returns {{promise: Promise<object>, cancel: (reason?: string) => void,
 *            onProgress: (listener: (progress: object) => void) => () => void,
 *            progress: object[]}}
 */
export function analyzeInBackground(input, options = {}) {
  const normalized = normalizeInput(input);
  if (options.signal?.aborted) {
    const promise = Promise.reject(abortError(options.signal.reason));
    promise.catch(() => {});
    return { promise, cancel() {}, onProgress() { return () => {}; }, progress: [] };
  }

  const listeners = new Set();
  if (typeof options.onProgress === 'function') listeners.add(options.onProgress);
  const history = [];
  let settled = false;
  let worker = null;
  let rejectPromise = null;
  let resolvePromise = null;
  let signalListener = null;

  const promise = new Promise((resolve, reject) => {
    resolvePromise = resolve;
    rejectPromise = reject;
  });

  const cleanup = () => {
    if (options.signal && signalListener) options.signal.removeEventListener('abort', signalListener);
    signalListener = null;
  };
  const publish = progressEvent => {
    const view = progressIndicator(progressEvent);
    history.push(view);
    for (const listener of listeners) {
      try { listener(view); } catch { /* a UI listener must not break analysis */ }
    }
    return view;
  };
  const settle = (fn, value, terminate = true) => {
    if (settled) return;
    settled = true;
    cleanup();
    if (terminate) worker?.terminate().catch(() => {});
    fn(value);
  };

  try {
    worker = new Worker(new URL('./background-worker.js', import.meta.url), {
      workerData: {
        input: normalized,
        config: options.config ?? {},
        sourceName: options.sourceName ?? null
      }
    });
  } catch (error) {
    settled = true;
    rejectPromise(error);
    return { promise, cancel() {}, onProgress(listener) { listeners.add(listener); return () => listeners.delete(listener); }, progress: history };
  }

  worker.on('message', message => {
    if (!message || typeof message !== 'object') return;
    if (message.type === 'progress') {
      publish(message.progress);
      return;
    }
    if (message.type === 'result') {
      try {
        settle(resolvePromise, hydrateResult(message.result));
      } catch (error) {
        settle(rejectPromise, error);
      }
      return;
    }
    if (message.type === 'error') {
      const error = new Error(message.error?.message ?? 'background analysis failed');
      error.name = message.error?.name ?? 'Error';
      if (message.error?.code) error.code = message.error.code;
      if (message.error?.stack) error.stack = message.error.stack;
      settle(rejectPromise, error);
    }
  });
  worker.on('error', error => settle(rejectPromise, error));
  worker.on('exit', code => {
    if (!settled) {
      if (code === 0) settle(rejectPromise, new Error('background worker exited without a result'));
      else settle(rejectPromise, new Error(`background worker exited with code ${code}`));
    }
  });

  const cancel = reason => settle(rejectPromise, abortError(reason));
  if (options.signal) {
    signalListener = () => cancel(options.signal.reason);
    options.signal.addEventListener('abort', signalListener, { once: true });
  }

  return {
    promise,
    cancel,
    onProgress(listener) {
      if (typeof listener === 'function') listeners.add(listener);
      return () => listeners.delete(listener);
    },
    progress: history
  };
}

export { PHASE_LABELS, PHASE_ORDER };
