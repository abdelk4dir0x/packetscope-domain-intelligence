import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyze, analyzeBytes } from '../src/pipeline.js';
import {
  analyzeInBackground, PHASE_LABELS, PHASE_ORDER, progressIndicator
} from '../src/background.js';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const fixture = name => join(root, 'fixtures', name);

test('background path analysis matches foreground and reports every phase', async () => {
  const path = fixture('app-dashboard.pcap');
  const events = [];
  const job = analyzeInBackground(path, { onProgress: progress => events.push(progress) });
  const result = await job.promise;
  const foreground = analyze(path);

  assert.equal(typeof result.db.canonicalExport, 'function',
    'the background result must retain the DomainDB API');
  assert.equal(result.db.canonicalExport(), foreground.db.canonicalExport());
  assert.deepEqual(result.capture.packets.map(packet => packet.packetNumber), [1, 2, 3]);

  assert.deepEqual(events.map(progress => progress.phase), [...PHASE_ORDER]);
  assert.deepEqual(job.progress.map(progress => progress.phase), [...PHASE_ORDER]);
  assert.equal(job.progress.at(-1).percent, 100);
  assert.equal(job.progress.at(-1).done, true);
  assert.equal(events.at(-1), job.progress.at(-1), 'listeners and history receive the same progress view');
});

test('background byte input accepts a buffer and an object wrapper', async () => {
  const bytes = readFileSync(fixture('dns-a.pcap'));
  const foreground = analyzeBytes(bytes);

  const direct = analyzeInBackground(bytes);
  const directResult = await direct.promise;
  assert.equal(directResult.db.canonicalExport(), foreground.db.canonicalExport());

  const wrapped = analyzeInBackground({ bytes });
  const wrappedResult = await wrapped.promise;
  assert.equal(wrappedResult.db.canonicalExport(), foreground.db.canonicalExport());

  const byPath = analyzeInBackground({ path: fixture('dns-a.pcap') });
  const pathResult = await byPath.promise;
  assert.equal(pathResult.db.canonicalExport(), foreground.db.canonicalExport());
});

test('progress listeners can be removed and history accumulates views', async () => {
  const job = analyzeInBackground(fixture('tls-sni.pcap'));
  const received = [];
  const unsubscribe = job.onProgress(progress => received.push(progress));
  assert.equal(typeof unsubscribe, 'function');
  unsubscribe();

  await job.promise;
  assert.deepEqual(received, []);
  assert.deepEqual(job.progress.map(progress => progress.phase), [...PHASE_ORDER]);
});

test('cancellation rejects with a stable AbortError', async () => {
  const job = analyzeInBackground(fixture('app-dashboard.pcap'));
  job.cancel('analyst stopped analysis');
  await assert.rejects(job.promise, error =>
    error.name === 'AbortError' &&
    error.code === 'CANCELLED' &&
    error.message === 'analyst stopped analysis');
});

test('pre-aborted and subsequently aborted signals cancel analysis', async () => {
  const preAborted = new AbortController();
  preAborted.abort('already cancelled');
  const rejected = analyzeInBackground(fixture('app-dashboard.pcap'), { signal: preAborted.signal });
  await assert.rejects(rejected.promise, error => error.name === 'AbortError' && error.message === 'already cancelled');
  assert.deepEqual(rejected.progress, []);

  const controller = new AbortController();
  const running = analyzeInBackground(fixture('app-dashboard.pcap'), { signal: controller.signal });
  controller.abort('signal stopped analysis');
  await assert.rejects(running.promise, error => error.name === 'AbortError' && error.message === 'signal stopped analysis');
});

test('worker failures are normalized into rejected promises', async () => {
  const job = analyzeInBackground(fixture('app-dashboard.pcap'), { config: { allowlist: 5 } });
  await assert.rejects(job.promise, error =>
    error.name === 'TypeError' && /some is not a function/.test(error.message));
});

test('capture-size guard rejects an oversized capture through the worker', async () => {
  const job = analyzeInBackground(fixture('app-dashboard.pcap'), { config: { maxCaptureBytes: 16 } });
  await assert.rejects(job.promise, error => {
    assert.equal(error.name, 'CaptureTooLargeError');
    assert.equal(error.code, 'CAPTURE_TOO_LARGE');
    assert.match(error.message, /configured limit/);
    return true;
  });
});

test('missing captures resolve with a structured IOError instead of throwing', async () => {
  const job = analyzeInBackground(fixture('capture-that-does-not-exist.pcap'));
  const result = await job.promise;
  assert.equal(result.capture.packets.length, 0);
  assert.deepEqual(result.errors.map(error => error.code), ['IOError']);
});

test('invalid background inputs are rejected synchronously', () => {
  assert.throws(() => analyzeInBackground(42), /capture path/);
  assert.throws(() => analyzeInBackground(null), TypeError);
  assert.throws(() => analyzeInBackground({ bytes: 'not bytes' }), TypeError);
});

test('progressIndicator maps phases, percentages, and labels deterministically', () => {
  assert.deepEqual(progressIndicator({ phase: 'packets', current: 5, total: 10 }), {
    phase: 'packets',
    label: 'Reading packets',
    current: 5,
    total: 10,
    percent: 35,
    text: 'Reading packets: 5/10 (35%)',
    done: false,
    extra: {}
  });
  assert.equal(progressIndicator({ phase: 'reassembly', current: 10, total: 10 }).percent, 70);
  assert.equal(progressIndicator({ phase: 'correlation', current: 10, total: 10 }).percent, 85);
  assert.equal(progressIndicator({ phase: 'detection', current: 10, total: 10 }).percent, 95);
  assert.deepEqual(progressIndicator({ phase: 'complete', current: 10, total: 10, extra: { findings: 2 } }), {
    phase: 'complete',
    label: 'Analysis complete',
    current: 10,
    total: 10,
    percent: 100,
    text: 'Analysis complete: 10/10 (100%)',
    done: true,
    extra: { findings: 2 }
  });
  assert.equal(progressIndicator({ phase: 'unknown', current: 1, total: 4 }).phase, 'packets');
  assert.equal(progressIndicator({ phase: 'unknown', current: 1, total: 4 }).percent, 18);
  assert.equal(progressIndicator().percent, 0);
  assert.deepEqual(Object.keys(PHASE_LABELS), [...PHASE_ORDER]);
});
