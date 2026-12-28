import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { analyze, analyzeBytes } from '../src/pipeline.js';
import { makeConfig, publicAnalysisConfig } from '../src/config.js';
import {
  CaptureTooLargeError, DEFAULT_MAX_CAPTURE_BYTES, assertCaptureSize,
  estimatedResidentBytes, formatBytes, maxCaptureBytesFor
} from '../src/limits.js';

test('capture guard rejects oversized byte buffers before parsing', () => {
  assert.throws(
    () => analyzeBytes(Buffer.alloc(64), { maxCaptureBytes: 16 }),
    error => {
      assert.ok(error instanceof CaptureTooLargeError);
      assert.equal(error.code, 'CAPTURE_TOO_LARGE');
      assert.equal(error.captureBytes, 64);
      assert.equal(error.limitBytes, 16);
      assert.match(error.message, /64 B/);
      assert.match(error.message, /estimated resident memory/);
      return true;
    }
  );
});

test('capture guard rejects oversized files before reading them', () => {
  const directory = mkdtempSync(join(tmpdir(), 'packetscope-limits-'));
  const oversized = join(directory, 'oversized.pcap');
  try {
    writeFileSync(oversized, Buffer.alloc(64));
    assert.throws(() => analyze(oversized, { maxCaptureBytes: 16 }), /configured limit/);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('capture guard allows inputs at or below the configured limit', () => {
  const limit = 1024;
  assert.deepEqual(assertCaptureSize(limit, { maxCaptureBytes: limit }), {
    captureBytes: limit,
    limitBytes: limit,
    estimatedResidentBytes: estimatedResidentBytes(limit)
  });
  assert.equal(maxCaptureBytesFor({}), DEFAULT_MAX_CAPTURE_BYTES);
  assert.equal(maxCaptureBytesFor({ maxCaptureBytes: 10 }), 10);
  assert.ok(DEFAULT_MAX_CAPTURE_BYTES > 34_652_630,
    'the shipped default must still accept the big ground-truth capture');
});

test('capture limit is part of the public analysis configuration', () => {
  const config = makeConfig({});
  assert.equal(config.maxCaptureBytes, DEFAULT_MAX_CAPTURE_BYTES);
  assert.equal(publicAnalysisConfig(config).thresholds.maxCaptureBytes, DEFAULT_MAX_CAPTURE_BYTES);
});

test('resident-memory estimate and byte formatting are stable', () => {
  assert.ok(estimatedResidentBytes(1_000_000) > 1_000_000);
  assert.equal(formatBytes(512), '512 B');
  assert.equal(formatBytes(1024), '1.0 KiB');
  assert.equal(formatBytes(1024 * 1024), '1.0 MiB');
  assert.equal(formatBytes(Number.NaN), 'NaN bytes');
});
