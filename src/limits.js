/**
 * Capture-size safety limits.
 *
 * The evidence-first design retains captured packet bytes and per-flow evidence
 * references for the lifetime of an analysis, so resident memory scales with
 * capture size. Measured on realistic mixed traffic, peak RSS is roughly 13x
 * the capture size plus a fixed runtime baseline; the estimator below stays
 * deliberately conservative at 16x. This guard is a safety net
 * against accidental multi-gigabyte uploads; it is deliberately not the 500 MB
 * product budget, because a legitimate analyst capture can still exceed that.
 */

export const DEFAULT_MAX_CAPTURE_BYTES = 256 * 1024 * 1024;
export const RESIDENT_BASE_BYTES = 256 * 1024 * 1024;
export const RESIDENT_BYTES_PER_CAPTURE_BYTE = 16;

/** Human-readable byte count used in operator-facing messages. */
export function formatBytes(bytes) {
  const value = Number(bytes);
  if (!Number.isFinite(value) || value < 0) return `${bytes} bytes`;
  if (value < 1024) return `${value} B`;
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let scaled = value / 1024;
  let index = 0;
  while (scaled >= 1024 && index < units.length - 1) {
    scaled /= 1024;
    index += 1;
  }
  return `${scaled.toFixed(1)} ${units[index]}`;
}

/** Conservative estimate of analysis peak RSS for a capture of this size. */
export function estimatedResidentBytes(captureBytes) {
  const bytes = Math.max(0, Number(captureBytes) || 0);
  return RESIDENT_BASE_BYTES + bytes * RESIDENT_BYTES_PER_CAPTURE_BYTE;
}

/** Resolve the configured limit, falling back to the documented default. */
export function maxCaptureBytesFor(config = {}) {
  const value = Number(config.maxCaptureBytes);
  return Number.isFinite(value) && value > 0 ? value : DEFAULT_MAX_CAPTURE_BYTES;
}

export class CaptureTooLargeError extends Error {
  constructor(captureBytes, limitBytes) {
    const estimate = estimatedResidentBytes(captureBytes);
    super(
      `capture is ${formatBytes(captureBytes)}; the configured limit is ` +
      `${formatBytes(limitBytes)} (estimated resident memory would be ~${formatBytes(estimate)}). ` +
      'Reduce the capture or raise maxCaptureBytes in the analysis config.'
    );
    this.name = 'CaptureTooLargeError';
    this.code = 'CAPTURE_TOO_LARGE';
    this.captureBytes = captureBytes;
    this.limitBytes = limitBytes;
    this.estimatedResidentBytes = estimate;
  }
}

/**
 * Reject a capture before it is parsed. Returns the resolved limit and the
 * conservative resident-memory estimate so callers can surface them.
 */
export function assertCaptureSize(captureBytes, config = {}) {
  const limitBytes = maxCaptureBytesFor(config);
  const bytes = Math.max(0, Number(captureBytes) || 0);
  if (bytes > limitBytes) throw new CaptureTooLargeError(bytes, limitBytes);
  return { captureBytes: bytes, limitBytes, estimatedResidentBytes: estimatedResidentBytes(bytes) };
}
