import { open, unlink } from 'node:fs/promises';
import { basename, extname, join } from 'node:path';

const PCAP_MAGIC = new Set(['d4c3b2a1', 'a1b2c3d4', '4d3cb2a1', 'a1b23c4d']);
const PCAPNG_MAGIC = '0a0d0d0a';

export class UploadError extends Error {
  constructor(message, code = 'INVALID_UPLOAD', status = 400) {
    super(message);
    this.name = 'UploadError';
    this.code = code;
    this.status = status;
  }
}

export function parseUploadFilename(header) {
  if (typeof header !== 'string' || !header) throw new UploadError('a capture filename is required');
  let decoded;
  try { decoded = decodeURIComponent(header); } catch { throw new UploadError('capture filename is not valid URL encoding'); }
  if (decoded.length > 255) throw new UploadError('capture filename is too long');
  if (/[\u0000-\u001f\u007f]/u.test(decoded)) throw new UploadError('capture filename contains a control character');
  if (decoded.includes('/') || decoded.includes('\\') || decoded === '.' || decoded === '..') {
    throw new UploadError('capture filename must not contain a path');
  }
  if (basename(decoded) !== decoded) throw new UploadError('capture filename must be a basename');
  const extension = extname(decoded).toLowerCase();
  if (!['.pcap', '.pcapng'].includes(extension)) throw new UploadError('capture must have a .pcap or .pcapng extension');
  return decoded;
}

function looksLikeCapture(header) {
  if (header.length < 4) return false;
  const hex = header.subarray(0, 4).toString('hex');
  return PCAP_MAGIC.has(hex) || hex === PCAPNG_MAGIC;
}

/**
 * Stream a request body to a temporary file. The request is never buffered in
 * memory, and the file is deleted if any validation fails.
 */
export async function receiveCapture(req, {
  directory,
  filename,
  sequence,
  maxBytes = 1024 * 1024 * 1024,
  contentLength = null
}) {
  if (contentLength != null) {
    const declared = Number(contentLength);
    if (!Number.isFinite(declared) || declared < 0) throw new UploadError('invalid Content-Length');
    if (declared > maxBytes) throw new UploadError(`capture exceeds the ${maxBytes}-byte upload limit`, 'UPLOAD_TOO_LARGE', 413);
  }
  const path = join(directory, `upload-${sequence}.capture`);
  let handle;
  let received = 0;
  try {
    handle = await open(path, 'w');
    for await (const chunk of req) {
      received += chunk.length;
      if (received > maxBytes) {
        req.pause();
        throw new UploadError(`capture exceeds the ${maxBytes}-byte upload limit`, 'UPLOAD_TOO_LARGE', 413);
      }
      await handle.write(chunk);
    }
    await handle.close();
    handle = null;
    if (received === 0) throw new UploadError('capture is empty');
    const probe = await open(path, 'r');
    try {
      const header = Buffer.alloc(4);
      const result = await probe.read(header, 0, 4, 0);
      if (result.bytesRead < 4 || !looksLikeCapture(header)) {
        throw new UploadError('file is not a PCAP or PCAPNG capture');
      }
    } finally {
      await probe.close();
    }
    return { path, filename, size: received };
  } catch (error) {
    if (handle) {
      try { await handle.close(); } catch { /* ignore */ }
    }
    try { await unlink(path); } catch { /* ignore */ }
    if (error?.name === 'AbortError' || req.aborted) throw new UploadError('upload cancelled', 'UPLOAD_CANCELLED', 400);
    throw error;
  }
}
