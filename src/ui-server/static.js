import { readFileSync, statSync } from 'node:fs';
import { extname, resolve, sep } from 'node:path';

const MIME = Object.freeze({
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.json': 'application/json; charset=utf-8',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8'
});

export class StaticError extends Error {
  constructor(message, code = 'STATIC_NOT_FOUND', status = 404) {
    super(message);
    this.name = 'StaticError';
    this.code = code;
    this.status = status;
  }
}

function safeSegments(pathname) {
  const segments = pathname.split('/').filter(Boolean);
  if (segments.some(segment => segment === '.' || segment === '..')) throw new StaticError('path traversal is not allowed', 'PATH_TRAVERSAL', 400);
  if (segments.some(segment => segment.includes('\\') || segment.includes('\0'))) throw new StaticError('invalid path', 'INVALID_PATH', 400);
  return segments;
}

export function resolveStatic(root, pathname) {
  let decoded;
  try { decoded = decodeURIComponent(pathname); } catch { throw new StaticError('invalid path encoding', 'INVALID_PATH', 400); }
  if (decoded.includes('\0') || decoded.includes('\\')) throw new StaticError('invalid path', 'INVALID_PATH', 400);
  const segments = safeSegments(decoded);
  if (!segments.length) return null;
  if (segments.some(segment => segment.startsWith('.'))) throw new StaticError('hidden files are not served', 'PATH_TRAVERSAL', 404);
  const extension = extname(segments.at(-1)).toLowerCase();
  if (!MIME[extension]) throw new StaticError('file type is not served', 'UNSUPPORTED_STATIC_TYPE', 404);
  const rootPath = resolve(root);
  const filePath = resolve(rootPath, ...segments);
  if (filePath !== rootPath && !filePath.startsWith(rootPath + sep)) throw new StaticError('path traversal is not allowed', 'PATH_TRAVERSAL', 400);
  try {
    const stat = statSync(filePath);
    if (!stat.isFile()) throw new StaticError('not a file', 'STATIC_NOT_FOUND', 404);
  } catch (error) {
    if (error instanceof StaticError) throw error;
    throw new StaticError('file not found', 'STATIC_NOT_FOUND', 404);
  }
  return {
    path: filePath,
    contentType: MIME[extension],
    read: () => readFileSync(filePath)
  };
}

export function mimeType(path) {
  return MIME[extname(path).toLowerCase()] ?? 'application/octet-stream';
}
