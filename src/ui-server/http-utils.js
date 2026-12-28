import { timingSafeEqual } from 'node:crypto';

export class HttpError extends Error {
  constructor(message, code = 'BAD_REQUEST', status = 400) {
    super(message);
    this.name = 'HttpError';
    this.code = code;
    this.status = status;
  }
}

export function localHostname(hostHeader) {
  if (typeof hostHeader !== 'string' || !hostHeader) return null;
  let value = hostHeader.trim().toLowerCase();
  if (value.endsWith('.')) value = value.slice(0, -1);
  if (value.startsWith('[')) {
    const end = value.indexOf(']');
    if (end < 0) return null;
    return value.slice(1, end);
  }
  const colon = value.lastIndexOf(':');
  if (colon >= 0 && value.indexOf(':') === colon) value = value.slice(0, colon);
  return value;
}

export function isLocalHost(hostHeader) {
  const hostname = localHostname(hostHeader);
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1';
}

export function isAllowedOrigin(origin, port) {
  if (!origin) return true;
  let parsed;
  try { parsed = new URL(origin); } catch { return false; }
  if (parsed.protocol !== 'http:') return false;
  if (!['localhost', '127.0.0.1', '::1', '[::1]'].includes(parsed.hostname)) return false;
  const originPort = parsed.port ? Number(parsed.port) : 80;
  return originPort === Number(port);
}

export function sameToken(provided, expected) {
  if (typeof provided !== 'string' || typeof expected !== 'string') return false;
  const left = Buffer.from(provided);
  const right = Buffer.from(expected);
  if (left.length !== right.length) return false;
  return timingSafeEqual(left, right);
}

export function setSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
}

export const APP_CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
  "object-src 'none'"
].join('; ');

export const EXPORT_HTML_CSP = [
  "default-src 'none'",
  "style-src 'unsafe-inline'",
  "img-src data:",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
  "object-src 'none'"
].join('; ');

export function sendJson(res, status, value) {
  const body = `${JSON.stringify(value)}\n`;
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(body);
}

export function sendError(res, status, code, message) {
  sendJson(res, status, { error: { code, message } });
}

export function sendText(res, status, text, contentType = 'text/plain; charset=utf-8') {
  res.statusCode = status;
  res.setHeader('Content-Type', contentType);
  res.end(text);
}

export function sendBuffer(res, status, buffer, contentType) {
  res.statusCode = status;
  res.setHeader('Content-Type', contentType);
  res.setHeader('Content-Length', buffer.length);
  res.end(buffer);
}

export async function readJsonBody(req, limit = 1024 * 1024) {
  const contentType = String(req.headers['content-type'] ?? '').split(';')[0].trim().toLowerCase();
  if (contentType !== 'application/json') throw new HttpError('Content-Type must be application/json', 'UNSUPPORTED_MEDIA_TYPE', 415);
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > limit) {
      req.pause();
      throw new HttpError(`request body exceeds ${limit} bytes`, 'REQUEST_TOO_LARGE', 413);
    }
    chunks.push(chunk);
  }
  if (!size) return {};
  let parsed;
  try { parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { throw new HttpError('request body is not valid JSON', 'INVALID_JSON', 400); }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new HttpError('request body must be a JSON object');
  return parsed;
}
