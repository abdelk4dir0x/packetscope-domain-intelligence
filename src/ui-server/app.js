import { isIpLiteral } from '../ip.js';
import { normalizeDomain } from '../normalize.js';
import { exportCsv, exportHtml, exportJson, exportPdf } from '../export.js';
import { tooltips } from '../ui.js';
import {
  APP_CSP, EXPORT_HTML_CSP, HttpError, isAllowedOrigin, isLocalHost, readJsonBody,
  sameToken, sendBuffer, sendError, sendJson, setSecurityHeaders
} from './http-utils.js';
import { publicMapping } from './presentation.js';
import { resolveStatic, StaticError } from './static.js';
import { UploadError, parseUploadFilename, receiveCapture } from './upload.js';
import { SessionError } from './session-store.js';
import {
  dashboardView, domainsIndexView, findingsView, graphView, hostsView, investigationView, packetDetailView,
  packetsView, storylineView
} from './views.js';

const VALID_FORMATS = new Set(['json', 'csv', 'html', 'pdf']);

function decodeSegment(segment) {
  let value;
  try { value = decodeURIComponent(segment); } catch { throw new HttpError('invalid URL encoding', 'INVALID_PATH', 400); }
  if (value.includes('/') || value.includes('\\') || value.includes('\0')) throw new HttpError('invalid path segment', 'INVALID_PATH', 400);
  return value;
}

function methodNotAllowed(res, allowed) {
  res.setHeader('Allow', allowed.join(', '));
  sendError(res, 405, 'METHOD_NOT_ALLOWED', `allowed methods: ${allowed.join(', ')}`);
}

function downloadStem(filename) {
  return String(filename ?? 'capture').replace(/\.(pcapng|pcap)$/i, '').replace(/[^a-zA-Z0-9._-]+/g, '-').slice(0, 120) || 'capture';
}

function noteTargetIsValid(target) {
  if (typeof target !== 'string' || target.length > 300 || /[\u0000-\u001f\u007f]/u.test(target)) return false;
  return /^(domain|ip|host|finding):[^\s].{0,250}$/u.test(target);
}

function tagValueIsValid(value) {
  return typeof value === 'string' && value.trim().length > 0 && value.length <= 120 && !/[\u0000-\u001f\u007f]/u.test(value);
}

/**
 * Build the HTTP request handler. It has no dependency on the listening port;
 * origin validation receives the actual port through a getter.
 */
export function createRequestHandler({
  store,
  settingsStore,
  token,
  clientRoot,
  indexHtml,
  maxUploadBytes,
  version = '0.1.0',
  getPort = () => 0
}) {
  let uploadSequence = 0;

  async function serveIndex(res) {
    if (!indexHtml.includes('__PACKETSCOPE_TOKEN__')) throw new Error('client index is missing the token placeholder');
    res.statusCode = 200;
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Security-Policy', APP_CSP);
    res.end(indexHtml.replaceAll('__PACKETSCOPE_TOKEN__', token));
  }

  async function serveStatic(res, pathname) {
    const file = resolveStatic(clientRoot, pathname);
    if (!file) throw new StaticError('not found', 'STATIC_NOT_FOUND', 404);
    res.statusCode = 200;
    res.setHeader('Content-Type', file.contentType);
    res.setHeader('Cache-Control', 'no-store');
    res.end(file.read());
  }

  async function handleAnalysisUpload(req, res, filenameHeader) {
    const filename = parseUploadFilename(filenameHeader);
    const upload = await receiveCapture(req, {
      directory: store.tempRoot,
      filename,
      sequence: ++uploadSequence,
      maxBytes: maxUploadBytes,
      contentLength: req.headers['content-length'] ?? null
    });
    const analysis = store.startAnalysis({ path: upload.path, filename: upload.filename });
    sendJson(res, 201, analysis);
  }

  async function handleSessionRoute(req, res, parts, url) {
    const id = parts[2];
    const resource = parts[3];
    if (!id) throw new HttpError('session id is required');
    if (!resource) {
      if (req.method !== 'GET') return methodNotAllowed(res, ['GET']);
      return sendJson(res, 200, store.meta(id));
    }
    if (resource === 'meta') {
      if (req.method !== 'GET') return methodNotAllowed(res, ['GET']);
      return sendJson(res, 200, store.meta(id));
    }

    if (resource === 'export') {
      if (req.method !== 'GET') return methodNotAllowed(res, ['GET']);
      const format = String(parts[4] ?? '').toLowerCase();
      if (!VALID_FORMATS.has(format)) throw new HttpError('export format must be json, csv, html, or pdf', 'INVALID_FORMAT', 400);
      const result = store.getResult(id);
      const record = store.get(id);
      const db = result.db;
      let body, contentType;
      if (format === 'json') {
        body = Buffer.from(`${JSON.stringify(exportJson(db), null, 2)}\n`, 'utf8');
        contentType = 'application/json; charset=utf-8';
      } else if (format === 'csv') {
        body = Buffer.from(exportCsv(db), 'utf8');
        contentType = 'text/csv; charset=utf-8';
      } else if (format === 'html') {
        body = Buffer.from(exportHtml(db), 'utf8');
        contentType = 'text/html; charset=utf-8';
        res.setHeader('Content-Security-Policy', EXPORT_HTML_CSP);
      } else {
        body = exportPdf(db);
        contentType = 'application/pdf';
      }
      res.setHeader('Content-Disposition', `attachment; filename="${downloadStem(record.filename)}-domain-intelligence.${format}"`);
      res.setHeader('Cache-Control', 'no-store');
      return sendBuffer(res, 200, body, contentType);
    }

    if (resource === 'notes') {
      const noteId = parts[4];
      if (!noteId) {
        if (req.method !== 'POST') return methodNotAllowed(res, ['POST']);
        const input = await readJsonBody(req, 64 * 1024);
        if (!noteTargetIsValid(input.target)) throw new HttpError('note target must be domain:, ip:, host:, or finding: with a target', 'INVALID_TARGET', 400);
        if (typeof input.text !== 'string' || !input.text.trim() || input.text.length > 20_000) throw new HttpError('note text must be 1-20000 characters', 'INVALID_NOTE', 400);
        const result = store.getResult(id);
        const note = result.db.createNote(input.target, input.text, Date.now());
        return sendJson(res, 201, { note });
      }
      if (!['PUT', 'DELETE'].includes(req.method)) return methodNotAllowed(res, ['PUT', 'DELETE']);
      const result = store.getResult(id);
      if (req.method === 'DELETE') {
        if (!result.db.deleteNote(noteId)) throw new HttpError('note not found', 'NOTE_NOT_FOUND', 404);
        return sendJson(res, 200, { ok: true });
      }
      const input = await readJsonBody(req, 64 * 1024);
      if (typeof input.text !== 'string' || !input.text.trim() || input.text.length > 20_000) throw new HttpError('note text must be 1-20000 characters', 'INVALID_NOTE', 400);
      try {
        const note = result.db.updateNote(noteId, input.text, Date.now());
        return sendJson(res, 200, { note });
      } catch (error) {
        if (/not found/.test(error.message)) throw new HttpError('note not found', 'NOTE_NOT_FOUND', 404);
        throw error;
      }
    }

    if (resource === 'tags') {
      const tagId = parts[4];
      if (!tagId) {
        if (req.method !== 'POST') return methodNotAllowed(res, ['POST']);
        const input = await readJsonBody(req, 64 * 1024);
        if (!noteTargetIsValid(input.target)) throw new HttpError('tag target must be domain:, ip:, host:, or finding: with a target', 'INVALID_TARGET', 400);
        if (!tagValueIsValid(input.value)) throw new HttpError('tag value must be 1-120 characters', 'INVALID_TAG', 400);
        const tag = store.getResult(id).db.applyTag(input.target, input.value.trim());
        return sendJson(res, 201, { tag });
      }
      if (req.method !== 'DELETE') return methodNotAllowed(res, ['DELETE']);
      const removed = store.getResult(id).db.removeTag(tagId);
      if (!removed) throw new HttpError('tag not found', 'TAG_NOT_FOUND', 404);
      return sendJson(res, 200, { ok: true });
    }

    if (resource === 'mappings') {
      if (req.method !== 'POST') return methodNotAllowed(res, ['POST']);
      const input = await readJsonBody(req, 64 * 1024);
      const normalized = normalizeDomain(input.domain);
      if (normalized.error) throw new HttpError(`domain is invalid: ${normalized.error.reason}`, 'INVALID_DOMAIN', 400);
      if (!isIpLiteral(input.ipAddress)) throw new HttpError('ipAddress must be an IPv4 or IPv6 literal', 'INVALID_IP', 400);
      const result = store.getResult(id);
      let mapping;
      try {
        mapping = result.db.addUserMapping(normalized.value, String(input.ipAddress));
      } catch (error) {
        throw new HttpError(error.message, 'MAPPING_FAILED', 400);
      }
      return sendJson(res, 201, {
        mapping: publicMapping(result.db, mapping),
        investigation: investigationView(result.db, normalized.value.canonical)
      });
    }

    if (req.method !== 'GET') return methodNotAllowed(res, ['GET']);
    if (resource === 'dashboard') return sendJson(res, 200, dashboardView(store.getResult(id).db, url.searchParams, store.meta(id)));
    if (resource === 'packets') {
      const packetNumber = parts[4];
      if (packetNumber) {
        if (!/^\d+$/.test(packetNumber)) throw new HttpError('packet number must be an integer', 'INVALID_PACKET', 400);
        const detail = packetDetailView(store.getResult(id).db, Number(packetNumber));
        if (!detail) throw new HttpError('packet not found', 'PACKET_NOT_FOUND', 404);
        return sendJson(res, 200, detail);
      }
      return sendJson(res, 200, packetsView(store.getResult(id).db, url.searchParams));
    }
    if (resource === 'domains') {
      if (parts[4] == null) {
        if (req.method !== 'GET') return methodNotAllowed(res, ['GET']);
        return sendJson(res, 200, domainsIndexView(store.getResult(id).db, url.searchParams));
      }
      const domain = decodeSegment(parts[4] ?? '');
      if (!domain) throw new HttpError('domain is required');
      return sendJson(res, 200, investigationView(store.getResult(id).db, domain));
    }
    if (resource === 'hosts') return sendJson(res, 200, hostsView(store.getResult(id).db));
    if (resource === 'activity') return sendJson(res, 200, storylineView(store.getResult(id).db));
    if (resource === 'graph') return sendJson(res, 200, graphView(store.getResult(id).db, url.searchParams));
    if (resource === 'findings') return sendJson(res, 200, findingsView(store.getResult(id).db, url.searchParams));
    if (resource === 'settings') {
      return sendJson(res, 200, {
        current: store.meta(id).settings,
        future: settingsStore.public(),
        notice: 'Analysis results are immutable. These settings apply only to future imports.'
      });
    }
    throw new HttpError('unknown session resource', 'NOT_FOUND', 404);
  }

  return async function handler(req, res) {
    setSecurityHeaders(res);
    try {
      if (!isLocalHost(req.headers.host)) return sendError(res, 403, 'INVALID_HOST', 'Host header must be localhost or 127.0.0.1');
      if (req.method === 'OPTIONS') return sendError(res, 405, 'METHOD_NOT_ALLOWED', 'CORS preflight is not supported');

      let url;
      try { url = new URL(req.url, `http://${req.headers.host ?? 'localhost'}`); } catch { throw new HttpError('invalid request URL'); }
      const pathname = url.pathname;

      const stateChanging = ['POST', 'PUT', 'DELETE', 'PATCH'].includes(req.method);
      if (stateChanging) {
        if (!isAllowedOrigin(req.headers.origin, getPort())) throw new HttpError('origin is not allowed', 'INVALID_ORIGIN', 403);
        const site = req.headers['sec-fetch-site'];
        if (site && site !== 'same-origin' && site !== 'none') throw new HttpError('cross-site request rejected', 'CROSS_SITE', 403);
        if (!sameToken(req.headers['x-packetscope-token'], token)) throw new HttpError('missing or invalid session token', 'INVALID_TOKEN', 403);
      }

      if (pathname === '/' || pathname === '/index.html') {
        if (req.method !== 'GET') return methodNotAllowed(res, ['GET']);
        return await serveIndex(res);
      }

      if (!pathname.startsWith('/api/')) {
        if (req.method !== 'GET') return methodNotAllowed(res, ['GET']);
        return await serveStatic(res, pathname);
      }

      const parts = pathname.split('/').filter(Boolean);
      if (parts[1] === 'health') {
        if (req.method !== 'GET') return methodNotAllowed(res, ['GET']);
        return sendJson(res, 200, { ok: true, name: 'packetscope-domain-intelligence', version });
      }
      if (parts[1] === 'bootstrap') {
        if (req.method !== 'GET') return methodNotAllowed(res, ['GET']);
        return sendJson(res, 200, {
          version,
          analyses: store.list(),
          settings: settingsStore.public(),
          glossary: tooltips(),
          limits: { maxUploadBytes }
        });
      }
      if (parts[1] === 'settings') {
        if (req.method === 'GET') return sendJson(res, 200, settingsStore.public());
        if (req.method === 'POST') {
          const input = await readJsonBody(req, 2 * 1024 * 1024);
          const updated = settingsStore.update(input);
          store.config = settingsStore.config();
          return sendJson(res, 200, { settings: updated, appliesTo: 'future analyses' });
        }
        return methodNotAllowed(res, ['GET', 'POST']);
      }
      if (parts[1] === 'analyses') {
        const id = parts[2];
        if (!id) {
          if (req.method === 'GET') return sendJson(res, 200, { analyses: store.list() });
          if (req.method === 'POST') return await handleAnalysisUpload(req, res, req.headers['x-packetscope-filename']);
          return methodNotAllowed(res, ['GET', 'POST']);
        }
        if (parts[3] === 'cancel') {
          if (req.method !== 'POST') return methodNotAllowed(res, ['POST']);
          let reason = 'analysis cancelled by the analyst';
          if (req.headers['content-length'] && Number(req.headers['content-length']) > 0) {
            const input = await readJsonBody(req, 16 * 1024);
            if (typeof input.reason === 'string' && input.reason.trim()) reason = input.reason.trim().slice(0, 300);
          }
          return sendJson(res, 200, store.cancel(id, reason));
        }
        if (req.method === 'GET') return sendJson(res, 200, store.getAnalysis(id));
        if (req.method === 'DELETE') {
          const removed = store.remove(id);
          if (!removed) throw new SessionError(`analysis ${id} not found`);
          return sendJson(res, 200, { ok: true });
        }
        return methodNotAllowed(res, ['GET', 'DELETE']);
      }
      if (parts[1] === 'sessions') return await handleSessionRoute(req, res, parts, url);
      throw new HttpError('API route not found', 'NOT_FOUND', 404);
    } catch (error) {
      if (res.headersSent) {
        try { res.destroy(); } catch { /* ignore */ }
        return;
      }
      if (error instanceof HttpError || error instanceof UploadError || error instanceof StaticError || error instanceof SessionError) {
        return sendError(res, error.status ?? 400, error.code ?? 'ERROR', error.message);
      }
      if (error?.code === 'INVALID_SETTINGS') return sendError(res, 400, error.code, error.message);
      if (error?.name === 'AbortError' || error?.code === 'ECONNRESET') return sendError(res, 400, 'REQUEST_ABORTED', 'request was aborted');
      return sendError(res, 500, 'INTERNAL_ERROR', 'the local PacketScope server could not complete the request');
    }
  };
}
