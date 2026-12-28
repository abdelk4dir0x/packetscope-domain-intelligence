export class ApiError extends Error {
  constructor(message, { status = 0, code = 'NETWORK_ERROR', details = null } = {}) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export function readToken() {
  if (typeof document === 'undefined') return null;
  const node = document.querySelector('meta[name="packetscope-token"]');
  return node?.getAttribute('content') ?? null;
}

async function parseResponse(response) {
  const type = response.headers.get('content-type') ?? '';
  let payload = null;
  if (type.includes('application/json')) {
    try { payload = await response.json(); } catch { payload = null; }
  } else {
    payload = await response.text();
  }
  if (!response.ok) {
    const error = payload?.error ?? null;
    throw new ApiError(error?.message ?? `request failed (${response.status})`, {
      status: response.status,
      code: error?.code ?? 'HTTP_ERROR',
      details: payload
    });
  }
  return payload;
}

function delay(milliseconds, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      const error = new Error('request aborted');
      error.name = 'AbortError';
      reject(error);
      return;
    }
    const timer = setTimeout(resolve, milliseconds);
    signal?.addEventListener('abort', () => {
      clearTimeout(timer);
      const error = new Error('request aborted');
      error.name = 'AbortError';
      reject(error);
    }, { once: true });
  });
}

export function createApi({ token = readToken(), base = '' } = {}) {
  async function request(path, { method = 'GET', body, headers = {}, signal } = {}) {
    const requestHeaders = { Accept: 'application/json', ...headers };
    const options = { method, headers: requestHeaders, cache: 'no-store', credentials: 'same-origin', signal };
    if (body !== undefined) {
      requestHeaders['Content-Type'] = 'application/json';
      options.body = JSON.stringify(body);
    }
    if (method !== 'GET' && method !== 'HEAD') {
      if (!token) throw new ApiError('the session token is missing; reload the local application', { code: 'MISSING_TOKEN' });
      requestHeaders['X-PacketScope-Token'] = token;
    }
    let response;
    try {
      response = await fetch(`${base}${path}`, options);
    } catch (error) {
      if (error?.name === 'AbortError') throw error;
      throw new ApiError('the local PacketScope server is not reachable', { code: 'SERVER_UNREACHABLE' });
    }
    return parseResponse(response);
  }

  return {
    token,
    request,
    bootstrap: () => request('/api/bootstrap'),
    health: () => request('/api/health'),
    analyses: () => request('/api/analyses'),
    analysis: id => request(`/api/analyses/${encodeURIComponent(id)}`),
    cancelAnalysis: (id, reason = 'analysis cancelled by the analyst') =>
      request(`/api/analyses/${encodeURIComponent(id)}/cancel`, { method: 'POST', body: { reason } }),
    deleteAnalysis: id => request(`/api/analyses/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    settings: () => request('/api/settings'),
    updateSettings: settings => request('/api/settings', { method: 'POST', body: settings }),
    meta: id => request(`/api/sessions/${encodeURIComponent(id)}/meta`),
    dashboard: (id, search = '') => request(`/api/sessions/${encodeURIComponent(id)}/dashboard${search}`),
    packets: (id, search = '') => request(`/api/sessions/${encodeURIComponent(id)}/packets${search}`),
    packet: (id, packetNumber) => request(`/api/sessions/${encodeURIComponent(id)}/packets/${encodeURIComponent(packetNumber)}`),
    domains: (id, search = '') => request(`/api/sessions/${encodeURIComponent(id)}/domains${search}`),
    domain: (id, domain, search = '') =>
      request(`/api/sessions/${encodeURIComponent(id)}/domains/${encodeURIComponent(domain)}${search}`),
    hosts: id => request(`/api/sessions/${encodeURIComponent(id)}/hosts`),
    storyline: id => request(`/api/sessions/${encodeURIComponent(id)}/activity`),
    graph: (id, search = '') => request(`/api/sessions/${encodeURIComponent(id)}/graph${search}`),
    findings: (id, search = '') => request(`/api/sessions/${encodeURIComponent(id)}/findings${search}`),
    sessionSettings: id => request(`/api/sessions/${encodeURIComponent(id)}/settings`),
    createNote: (id, target, noteText) =>
      request(`/api/sessions/${encodeURIComponent(id)}/notes`, { method: 'POST', body: { target, text: noteText } }),
    updateNote: (id, noteId, noteText) =>
      request(`/api/sessions/${encodeURIComponent(id)}/notes/${encodeURIComponent(noteId)}`, { method: 'PUT', body: { text: noteText } }),
    deleteNote: (id, noteId) =>
      request(`/api/sessions/${encodeURIComponent(id)}/notes/${encodeURIComponent(noteId)}`, { method: 'DELETE' }),
    createTag: (id, target, value) =>
      request(`/api/sessions/${encodeURIComponent(id)}/tags`, { method: 'POST', body: { target, value } }),
    deleteTag: (id, tagId) =>
      request(`/api/sessions/${encodeURIComponent(id)}/tags/${encodeURIComponent(tagId)}`, { method: 'DELETE' }),
    createMapping: (id, domain, ipAddress) =>
      request(`/api/sessions/${encodeURIComponent(id)}/mappings`, { method: 'POST', body: { domain, ipAddress } })
  };
}

export function uploadCapture(file, { token = readToken(), onProgress = null, signal = null } = {}) {
  if (!token) return Promise.reject(new ApiError('the session token is missing; reload the local application', { code: 'MISSING_TOKEN' }));
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    let settled = false;
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener('abort', onAbort);
      fn(value);
    };
    const onAbort = () => {
      try { xhr.abort(); } catch { /* ignore */ }
      const error = new Error('upload cancelled');
      error.name = 'AbortError';
      finish(reject, error);
    };
    xhr.open('POST', '/api/analyses', true);
    xhr.setRequestHeader('Accept', 'application/json');
    xhr.setRequestHeader('X-PacketScope-Token', token);
    xhr.setRequestHeader('X-PacketScope-Filename', encodeURIComponent(file.name));
    xhr.setRequestHeader('Content-Type', 'application/octet-stream');
    xhr.upload.addEventListener('progress', event => {
      if (event.lengthComputable && typeof onProgress === 'function') {
        onProgress({ loaded: event.loaded, total: event.total, fraction: event.total ? event.loaded / event.total : 0 });
      }
    });
    xhr.addEventListener('load', () => {
      let payload = null;
      try { payload = JSON.parse(xhr.responseText || '{}'); } catch { payload = null; }
      if (xhr.status >= 200 && xhr.status < 300) {
        finish(resolve, payload);
        return;
      }
      const error = payload?.error ?? {};
      finish(reject, new ApiError(error.message ?? `upload failed (${xhr.status})`, {
        status: xhr.status,
        code: error.code ?? 'UPLOAD_FAILED',
        details: payload
      }));
    });
    xhr.addEventListener('error', () => finish(reject, new ApiError('the capture upload failed', { code: 'UPLOAD_FAILED' })));
    xhr.addEventListener('abort', () => {
      const error = new Error('upload cancelled');
      error.name = 'AbortError';
      finish(reject, error);
    });
    xhr.addEventListener('timeout', () => finish(reject, new ApiError('the capture upload timed out', { code: 'UPLOAD_TIMEOUT' })));
    if (signal) {
      if (signal.aborted) { onAbort(); return; }
      signal.addEventListener('abort', onAbort, { once: true });
    }
    xhr.send(file);
  });
}

export async function pollAnalysis(api, id, { onUpdate = null, signal = null, interval = 350 } = {}) {
  for (;;) {
    const analysis = await api.analysis(id);
    if (typeof onUpdate === 'function') onUpdate(analysis);
    if (analysis.status !== 'running') return analysis;
    await delay(interval, signal);
  }
}
