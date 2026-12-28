import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { readFileSync, readdirSync, rmSync } from 'node:fs';
import { mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { exportCsv, exportHtml, exportJson, exportPdf } from '../src/export.js';
import { createPacketScopeServer } from '../src/ui-server/server.js';
import { resolveStatic, StaticError } from '../src/ui-server/static.js';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const fixture = readFileSync(join(root, 'fixtures', 'app-dashboard.pcap'));
const DEFAULT_CIDRS = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7'];
const DEFAULT_DOH = ['1.1.1.1', '8.8.8.8', '9.9.9.9'];

async function startServer(options = {}) {
  const tempRoot = await mkdtemp(join(tmpdir(), 'packetscope-server-test-'));
  const server = await createPacketScopeServer({ tempRoot, ...options });
  await server.start();
  return { server, tempRoot };
}

async function stopServer(context) {
  try {
    await context.server.close();
  } finally {
    rmSync(context.tempRoot, { recursive: true, force: true });
  }
}

function rawRequest(server, { method = 'GET', path = '/', headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const request = http.request({
      host: '127.0.0.1',
      port: server.port,
      method,
      path,
      headers
    }, response => {
      const chunks = [];
      response.on('data', chunk => chunks.push(chunk));
      response.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = JSON.parse(text); } catch { /* non-JSON body */ }
        resolve({ status: response.statusCode, headers: response.headers, text, json });
      });
    });
    request.on('error', reject);
    if (body) request.write(body);
    request.end();
  });
}

async function api(server, path, {
  method = 'GET', token = true, origin = true, headers = {}, body = null
} = {}) {
  const requestHeaders = { ...headers };
  if (token) requestHeaders['x-packetscope-token'] ??= server.token;
  if (origin && !['GET', 'HEAD'].includes(method)) requestHeaders.origin ??= server.url;
  let payload = body;
  if (body != null && !Buffer.isBuffer(body)) {
    requestHeaders['content-type'] ??= 'application/json';
    payload = JSON.stringify(body);
  } else if (Buffer.isBuffer(body)) {
    requestHeaders['content-type'] ??= 'application/octet-stream';
  }
  const response = await fetch(`${server.url}${path}`, { method, headers: requestHeaders, body: payload });
  const text = await response.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* non-JSON body */ }
  return { status: response.status, headers: response.headers, text, json };
}

async function upload(server, filename, bytes) {
  return api(server, '/api/analyses', {
    method: 'POST',
    headers: { 'x-packetscope-filename': filename },
    body: bytes
  });
}

async function waitForAnalysis(server, id, timeoutMs = 20_000) {
  const started = Date.now();
  for (;;) {
    const response = await api(server, `/api/analyses/${id}`);
    assert.equal(response.status, 200);
    if (['complete', 'failed', 'cancelled'].includes(response.json.status)) return response.json;
    if (Date.now() - started > timeoutMs) throw new Error(`analysis ${id} did not finish within ${timeoutMs} ms`);
    await new Promise(resolve => setTimeout(resolve, 10));
  }
}

async function completedSession(server, filename = 'app-dashboard.pcap', bytes = fixture) {
  const created = await upload(server, filename, bytes);
  assert.equal(created.status, 201, created.text);
  const analysis = await waitForAnalysis(server, created.json.id);
  assert.equal(analysis.status, 'complete', JSON.stringify(analysis.error));
  return { id: created.json.id, analysis, db: server.store.getResult(created.json.id).db };
}

function independentlyExpectedDashboard(db) {
  const mappings = [...(db.mappings?.values?.() ?? db.mappings ?? [])];
  const domains = new Set();
  for (const mapping of mappings) if (mapping.domain?.canonical) domains.add(mapping.domain.canonical);
  for (const attribution of db.flowAttributions ?? []) if (attribution.domain?.canonical) domains.add(attribution.domain.canonical);
  const hosts = new Set();
  for (const flow of db.flows ?? []) if (flow.internalHost) hosts.add(flow.internalHost);
  for (const attribution of db.flowAttributions ?? []) if (attribution.internalHost) hosts.add(attribution.internalHost);
  for (const row of db.packetRows ?? []) if (row.internalHost) hosts.add(row.internalHost);
  for (const mapping of mappings) for (const host of mapping.internalHosts ?? []) if (host) hosts.add(host);
  const timestamps = (db.packetRows ?? []).map(row => row.timestamp ?? row.captureTimestamp).filter(value => value != null);
  return {
    totalPacketCount: (db.packetRows ?? []).length,
    totalUniqueInternalHosts: hosts.size,
    totalUniqueDomains: domains.size,
    totalMappings: mappings.length,
    totalFlowAttributions: (db.flowAttributions ?? []).length,
    firstTimestamp: timestamps.length ? Math.min(...timestamps) : null,
    lastTimestamp: timestamps.length ? Math.max(...timestamps) : null,
    findings: (db.findings ?? []).length,
    dnsHealth: {
      nxdomain: (db.dns ?? []).filter(item => item.responseCode === 'NXDOMAIN').length,
      servfail: (db.dns ?? []).filter(item => item.responseCode === 'SERVFAIL').length,
      unanswered: (db.dns ?? []).filter(item => item.flags?.unanswered).length,
      unsolicited: (db.dns ?? []).filter(item => item.flags?.unsolicited).length,
      totalQueries: (db.dns ?? []).filter(item => item.queryEvidence || item.rawQueryBytes || item.queryTimestamp != null).length,
      totalResponses: (db.dns ?? []).filter(item => item.responseTimestamp != null).length
    }
  };
}

test('server serves the client with strict security headers and default settings', async () => {
  const context = await startServer();
  try {
    const index = await api(context.server, '/');
    assert.equal(index.status, 200);
    assert.match(index.headers.get('content-type'), /text\/html/);
    const csp = index.headers.get('content-security-policy');
    assert.match(csp, /script-src 'self'/);
    assert.match(csp, /style-src 'self'/);
    assert.doesNotMatch(csp, /unsafe-inline|unsafe-eval/);
    assert.equal(index.headers.get('x-frame-options'), 'DENY');
    assert.equal(index.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(index.headers.get('referrer-policy'), 'no-referrer');
    assert.ok(index.text.includes(context.server.token), 'bootstrap token must be injected');
    assert.ok(!index.text.includes('__PACKETSCOPE_TOKEN__'), 'token placeholder must not be served');

    const css = await api(context.server, '/styles.css');
    assert.equal(css.status, 200);
    assert.match(css.headers.get('content-type'), /text\/css/);
    assert.match(css.text, /:root/);

    const health = await api(context.server, '/api/health');
    assert.deepEqual(health.json, { ok: true, name: 'packetscope-domain-intelligence', version: '0.1.0' });

    const bootstrap = await api(context.server, '/api/bootstrap');
    assert.equal(bootstrap.status, 200);
    assert.deepEqual(bootstrap.json.settings.internalCIDR, DEFAULT_CIDRS);
    assert.deepEqual(bootstrap.json.settings.knownDohResolvers, DEFAULT_DOH);
    assert.equal(bootstrap.json.limits.maxUploadBytes, 1024 * 1024 * 1024);
    assert.ok(bootstrap.json.glossary && Object.keys(bootstrap.json.glossary).length > 0);
    assert.deepEqual(bootstrap.json.analyses, []);
  } finally {
    await stopServer(context);
  }
});

test('server rejects non-local Host headers, origins, and missing or wrong tokens', async () => {
  const context = await startServer();
  try {
    const evilHost = await rawRequest(context.server, { headers: { host: `evil.example:${context.server.port}` } });
    assert.equal(evilHost.status, 403);
    assert.equal(evilHost.json.error.code, 'INVALID_HOST');

    const noToken = await api(context.server, '/api/settings', { method: 'POST', token: false, body: {} });
    assert.equal(noToken.status, 403);
    assert.equal(noToken.json.error.code, 'INVALID_TOKEN');

    const wrongToken = await api(context.server, '/api/settings', {
      method: 'POST', token: false, headers: { 'x-packetscope-token': 'wrong' }, body: {}
    });
    assert.equal(wrongToken.status, 403);
    assert.equal(wrongToken.json.error.code, 'INVALID_TOKEN');

    const badOrigin = await api(context.server, '/api/settings', {
      method: 'POST', headers: { origin: 'http://evil.example' }, body: {}
    });
    assert.equal(badOrigin.status, 403);
    assert.equal(badOrigin.json.error.code, 'INVALID_ORIGIN');

    const crossSite = await api(context.server, '/api/settings', {
      method: 'POST', headers: { 'sec-fetch-site': 'cross-site' }, body: {}
    });
    assert.equal(crossSite.status, 403);
    assert.equal(crossSite.json.error.code, 'CROSS_SITE');

    const options = await api(context.server, '/api/settings', { method: 'OPTIONS' });
    assert.equal(options.status, 405);
    assert.equal(options.json.error.code, 'METHOD_NOT_ALLOWED');

    const valid = await api(context.server, '/api/settings', { method: 'POST', body: {} });
    assert.equal(valid.status, 200);
    assert.equal(valid.json.appliesTo, 'future analyses');
  } finally {
    await stopServer(context);
  }
});

test('settings validation rejects malformed CIDRs and resolver IPs and keeps analysis config immutable', async () => {
  const context = await startServer();
  try {
    const defaults = await api(context.server, '/api/settings');
    assert.deepEqual(defaults.json.internalCIDR, DEFAULT_CIDRS);
    assert.deepEqual(defaults.json.knownDohResolvers, DEFAULT_DOH);

    const badCidr = await api(context.server, '/api/settings', {
      method: 'POST', body: { internalCIDR: ['10.0.0.0/33'] }
    });
    assert.equal(badCidr.status, 400);
    assert.equal(badCidr.json.error.code, 'INVALID_SETTINGS');

    const badResolver = await api(context.server, '/api/settings', {
      method: 'POST', body: { knownDohResolvers: ['not-an-ip'] }
    });
    assert.equal(badResolver.status, 400);
    assert.equal(badResolver.json.error.code, 'INVALID_SETTINGS');

    const { id } = await completedSession(context.server);
    const before = await api(context.server, `/api/sessions/${id}/dashboard`);
    const sessionSettings = await api(context.server, `/api/sessions/${id}/settings`);
    assert.equal(sessionSettings.status, 200);
    assert.deepEqual(sessionSettings.json.current.internalCIDR, DEFAULT_CIDRS);
    assert.deepEqual(sessionSettings.json.current.knownDohResolvers, DEFAULT_DOH);

    const updated = await api(context.server, '/api/settings', {
      method: 'POST',
      body: { internalCIDR: ['192.168.0.0/16'], knownDohResolvers: ['1.1.1.1'] }
    });
    assert.equal(updated.status, 200);
    assert.deepEqual(updated.json.settings.internalCIDR, ['192.168.0.0/16']);
    assert.deepEqual(updated.json.settings.knownDohResolvers, ['1.1.1.1']);

    const after = await api(context.server, `/api/sessions/${id}/dashboard`);
    assert.deepEqual(after.json, before.json, 'changing future settings must not change a completed analysis');
    const sessionAfter = await api(context.server, `/api/sessions/${id}/settings`);
    assert.deepEqual(sessionAfter.json.current.internalCIDR, DEFAULT_CIDRS);
    assert.deepEqual(sessionAfter.json.current.knownDohResolvers, DEFAULT_DOH);
    assert.deepEqual(sessionAfter.json.future.internalCIDR, ['192.168.0.0/16']);

    const bootstrap = await api(context.server, '/api/bootstrap');
    assert.deepEqual(bootstrap.json.settings.internalCIDR, ['192.168.0.0/16']);
    assert.deepEqual(bootstrap.json.settings.knownDohResolvers, ['1.1.1.1']);
  } finally {
    await stopServer(context);
  }
});

test('upload validation rejects missing, path-bearing, empty, non-capture, and oversized files', async () => {
  const context = await startServer();
  const small = await startServer({ maxUploadBytes: 64 });
  try {
    const missingName = await api(context.server, '/api/analyses', { method: 'POST', body: Buffer.alloc(0) });
    assert.equal(missingName.status, 400);
    assert.match(missingName.json.error.message, /filename is required/);

    const traversalName = await upload(context.server, '..%2Fevil.pcap', fixture);
    assert.equal(traversalName.status, 400);
    assert.match(traversalName.json.error.message, /must not contain a path/);

    const badExtension = await upload(context.server, 'evil.exe', fixture);
    assert.equal(badExtension.status, 400);

    const empty = await upload(context.server, 'empty.pcap', Buffer.alloc(0));
    assert.equal(empty.status, 400);
    assert.match(empty.json.error.message, /empty/);

    const notCapture = await upload(context.server, 'notes.pcap', Buffer.from('this is not a pcap file'));
    assert.equal(notCapture.status, 400);
    assert.match(notCapture.json.error.message, /not a PCAP/);

    const tooLarge = await upload(small.server, 'big.pcap', Buffer.alloc(1024));
    assert.equal(tooLarge.status, 413);
    assert.equal(tooLarge.json.error.code, 'UPLOAD_TOO_LARGE');

    assert.deepEqual(readdirSync(context.tempRoot), [], 'failed uploads must not leave files');
    assert.deepEqual(readdirSync(small.tempRoot), [], 'oversized uploads must not leave files');
  } finally {
    await stopServer(context);
    await stopServer(small);
  }
});

test('static serving rejects traversal, backslashes, hidden files, and unsupported types', async () => {
  const context = await startServer();
  try {
    const encodedBackslash = await rawRequest(context.server, { path: '/..%5Cpackage.json' });
    assert.equal(encodedBackslash.status, 400);
    assert.equal(encodedBackslash.json.error.code, 'INVALID_PATH');

    assert.throws(() => resolveStatic(context.server.clientRoot, '/../package.json'),
      error => error instanceof StaticError && error.status === 400);
    assert.throws(() => resolveStatic(context.server.clientRoot, '/.hidden/file.js'),
      error => error instanceof StaticError && error.status === 404);
    assert.throws(() => resolveStatic(context.server.clientRoot, '/package.json'),
      error => error instanceof StaticError && error.status === 404);
  } finally {
    await stopServer(context);
  }
});

test('dashboard, packets, domains, hosts, graph, findings, and packet detail project the same capture', async () => {
  const context = await startServer();
  try {
    const { id, analysis, db } = await completedSession(context.server);
    assert.equal(analysis.summary.packetCount, 3);
    assert.equal(analysis.summary.domainRecords, 2);
    assert.equal(analysis.summary.findings, 1);
    assert.equal(analysis.summary.flows, 2);
    const expected = independentlyExpectedDashboard(db);

    const dashboard = await api(context.server, `/api/sessions/${id}/dashboard`);
    assert.equal(dashboard.status, 200);
    assert.equal(dashboard.json.summary.totalPacketCount, expected.totalPacketCount);
    assert.equal(dashboard.json.summary.totalUniqueInternalHosts, expected.totalUniqueInternalHosts);
    assert.equal(dashboard.json.summary.totalUniqueDomains, expected.totalUniqueDomains);
    assert.equal(dashboard.json.summary.totalMappings, expected.totalMappings);
    assert.equal(dashboard.json.summary.totalFlowAttributions, expected.totalFlowAttributions);
    assert.equal(dashboard.json.timeRange.start, expected.firstTimestamp);
    assert.equal(dashboard.json.timeRange.end, expected.lastTimestamp);
    assert.deepEqual(dashboard.json.dnsHealth, expected.dnsHealth);
    assert.equal(dashboard.json.findingsSummary.total, expected.findings);
    assert.equal(dashboard.json.findingsSummary.allIndicatorOnly, true);
    assert.equal(dashboard.json.encryptedDns, null, 'plain DNS to a preloaded DoH resolver must not look encrypted');
    assert.ok(!dashboard.json.notices.some(notice => /no internal CIDR/i.test(notice)));
    assert.equal(dashboard.json.perProtocolStats.reduce((sum, item) => sum + item.packetCount, 0), expected.totalPacketCount);

    const firstTimestamp = expected.firstTimestamp;
    const atFirst = await api(context.server, `/api/sessions/${id}/dashboard?start=${firstTimestamp}&end=${firstTimestamp}`);
    const independentFirstCount = db.packetRows.filter(row => (row.timestamp ?? row.captureTimestamp) === firstTimestamp).length;
    assert.equal(atFirst.json.summary.totalPacketCount, independentFirstCount);

    const packets = await api(context.server, `/api/sessions/${id}/packets?size=500`);
    assert.equal(packets.status, 200);
    assert.equal(packets.json.total, db.packetRows.length);
    assert.equal(packets.json.rows.length, db.packetRows.length);
    assert.ok(packets.json.rows.every(row => typeof row.packetNumber === 'number'));

    const unverifiedRows = db.packetRows.filter(row => !row.domain || row.domainConfidence === 'Unverified');
    const unverified = await api(context.server, `/api/sessions/${id}/packets?confidenceClass=Unverified&size=500`);
    assert.equal(unverified.status, 200);
    assert.equal(unverified.json.total, unverifiedRows.length);
    assert.ok(unverified.json.rows.every(row => !row.domain || row.domainConfidence === 'Unverified'));

    const domains = await api(context.server, `/api/sessions/${id}/domains`);
    assert.equal(domains.status, 200);
    assert.equal(domains.json.total, expected.totalUniqueDomains);
    assert.ok(domains.json.domains.every(entry => entry.domain?.canonical));
    const firstDomain = domains.json.domains[0].domain.canonical;

    const investigation = await api(context.server, `/api/sessions/${id}/domains/${encodeURIComponent(firstDomain)}`);
    assert.equal(investigation.status, 200);
    assert.equal(investigation.json.domain.canonical, firstDomain);
    assert.ok(Array.isArray(investigation.json.mappings));
    assert.equal(investigation.json.navigation.showPackets.domain, firstDomain);

    const hosts = await api(context.server, `/api/sessions/${id}/hosts`);
    assert.equal(hosts.status, 200);
    assert.ok(hosts.json.hosts.length >= 1);
    for (const host of hosts.json.hosts) {
      assert.ok(host.domains.every(entry => entry.domain?.canonical), 'host rows must not contain blank domain links');
    }

    const graph = await api(context.server, `/api/sessions/${id}/graph`);
    assert.equal(graph.status, 200);
    assert.ok(Array.isArray(graph.json.nodes));
    assert.ok(Array.isArray(graph.json.edges));

    const findings = await api(context.server, `/api/sessions/${id}/findings`);
    assert.equal(findings.status, 200);
    assert.equal(findings.json.total, expected.findings);
    assert.equal(findings.json.allIndicatorOnly, true);
    assert.equal(findings.json.findings[0].isIndicatorOnly, true);
    assert.ok(findings.json.findings[0].plainEnglish);

    const packetNumber = db.packetRows[0].packetNumber;
    const detail = await api(context.server, `/api/sessions/${id}/packets/${packetNumber}`);
    assert.equal(detail.status, 200);
    assert.equal(detail.json.packet.packetNumber, packetNumber);
    assert.ok(detail.json.observations && detail.json.evidenceRefs);

    const invalidPacket = await api(context.server, `/api/sessions/${id}/packets/not-a-number`);
    assert.equal(invalidPacket.status, 400);
    const missingPacket = await api(context.server, `/api/sessions/${id}/packets/999999`);
    assert.equal(missingPacket.status, 404);

    const missing = await api(context.server, '/api/sessions/a999/dashboard');
    assert.equal(missing.status, 404);
    const incomplete = await api(context.server, '/api/sessions/a999');
    assert.equal(incomplete.status, 404);
  } finally {
    await stopServer(context);
  }
});

test('notes, tags, user mappings, and exports preserve analyst context', async () => {
  const context = await startServer();
  try {
    const { id, db } = await completedSession(context.server);
    const domain = [...db.mappings.values()][0].domain.canonical;
    const target = `domain:${domain}`;

    const invalidNote = await api(context.server, `/api/sessions/${id}/notes`, {
      method: 'POST', body: { target: 'nonsense', text: 'x' }
    });
    assert.equal(invalidNote.status, 400);
    assert.equal(invalidNote.json.error.code, 'INVALID_TARGET');

    const created = await api(context.server, `/api/sessions/${id}/notes`, {
      method: 'POST', body: { target, text: 'checked with asset inventory' }
    });
    assert.equal(created.status, 201);
    const noteId = created.json.note.id;

    const updated = await api(context.server, `/api/sessions/${id}/notes/${noteId}`, {
      method: 'PUT', body: { text: 'checked with asset inventory and owner' }
    });
    assert.equal(updated.status, 200);
    assert.match(updated.json.note.text, /owner/);

    const tag = await api(context.server, `/api/sessions/${id}/tags`, {
      method: 'POST', body: { target, value: 'reviewed' }
    });
    assert.equal(tag.status, 201);
    const tagId = tag.json.tag.id;

    const invalidMapping = await api(context.server, `/api/sessions/${id}/mappings`, {
      method: 'POST', body: { domain: 'user-added.example', ipAddress: 'not-an-ip' }
    });
    assert.equal(invalidMapping.status, 400);
    assert.equal(invalidMapping.json.error.code, 'INVALID_IP');

    const mapping = await api(context.server, `/api/sessions/${id}/mappings`, {
      method: 'POST', body: { domain: 'User-Added.Example.', ipAddress: '203.0.113.9' }
    });
    assert.equal(mapping.status, 201);
    assert.equal(mapping.json.mapping.domain.canonical, 'user-added.example');
    assert.equal(mapping.json.mapping.isUserCreated, true);
    assert.ok(mapping.json.investigation.userCreatedMappings.some(item => item.domain.canonical === 'user-added.example'));

    const json = await api(context.server, `/api/sessions/${id}/export/json`);
    assert.equal(json.status, 200);
    assert.match(json.headers.get('content-type'), /application\/json/);
    assert.match(json.headers.get('content-disposition'), /attachment/);
    const exported = JSON.parse(json.text);
    assert.deepEqual(exported, JSON.parse(JSON.stringify(exportJson(db))));
    assert.equal(exported.format, 'packetscope-domain-intelligence');
    assert.equal(exported.analysis.captureFileName, 'app-dashboard.pcap');
    assert.match(exported.analysis.captureSha256, /^[a-f0-9]{64}$/);
    assert.equal(exported.mappings.length, db.mappings.size);
    assert.equal(exported.flowAttributions.length, db.flowAttributions.length);
    assert.ok(exported.findings.every(finding => finding.indicatorLabel === 'Indicator for analyst review'));
    assert.ok(exported.mappings.some(item => item.isUserCreated && item.domain.canonical === 'user-added.example'));

    const csv = await api(context.server, `/api/sessions/${id}/export/csv`);
    assert.equal(csv.status, 200);
    assert.equal(csv.text, exportCsv(db));
    assert.match(csv.text, /canonicalDomain/);
    assert.match(csv.text, new RegExp(domain.replace(/\./g, '\\.')));

    const html = await api(context.server, `/api/sessions/${id}/export/html`);
    assert.equal(html.status, 200);
    assert.match(html.headers.get('content-security-policy'), /default-src 'none'/);
    assert.equal(html.text, exportHtml(db));

    const pdf = await api(context.server, `/api/sessions/${id}/export/pdf`);
    assert.equal(pdf.status, 200);
    assert.match(pdf.headers.get('content-type'), /application\/pdf/);
    assert.ok(pdf.text.startsWith('%PDF'), 'PDF export must be a real PDF');
    assert.ok(pdf.text.length > exportPdf(db).length / 2);

    const badFormat = await api(context.server, `/api/sessions/${id}/export/xml`);
    assert.equal(badFormat.status, 400);

    const deletedTag = await api(context.server, `/api/sessions/${id}/tags/${tagId}`, { method: 'DELETE' });
    assert.equal(deletedTag.status, 200);
    const deletedNote = await api(context.server, `/api/sessions/${id}/notes/${noteId}`, { method: 'DELETE' });
    assert.equal(deletedNote.status, 200);
    assert.equal(db.notes.some(note => note.id === noteId), false, 'the analyst note was deleted');
    assert.equal(db.notes.some(note => note.targetId === target), false, 'no analyst note remains on the target');
    assert.equal(db.tags.length, 0);
  } finally {
    await stopServer(context);
  }
});

test('completed uploads remove their temporary capture files', async () => {
  const context = await startServer();
  try {
    await completedSession(context.server);
    const remaining = readdirSync(context.tempRoot);
    assert.deepEqual(remaining, [], `temporary upload files should be deleted, found: ${remaining.join(', ')}`);
  } finally {
    await stopServer(context);
  }
});
