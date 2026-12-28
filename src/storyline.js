/**
 * Deterministic activity storyline engine.
 *
 * The engine reads already-extracted, evidence-backed observations. It never
 * re-reads packet bytes, never calls a network service, and never guesses.
 * Every sentence is derived from an observed flow, DNS answer, HTTP request,
 * TLS/QUIC handshake, or finding, and every event retains evidence references.
 *
 * Destination rule (hard constraint): destinations are DNS names only. When no
 * DNS name was observed, the literal UNRESOLVED_DESTINATION is used. Source
 * hosts are the only IP addresses permitted in storyline output.
 */
import { isIpLiteral, normalizeIp } from './ip.js';
import { normalizeDomain, normalizeHttpHostOrNull, sanitize } from './normalize.js';
import { ConfidenceClass } from './models.js';
import {
  WEB_SERVICE, isMediaContentType, matchService, mediaKeyFor, serviceForPort
} from './services.js';
import { summarizeSmtp } from './smtp.js';
import { summarizeIrc } from './irc.js';

export const UNRESOLVED_DESTINATION = 'unresolved external destination';

export const STORYLINE_DEFAULTS = Object.freeze({
  storylineEnabled: true,
  storylineIdleGapMs: 300_000,
  storylineAggregateWindowMs: 30_000,
  storylineMaxEventsPerHost: 400,
  storylineMessageExcerpts: false,
  storylineMediaBytesThreshold: 1_048_576
});

const CONFIDENCE_RANK = Object.freeze({
  [ConfidenceClass.DIRECT]: 0,
  [ConfidenceClass.STRONG]: 1,
  [ConfidenceClass.WEAK]: 2,
  [ConfidenceClass.UNVERIFIED]: 3
});

const IPV4 = /\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b/g;
const CREDENTIAL_FIELD = /(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|authorization|bearer|cookie|session|otp|pin|credit[_-]?card|cvv|ssn)\s*[=:]/i;
const TOKEN = /[^\s,;()[\]<>]+/g;

const NARRATIVE_ORDER = Object.freeze({
  'service-open': 0,
  'security-indicator': 0,
  'page-view': 1,
  'media-play': 2,
  'media-switch': 2,
  'message-send': 3,
  'chat-activity': 3,
  'email-send': 3,
  'file-transfer': 3,
  'remote-session': 3,
  'dns-failure': 4,
  'dns-resolution': 4,
  'background-activity': 4,
  'encrypted-connection': 4,
  'connection': 5,
  'activity-summary': 6
});

function narrativeRank(event) {
  return NARRATIVE_ORDER[event.type] ?? 4;
}

const EVENT_PRIORITY = Object.freeze({
  'security-indicator': 100,
  'remote-session': 90,
  'file-transfer': 85,
  'email-send': 80,
  'message-send': 75,
  'media-switch': 70,
  'media-play': 69,
  'service-open': 60,
  'dns-failure': 55,
  'chat-activity': 50,
  'page-view': 40,
  'encrypted-connection': 35,
  'dns-resolution': 20,
  'background-activity': 15,
  'connection': 10
});

const CATEGORY_PRIORITY = Object.freeze([
  'Security indicator', 'Remote access', 'Email', 'Messaging', 'File transfer',
  'Video streaming', 'Social media', 'Music', 'Gaming', 'Web browsing',
  'Cloud storage', 'Software development', 'Search', 'VPN',
  'Software update', 'Name resolution', 'Background traffic'
]);

const CATEGORY_LABELS = Object.freeze({
  Video: 'Video streaming', Social: 'Social media', Messaging: 'Messaging',
  Email: 'Email', Cloud: 'Cloud storage', Dev: 'Software development',
  Search: 'Search', Music: 'Music', Gaming: 'Gaming', VPN: 'VPN',
  Remote: 'Remote access', File: 'File transfer', DNS: 'Name resolution',
  Web: 'Web browsing', Update: 'Software update', Ads: 'Background traffic',
  CDN: 'Background traffic', Security: 'Security indicator'
});

function categoryLabel(category) {
  return CATEGORY_LABELS[category] ?? category ?? 'Network activity';
}

function numberOption(config, key, fallback, min, max) {
  const value = Number(config?.[key]);
  return Number.isFinite(value) ? Math.min(max, Math.max(min, value)) : fallback;
}

function booleanOption(config, key, fallback) {
  const value = config?.[key];
  return typeof value === 'boolean' ? value : fallback;
}

export function optionsFromConfig(config = {}, overrides = {}) {
  const merged = { ...STORYLINE_DEFAULTS, ...config, ...overrides };
  return {
    enabled: booleanOption(merged, 'storylineEnabled', true),
    idleGapUs: numberOption(merged, 'storylineIdleGapMs', STORYLINE_DEFAULTS.storylineIdleGapMs, 1000, 86_400_000) * 1000,
    aggregateWindowUs: numberOption(merged, 'storylineAggregateWindowMs', STORYLINE_DEFAULTS.storylineAggregateWindowMs, 1000, 3_600_000) * 1000,
    maxEventsPerHost: numberOption(merged, 'storylineMaxEventsPerHost', STORYLINE_DEFAULTS.storylineMaxEventsPerHost, 10, 10_000),
    messageExcerpts: booleanOption(merged, 'storylineMessageExcerpts', false),
    mediaBytesThreshold: numberOption(merged, 'storylineMediaBytesThreshold', STORYLINE_DEFAULTS.storylineMediaBytesThreshold, 1, 1e12)
  };
}

/* -------------------------------------------------------------------------- */
/* Destination-safety helpers                                                 */
/* -------------------------------------------------------------------------- */

/** True when text contains anything shaped like an IP address. */
export function containsIpAddress(text) {
  const value = String(text ?? '');
  if (IPV4.test(value)) { IPV4.lastIndex = 0; return true; }
  IPV4.lastIndex = 0;
  let found = false;
  value.replace(TOKEN, token => {
    if (found) return token;
    const candidate = stripDecorations(token);
    if (isIpLiteral(candidate)) found = true;
    return token;
  });
  return found;
}

function stripDecorations(token) {
  let value = String(token ?? '').replace(/^[\[(<]+/, '').replace(/[\])>,.;:!?]+$/, '');
  const port = /^(.*):(\d{1,5})$/.exec(value);
  if (port && !value.includes('::')) value = port[1];
  return value.replace(/^https?:\/\//i, '').replace(/^\[/, '').replace(/\]$/, '');
}

/** Replace every IP-shaped token with the DNS-only destination placeholder. */
export function redactDestinationIps(text, sourceIp = null) {
  const original = String(text ?? '');
  if (!containsIpAddress(original)) return original;
  const source = sourceIp && isIpLiteral(sourceIp) ? normalizeIp(sourceIp) : null;
  const replaceIp = match => (source && normalizeIp(match) === source ? match : UNRESOLVED_DESTINATION);
  let value = original.replace(IPV4, replaceIp);
  value = value.replace(TOKEN, token => {
    const candidate = stripDecorations(token);
    if (!isIpLiteral(candidate)) return token;
    if (source && normalizeIp(candidate) === source) return token;
    return token.replace(candidate, UNRESOLVED_DESTINATION);
  });
  return value;
}

/** Canonical DNS name or null. IP literals and placeholders are rejected. */
export function safeDestinationName(value) {
  if (typeof value !== 'string') return null;
  const text = sanitize(value, 253).trim();
  if (!text || text === UNRESOLVED_DESTINATION) return null;
  if (isIpLiteral(text)) return null;
  const result = normalizeDomain(text);
  if (result.error || isIpLiteral(result.value.canonical)) return null;
  return result.value.canonical;
}

function destinationField(value, host) {
  const name = safeDestinationName(value);
  return name ? name : UNRESOLVED_DESTINATION;
}

function safeText(value, host, limit = 1024) {
  return redactDestinationIps(sanitize(value, limit), host);
}

/**
 * Paths are evidence, not prose. Cap their length and replace long opaque
 * tokens (base64 blobs, session identifiers) so the narrative stays readable
 * and never reproduces potentially sensitive payload material.
 */
function safePath(value, host) {
  const text = safeText(value, host, 2048);
  if (!text) return '';
  const question = text.indexOf('?');
  const pathname = question < 0 ? text : text.slice(0, question);
  const query = question < 0 ? '' : text.slice(question + 1);
  const shortName = pathname.length > 72 ? `${pathname.slice(0, 71)}…` : pathname;
  if (!query) return shortName;
  const safeQuery = query.replace(/[A-Za-z0-9_-]{40,}/g, '[opaque]')
    .replace(/([=&][^=&]{0,48})[^=&]{48,}/g, '$1…');
  return `${shortName}?${safeQuery.length > 72 ? `${safeQuery.slice(0, 71)}…` : safeQuery}`;
}

function redactDetail(value, host, depth = 0) {
  if (depth > 3) return '[truncated]';
  if (typeof value === 'string') return safeText(value, host, 512);
  if (Array.isArray(value)) return value.slice(0, 32).map(item => redactDetail(item, host, depth + 1));
  if (value && typeof value === 'object') {
    const out = {};
    for (const key of Object.keys(value).sort()) out[key] = redactDetail(value[key], host, depth + 1);
    return out;
  }
  return value;
}

/** In-place variant used after aggregation to avoid a second full clone. */
function redactDetailInPlace(value, host, depth = 0) {
  if (!value || typeof value !== 'object' || depth > 3) return value;
  if (Array.isArray(value)) {
    for (let index = 0; index < value.length; index++) {
      if (typeof value[index] === 'string') value[index] = safeText(value[index], host, 512);
      else redactDetailInPlace(value[index], host, depth + 1);
    }
    return value;
  }
  for (const key of Object.keys(value)) {
    if (typeof value[key] === 'string') value[key] = safeText(value[key], host, 512);
    else redactDetailInPlace(value[key], host, depth + 1);
  }
  return value;
}

/* -------------------------------------------------------------------------- */
/* Presentation helpers                                                       */
/* -------------------------------------------------------------------------- */

export function formatTimestamp(microseconds) {
  if (microseconds == null || !Number.isFinite(Number(microseconds))) return '--:--:--';
  const date = new Date(Math.floor(Number(microseconds) / 1000));
  if (Number.isNaN(date.getTime())) return '--:--:--';
  const pad = value => String(value).padStart(2, '0');
  return `${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())}:${pad(date.getUTCSeconds())}.${String(date.getUTCMilliseconds()).padStart(3, '0')} UTC`;
}

export function formatDuration(microseconds) {
  if (microseconds == null || !Number.isFinite(Number(microseconds)) || microseconds <= 0) return 'under 1 s';
  const seconds = Math.round(Number(microseconds) / 1_000_000);
  if (seconds < 60) return `${seconds} s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return seconds % 60 ? `${minutes} m ${seconds % 60} s` : `${minutes} m`;
  const hours = Math.floor(minutes / 60);
  return minutes % 60 ? `${hours} h ${minutes % 60} m` : `${hours} h`;
}

export function formatBytes(bytes) {
  const value = Number(bytes) || 0;
  if (value < 1024) return `${Math.round(value)} B`;
  if (value < 1024 ** 2) return `${(value / 1024).toFixed(1)} KB`;
  if (value < 1024 ** 3) return `${(value / 1024 ** 2).toFixed(1)} MB`;
  return `${(value / 1024 ** 3).toFixed(2)} GB`;
}

/* -------------------------------------------------------------------------- */
/* Indexes and destination resolution                                         */
/* -------------------------------------------------------------------------- */

function flowKey(item) {
  const part = value => value == null ? '~' : `${typeof value}:${value}`;
  return [part(item.srcIp), part(item.srcPort), part(item.dstIp), part(item.dstPort), part(item.connectionInstance ?? 0)].join('|');
}

function groupBy(items, keyOf) {
  const groups = new Map();
  for (const item of items ?? []) {
    const key = keyOf(item);
    if (key == null) continue;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(item);
  }
  return groups;
}

function timestampOf(item) {
  const value = item?.timestamp ?? item?.firstSeen ?? item?.captureTimestamp ?? item?.responseTimestamp ?? item?.queryTimestamp;
  return Number.isFinite(Number(value)) ? Number(value) : null;
}

function evidenceOf(...sources) {
  const refs = [];
  for (const source of sources) {
    const raw = source?.evidenceRefs ?? source?.evidence ?? source?.queryEvidence ?? source?.responseEvidence ?? [];
    const values = Array.isArray(raw) ? raw : [raw];
    for (const value of values.flat(4)) {
      if (value && Number.isInteger(value.packetNumber)) refs.push(value);
    }
  }
  const seen = new Set();
  return refs.filter(ref => {
    const key = `${ref.packetNumber}|${ref.byteOffset ?? 0}|${ref.captureTimestamp ?? ''}|${ref.layerOffset ?? 0}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/** Choose the strongest DNS name available for a flow's destination address. */
export function destinationForFlow(flow, indexes) {
  let best = null;
  const consider = candidate => {
    if (!candidate) return;
    if (!best || candidate.rank < best.rank
      || (candidate.rank === best.rank && candidate.name.localeCompare(best.name) < 0)) best = candidate;
  };
  // Avoid allocating a candidate object for every attribution: manifests with
  // many attributions per flow otherwise create thousands of short-lived
  // objects here. Only the current best is retained.
  for (const attribution of indexes.attributionsByFlow.get(flow.id) ?? []) {
    const domain = attribution.domain?.canonical
      ?? (typeof attribution.domain === 'string' ? attribution.domain : null);
    const name = safeDestinationName(domain);
    if (!name) continue;
    const rank = CONFIDENCE_RANK[attribution.confidenceClass] ?? 9;
    if (best && !(rank < best.rank || (rank === best.rank && name.localeCompare(best.name) < 0))) continue;
    consider({
      name,
      confidence: attribution.confidenceClass ?? ConfidenceClass.UNVERIFIED,
      basis: attribution.evidenceSourceType ?? 'DNS association',
      rank,
      sources: [attribution],
      weak: attribution.confidenceClass === ConfidenceClass.WEAK || attribution.sameIpOnly === true
    });
  }
  // A direct observation on the identical flow outranks a DNS answer.
  const key = flowKey(flow);
  for (const observation of indexes.tlsByFlow.get(key) ?? []) {
    const name = safeDestinationName(observation.sni?.name);
    if (name) consider({ name, confidence: ConfidenceClass.DIRECT, basis: observation.sni?.kind === 'Encrypted' ? 'TLS ECH outer name' : 'TLS SNI', rank: -1, sources: [observation], weak: false });
  }
  for (const observation of indexes.httpByFlow.get(key) ?? []) {
    const name = safeDestinationName(normalizeHttpHostOrNull(observation.hostValue)?.canonical);
    if (name) consider({ name, confidence: ConfidenceClass.DIRECT, basis: 'HTTP Host / :authority', rank: -1, sources: [observation], weak: false });
  }
  if (best) return best;

  const host = flow.internalHost ?? flow.srcIp;
  const answers = indexes.dnsAnswersByIp.get(flow.dstIp) ?? [];
  const preferred = answers.find(answer => answer.clientIp && answer.clientIp === host) ?? answers[0];
  if (preferred) {
    return {
      name: preferred.name,
      confidence: ConfidenceClass.WEAK,
      basis: 'DNS answer for the destination address',
      rank: 2,
      sources: [preferred.observation],
      weak: true
    };
  }
  return {
    name: UNRESOLVED_DESTINATION,
    confidence: ConfidenceClass.UNVERIFIED,
    basis: 'no DNS name observed for this destination',
    rank: 9,
    sources: [flow],
    weak: false
  };
}

function buildIndexes(db) {
  const flows = db?.flows ?? [];
  const knownHosts = new Set();
  const protocolByFlow = groupBy(db?.protocolEvents ?? [], item => item.flowId);
  const filesByFlow = groupBy(db?.files ?? [], item => item.flowId);
  const protocolFlowIds = new Set([...protocolByFlow.keys(), ...filesByFlow.keys()]);
  for (const flow of flows) for (const value of [flow.internalHost, flow.srcIp]) if (value) knownHosts.add(String(value));
  for (const observation of db?.dns ?? []) if (observation.clientIp) knownHosts.add(String(observation.clientIp));
  const attributionsByFlow = groupBy(db?.flowAttributions ?? [], item => item.flowId);
  const httpByFlow = groupBy(db?.http ?? [], flowKey);
  const responsesByFlow = groupBy(db?.httpResponses ?? [], flowKey);
  const tlsByFlow = groupBy([...(db?.tls ?? []), ...(db?.quic ?? [])], flowKey);
  const dnsAnswersByIp = new Map();
  for (const observation of db?.dns ?? []) {
    const queryName = safeDestinationName(observation.queryName?.canonical ?? observation.queryName);
    if (!queryName) continue;
    for (const record of observation.answerRecords ?? []) {
      if (!['A', 'AAAA'].includes(record.rrType) || !record.rdata || isIpLiteral(queryName)) continue;
      if (!dnsAnswersByIp.has(record.rdata)) dnsAnswersByIp.set(record.rdata, []);
      dnsAnswersByIp.get(record.rdata).push({ name: queryName, clientIp: observation.clientIp ?? null, observation });
    }
  }
  const packetHost = new Map();
  const flowByPacketNumber = new Map();
  for (const row of db?.packetRows ?? []) {
    if (row?.packetNumber == null) continue;
    if (row.internalHost) packetHost.set(row.packetNumber, row.internalHost);
    if (row.flowId) flowByPacketNumber.set(row.packetNumber, row.flowId);
  }
  const flowsById = new Map(flows.map(flow => [flow.id, flow]));
  return {
    flows, flowsById, flowByPacketNumber, knownHosts, protocolByFlow, filesByFlow, protocolFlowIds,
    attributionsByFlow, httpByFlow, responsesByFlow, tlsByFlow, dnsAnswersByIp, packetHost
  };
}

/* -------------------------------------------------------------------------- */
/* Event extraction                                                           */
/* -------------------------------------------------------------------------- */

function detailKey(event) {
  const detail = event.detail ?? {};
  return [
    event.type, event.serviceId ?? '', event.destinationName ?? '', event.port ?? '',
    detail.mediaKey ?? '', detail.pathKey ?? '', detail.findingId ?? '', detail.responseCode ?? ''
  ].join('|');
}

function eventRefs(...sources) {
  return evidenceOf(...sources).slice(0, 12);
}

function endpointHost(flow) {
  const value = flow.internalHost ?? flow.srcIp;
  if (value == null) return 'unidentified source';
  const text = sanitize(String(value), 64).trim();
  return text || 'unidentified source';
}

function httpDetails(httpObservations, responses, flow, options) {
  const methods = [];
  const paths = [];
  const getPaths = [];
  const contentTypes = [];
  const excerpts = [];
  let bodyBytes = 0;
  let firstPath = null;
  let postCount = 0;
  for (const observation of httpObservations) {
    const method = String(observation.method ?? '').toUpperCase();
    if (method) methods.push(method);
    if (['POST', 'PUT', 'PATCH'].includes(method)) postCount += 1;
    if (observation.path) {
      const path = safePath(observation.path, flow.internalHost ?? flow.srcIp);
      paths.push(path);
      if (['GET', 'HEAD'].includes(method) || !method) getPaths.push(path);
      if (firstPath == null) firstPath = path;
    }
    if (observation.contentType) contentTypes.push(String(observation.contentType).toLowerCase().split(';')[0].trim());
    bodyBytes += Number(observation.bodyBytes ?? observation.contentLength ?? 0) || 0;
    if (options.messageExcerpts && observation.bodyExcerpt) {
      const excerpt = safeText(observation.bodyExcerpt, flow.internalHost ?? flow.srcIp, 80);
      if (excerpt && !CREDENTIAL_FIELD.test(excerpt) && !excerpts.includes(excerpt)) excerpts.push(excerpt);
    }
  }
  const statusCodes = [];
  for (const response of responses) {
    if (Number.isInteger(response.statusCode)) statusCodes.push(response.statusCode);
    if (response.contentType) contentTypes.push(String(response.contentType).toLowerCase().split(';')[0].trim());
  }
  return {
    methods: [...new Set(methods)].slice(0, 8),
    paths: [...new Set(paths)].slice(0, 8),
    contentTypes: [...new Set(contentTypes)].filter(Boolean).slice(0, 8),
    statusCodes: [...new Set(statusCodes)].slice(0, 8),
    bodyBytes,
    postCount,
    excerpts: excerpts.slice(0, 3),
    firstPath,
    getPaths: [...new Set(getPaths)].slice(0, 4)
  };
}

function isMessageRequest(details) {
  const uploadMethods = details.methods.some(method => ['POST', 'PUT', 'PATCH'].includes(method));
  if (!uploadMethods) return false;
  const textLike = details.contentTypes.some(type =>
    type === 'text/plain' || type === 'application/json' || type === 'application/x-www-form-urlencoded' || type === 'text/html');
  const tinyBody = details.bodyBytes > 0 && details.bodyBytes <= 1_048_576;
  const loginLike = details.paths.some(path => /(?:login|signin|sign-in|auth|session|password|token)/i.test(path));
  return (textLike || details.bodyBytes <= 8192) && tinyBody && !loginLike;
}

function isFileRequest(details) {
  const binary = details.contentTypes.some(type =>
    /^(?:application\/(?:octet-stream|zip|pdf|msword|vnd\.|x-)|image\/|audio\/)/.test(type));
  const extension = details.paths.some(path => /\.(?:pdf|zip|exe|dll|msi|doc|docx|xls|xlsx|ppt|pptx|tar|gz|rar|7z|iso|bin|apk)(?:\?|$)/i.test(path));
  return binary || extension;
}

function securityRuleLabel(ruleId, label) {
  const known = Object.freeze({
    'beacon-http': 'periodic beaconing',
    'beacon-dns': 'periodic DNS beaconing',
    'dns-tunneling-indicator': 'DNS tunnelling indicator',
    'dga-like-domain-resolved-contacted': 'algorithmically generated domain that was resolved and contacted',
    'dga-like-domain': 'algorithmically generated domain name',
    'rare-first-seen-domain': 'rare first-seen domain',
    'blocklist-domain': 'blocklist match',
    'sni-dns-ip-mismatch': 'TLS SNI versus DNS answer mismatch',
    'sni-http-host-mismatch': 'TLS SNI versus HTTP Host mismatch',
    'no-preceding-dns': 'connection without preceding DNS resolution',
    'possible-doh-sni': 'possible DNS over HTTPS',
    'doh-likely': 'DNS over HTTPS likely',
    'dot-likely': 'DNS over TLS likely'
  });
  return known[ruleId] ?? safeText(label ?? ruleId, null, 160);
}

function baseEvent(values) {
  return {
    id: '',
    host: values.host,
    sourceIp: values.host,
    type: values.type,
    serviceId: values.serviceId ?? null,
    serviceLabel: values.serviceLabel ?? null,
    category: values.category ?? null,
    serviceRole: values.serviceRole ?? null,
    destinationName: values.destinationName,
    destinationConfidence: values.destinationConfidence,
    destinationBasis: values.destinationBasis ?? null,
    timestamp: values.timestamp ?? null,
    endTimestamp: values.endTimestamp ?? values.timestamp ?? null,
    transport: values.transport ?? null,
    port: values.port ?? null,
    bytesSent: Math.max(0, Number(values.bytesSent) || 0),
    bytesReceived: Math.max(0, Number(values.bytesReceived) || 0),
    count: values.count ?? 1,
    durationUs: values.durationUs ?? 0,
    detail: values.detail ?? {},
    // Sources are held by reference; packet refs are materialised only for
    // events that survive aggregation. This keeps transient memory low.
    evidenceSources: values.evidenceSources ?? [],
    evidenceRefs: [],
    findingIds: values.findingIds ?? [],
    summary: values.summary ?? ''
  };
}

function serviceQualifier(destination) {
  return destination.weak ? ' (DNS association, not confirmed)' : '';
}

function flowEvents(db, indexes, options, emit) {
  const flows = [...indexes.flows].sort((a, b) =>
    (timestampOf(a) ?? 0) - (timestampOf(b) ?? 0) || String(a.id).localeCompare(String(b.id)));
  const lastService = new Map();
  const lastMedia = new Map();
  const generic = new Map();
  const addGeneric = (event, extraKey = '') => {
    const key = [event.type, event.host, event.serviceId, event.destinationName, event.port, extraKey].join('|');
    const prior = generic.get(key);
    if (!prior) { generic.set(key, event); return; }
    prior.count += event.count || 1;
    prior.bytesSent += event.bytesSent || 0;
    prior.bytesReceived += event.bytesReceived || 0;
    prior.evidenceSources = mergeSources(prior.evidenceSources, event.evidenceSources ?? []);
    prior.endTimestamp = Math.max(prior.endTimestamp ?? 0, event.endTimestamp ?? 0);
    prior.timestamp = Math.min(prior.timestamp ?? Infinity, event.timestamp ?? Infinity);
    const excerpts = [...new Set([...(prior.detail?.excerpts ?? []), ...(event.detail?.excerpts ?? [])])];
    if (excerpts.length) {
      prior.detail = { ...(prior.detail ?? {}), excerpts };
      prior.summary = `${String(prior.summary ?? '').replace(/\s*Excerpts:.*$/u, '')} Excerpts: ${excerpts.map(item => `"${item}"`).join('; ')}.`;
    }
  };

  for (const flow of flows) {
    const host = endpointHost(flow);
    const destination = destinationForFlow(flow, indexes);
    const name = destination.name;
    const service = matchService(name) ?? serviceForPort(flow.dstPort, flow.protocol) ?? WEB_SERVICE;
    // Name-resolution flows are narrated from DNS observations, which carry
    // the queried name, response code and record types. Re-narrating the
    // resolver connection itself adds noise and an IP-shaped placeholder.
    if (service.kind === 'dns') continue;
    // Cleartext control streams and file transfers are narrated from their
    // dedicated metadata observations, not as generic connections.
    if (indexes.protocolFlowIds.has(flow.id)) continue;
    const key = flowKey(flow);
    const observations = indexes.httpByFlow.get(key) ?? [];
    const responses = indexes.responsesByFlow.get(key) ?? [];
    const tlsObservations = indexes.tlsByFlow.get(key) ?? [];
    const details = httpDetails(observations, responses, flow, options);
    const timestamp = timestampOf(flow);
    const start = timestamp;
    const end = Number.isFinite(Number(flow.lastSeen)) ? Number(flow.lastSeen) : (start != null ? start + Math.max(0, Number(flow.timestamp ?? 0) - start) : null);
    const duration = start != null && end != null ? Math.max(0, end - start) : 0;
    const transport = flow.protocol ?? null;
    const port = Number(flow.dstPort) || null;
    const bytesSent = Number(flow.bytesSent) || 0;
    const bytesReceived = Number(flow.bytesReceived) || 0;
    const sources = [flow, destination, ...observations, ...responses, ...tlsObservations];
    const common = {
      host, destinationName: name, destinationConfidence: destination.confidence,
      destinationBasis: destination.basis, timestamp: start, endTimestamp: end,
      transport, port, bytesSent, bytesReceived, durationUs: duration, evidenceSources: sources
    };
    const bareName = `${name}${serviceQualifier(destination)}`;
    const qualifiedName = destination.weak ? bareName : `(${name})`;
    const serviceId = service.id;
    const serviceLabel = service.label;
    const category = categoryLabel(service.category);
    const serviceContext = { serviceId, serviceLabel, category, serviceRole: service.role };

    // Opening a named service is a distinct, human-meaningful transition.
    let openedHere = false;
    if (service.role === 'primary' && service.source !== 'fallback') {
      const last = lastService.get(host);
      if (!last || last.id !== serviceId || (start != null && last.time != null && start - last.time > options.idleGapUs * 2)) {
        emit(baseEvent({
          ...common, ...serviceContext,
          type: 'service-open',
          summary: `Opened ${serviceLabel} ${qualifiedName}.`,
          detail: { openedVia: destination.basis }
        }));
        lastService.set(host, { id: serviceId, time: start });
        openedHere = true;
      }
    }

    const mediaContentType = details.contentTypes.find(type => isMediaContentType(type)) ?? null;
    let mediaKey = mediaKeyFor(details.firstPath, mediaContentType, name);
    const mediaVolume = service.kind === 'video' && service.role === 'resource' && bytesReceived >= options.mediaBytesThreshold;
    const mediaLike = Boolean(mediaKey) || mediaVolume;
    if (!mediaKey && mediaVolume) {
      const previousMedia = lastMedia.get(`${host}|${serviceId}`);
      // A new high-volume media flow after an idle interval is a strong
      // indicator of a new item, even when the request path was not captured.
      if (!previousMedia || (start != null && previousMedia.time != null && start - previousMedia.time > 30_000_000)) {
        mediaKey = `${name}|flow:${flow.id}`;
      }
    }
    const messageLike = isMessageRequest(details) && service.kind !== 'ads' && service.kind !== 'cdn';
    const fileLike = isFileRequest(details) || service.kind === 'file';

    if (mediaLike) {
      const mediaStateKey = `${host}|${serviceId}`;
      const previous = lastMedia.get(mediaStateKey);
      const switched = Boolean(previous && previous.key && mediaKey && previous.key !== mediaKey
        && start != null && previous.time != null && start - previous.time <= options.idleGapUs * 3);
      emit(baseEvent({
        ...common, ...serviceContext,
        type: switched ? 'media-switch' : 'media-play',
        summary: switched
          ? `Switched to another item on ${serviceLabel} ${qualifiedName}; ${formatBytes(bytesReceived)} received.`
          : `Played media on ${serviceLabel} ${qualifiedName}; ${formatBytes(bytesReceived)} received over ${formatDuration(duration)}.`,
        detail: { mediaKey, contentType: mediaContentType, pathKey: details.firstPath }
      }));
      if (mediaKey) lastMedia.set(mediaStateKey, { key: mediaKey, time: start });
      continue;
    }

    if (service.kind === 'remote') {
      addGeneric(baseEvent({
        ...common, ...serviceContext,
        type: 'remote-session',
        summary: `Opened a remote access session to ${serviceLabel} ${qualifiedName} (${transport ?? 'TCP'}/${port ?? '?'}).`,
        detail: { methods: details.methods, statusCodes: details.statusCodes }
      }));
      continue;
    }

    if (service.kind === 'email') {
      addGeneric(baseEvent({
        ...common, ...serviceContext,
        type: 'email-send',
        summary: `Exchanged email with ${serviceLabel} ${qualifiedName}; ${formatBytes(bytesSent)} sent, ${formatBytes(bytesReceived)} received.`,
        detail: { methods: details.methods, statusCodes: details.statusCodes }
      }));
      continue;
    }

    if (messageLike) {
      if (details.getPaths.length) {
        emit(baseEvent({
          ...common, ...serviceContext,
          type: 'page-view',
          summary: `Opened a web page at ${bareName} (${details.getPaths[0]}).`,
          detail: { methods: ['GET'], paths: details.getPaths, pathKey: details.getPaths[0] }
        }));
      }
      const excerptText = details.excerpts.length ? ` Excerpts: ${details.excerpts.map(item => `"${item}"`).join('; ')}.` : '';
      addGeneric(baseEvent({
        ...common, ...serviceContext,
        type: 'message-send',
        summary: `Sent ${details.postCount || 1} short message${details.postCount === 1 ? '' : 's'}${(details.bodyBytes || 0) > 0 ? ` (${formatBytes(details.bodyBytes)} uploaded)` : ''} to ${bareName}.${excerptText}`,
        detail: { methods: details.methods, paths: details.paths, excerpts: details.excerpts, bodyBytes: details.bodyBytes, postCount: details.postCount, pathKey: details.paths[0] ?? '' }
      }), details.paths[0] ?? '');
      continue;
    }

    if (service.kind === 'messaging') {
      addGeneric(baseEvent({
        ...common, ...serviceContext,
        type: 'chat-activity',
        summary: `Exchanged chat traffic with ${serviceLabel} ${qualifiedName}; ${formatBytes(bytesSent)} sent, ${formatBytes(bytesReceived)} received.`,
        detail: { methods: details.methods, statusCodes: details.statusCodes }
      }));
      continue;
    }

    if (fileLike) {
      addGeneric(baseEvent({
        ...common, ...serviceContext,
        type: 'file-transfer',
        summary: `Transferred data associated with ${serviceLabel} ${qualifiedName}; ${formatBytes(bytesReceived)} received, ${formatBytes(bytesSent)} sent.`,
        detail: { methods: details.methods, paths: details.paths, contentTypes: details.contentTypes, pathKey: details.firstPath }
      }), details.firstPath ?? '');
      continue;
    }

    if (service.kind === 'ads' || service.kind === 'cdn' || service.kind === 'update') {
      addGeneric(baseEvent({
        ...common, ...serviceContext,
        type: 'background-activity',
        summary: `Background service traffic to ${serviceLabel} ${qualifiedName}; ${formatBytes(bytesSent + bytesReceived)}.`,
        detail: { methods: details.methods, contentTypes: details.contentTypes }
      }));
      continue;
    }

    if (observations.length && details.firstPath) {
      addGeneric(baseEvent({
        ...common, ...serviceContext,
        type: 'page-view',
        summary: `Requested ${details.firstPath} at ${bareName}${details.statusCodes.length ? ` (HTTP ${details.statusCodes.join(', ')})` : ''}.`,
        detail: { methods: details.methods, paths: details.paths, statusCodes: details.statusCodes, pathKey: details.firstPath }
      }));
      continue;
    }

    if ((tlsObservations.length && service.source !== 'port') || (name !== UNRESOLVED_DESTINATION && service.role === 'resource')) {
      const alpn = [...new Set(tlsObservations.flatMap(item => item.alpnValues ?? []))].slice(0, 4);
      addGeneric(baseEvent({
        ...common, ...serviceContext,
        type: 'encrypted-connection',
        summary: service.id === 'web'
          ? `Established an encrypted connection to ${bareName}${alpn.length ? ` (ALPN ${alpn.join(', ')})` : ''}.`
          : `Established encrypted traffic with ${serviceLabel} ${qualifiedName}${alpn.length ? `; ALPN ${alpn.join(', ')}` : ''}.`,
        detail: { alpn }
      }));
      continue;
    }

    // A bare connection immediately after a service-open line adds no new
    // fact. Keep the narrative concise without discarding the evidence:
    // the service-open event already carries this flow's references.
    if (openedHere && !observations.length && !tlsObservations.length) continue;
    const webPort = [80, 8080, 8000, 8001, 8081, 3128].includes(port);
    addGeneric(baseEvent({
      ...common, ...serviceContext,
      type: webPort && name !== UNRESOLVED_DESTINATION ? 'page-view' : 'connection',
      summary: webPort && name !== UNRESOLVED_DESTINATION
        ? `Opened a web page at ${bareName}.`
        : `Connected to ${bareName} over ${transport ?? 'an unknown transport'}/${port ?? '?'}${name === UNRESOLVED_DESTINATION ? ' (no DNS name observed)' : ''} (${formatBytes(bytesSent)} sent, ${formatBytes(bytesReceived)} received).`,
      detail: { transport, port }
    }));
  }
  for (const event of generic.values()) {
    if (event.count > 1) event.summary = aggregatedSummary(event);
    emit(event);
  }
}

function dnsEvents(db, emit) {
  // DNS is the highest-volume observation class. Group identical queries
  // before allocating events: the narrative only needs counts and names.
  const groups = new Map();
  for (const observation of db?.dns ?? []) {
    const host = endpointHost({ internalHost: observation.clientIp, srcIp: observation.clientIp });
    const name = safeDestinationName(observation.queryName?.canonical ?? observation.queryName);
    if (!name) continue;
    const code = observation.responseCode ?? null;
    const rrTypes = [...new Set((observation.answerRecords ?? [])
      .map(record => record.rrType).filter(Boolean))].sort();
    const key = `${host}|${name}|${code}|${rrTypes.join(',')}`;
    if (!groups.has(key)) groups.set(key, { host, name, code, rrTypes, items: [] });
    groups.get(key).items.push(observation);
  }
  for (const group of groups.values()) {
    const failed = ['NXDOMAIN', 'SERVFAIL', 'REFUSED'].includes(group.code);
    const times = group.items.map(timestampOf).filter(value => value != null);
    emit(baseEvent({
      host: group.host, type: failed ? 'dns-failure' : 'dns-resolution',
      serviceId: 'dns', serviceLabel: 'DNS', category: 'Name resolution', serviceRole: 'primary',
      destinationName: group.name, destinationConfidence: ConfidenceClass.DIRECT,
      destinationBasis: 'DNS query name',
      timestamp: times.length ? Math.min(...times) : null,
      endTimestamp: times.length ? Math.max(...times) : null,
      count: group.items.length,
      summary: failed
        ? `Name resolution for ${group.name} returned ${group.code}.`
        : `Resolved ${group.name}${group.rrTypes.length ? ` (${group.rrTypes.join(', ')})` : ''}.`,
      detail: {
        responseCode: group.code, rrTypes: group.rrTypes,
        answerCount: group.items.reduce((sum, item) => sum + (item.answerRecords ?? []).length, 0)
      },
      evidenceSources: group.items
    }));
  }
}

function protocolStoryEvents(db, indexes, options, emit) {
  const ftpNames = new Map();
  for (const observation of db.protocolEvents ?? []) {
    if (observation.protocol === 'FTP' && observation.fileName) {
      ftpNames.set(`${observation.srcIp}|${observation.dstIp}`, observation.fileName);
    }
  }
  const domainByIp = new Map();
  for (const attribution of db.flowAttributions ?? []) {
    if (attribution.domain?.canonical && attribution.ipAddress && !domainByIp.has(attribution.ipAddress)) {
      domainByIp.set(attribution.ipAddress, attribution.domain);
    }
  }
  const resolveDestination = (flow, destination, artifact) => {
    if (destination.name !== UNRESOLVED_DESTINATION) return destination;
    const domain = domainByIp.get(artifact?.srcIp ?? flow.dstIp);
    return domain
      ? { ...destination, name: domain.canonical, confidence: ConfidenceClass.WEAK, weak: true, basis: 'DNS answer for the destination address' }
      : destination;
  };
  const emitFile = (flow, destination, artifacts, source) => {
    const artifact = artifacts[0];
    if (!artifact) return;
    const resolved = resolveDestination(flow, destination, artifact);
    const host = endpointHost(flow);
    const name = resolved.name;
    const service = matchService(name) ?? serviceForPort(flow.dstPort, flow.protocol) ?? WEB_SERVICE;
    const hash = artifact.sha256;
    const hashText = hash ? `; SHA-256 ${hash.slice(0, 12)}…` : '; hash unavailable (incomplete stream)';
    const verb = artifact.direction === 'sent' || source === 'ftp-control-upload' ? 'Uploaded' : 'Downloaded';
    const fileName = artifact.fileName
      ?? ftpNames.get(`${artifact.dstIp}|${artifact.sourceIp}`)
      ?? ftpNames.get(`${artifact.sourceIp}|${artifact.dstIp}`)
      ?? null;
    emit(baseEvent({
      host, type: 'file-transfer',
      serviceId: service.id, serviceLabel: service.label, category: categoryLabel(service.category),
      serviceRole: service.role,
      destinationName: name, destinationConfidence: resolved.confidence,
      destinationBasis: resolved.basis,
      timestamp: flow.firstSeen ?? flow.timestamp, endTimestamp: flow.lastSeen ?? flow.timestamp,
      transport: flow.protocol, port: flow.dstPort,
      bytesSent: flow.bytesSent ?? 0, bytesReceived: flow.bytesReceived ?? 0,
      summary: `${verb} ${fileName ?? 'a file'} ${verb === 'Uploaded' ? 'to' : 'from'} ${name}${serviceQualifier(resolved)} (${formatBytes(artifact.sizeBytes)}${hashText}).`,
      detail: {
        fileName, sha256: hash, hashStatus: artifact.hashStatus,
        sizeBytes: artifact.sizeBytes, source: artifact.source
      },
      evidenceSources: [artifact, flow],
      findingIds: (db.findings ?? []).filter(item => item.id === `known-bad-file-hash:${artifact.id}`).map(item => item.id)
    }));
  };

  for (const [flowId, observations] of indexes.protocolByFlow) {
    const flow = indexes.flowsById.get(flowId);
    if (!flow) continue;
    const host = endpointHost(flow);
    const destination = destinationForFlow(flow, indexes);
    const name = destination.name;
    const service = matchService(name) ?? serviceForPort(flow.dstPort, flow.protocol) ?? WEB_SERVICE;
    const common = {
      host, destinationName: name, destinationConfidence: destination.confidence,
      destinationBasis: destination.basis, timestamp: flow.firstSeen ?? flow.timestamp,
      endTimestamp: flow.lastSeen ?? flow.timestamp, transport: flow.protocol,
      port: flow.dstPort, bytesSent: flow.bytesSent ?? 0, bytesReceived: flow.bytesReceived ?? 0,
      evidenceSources: [...observations, flow],
      serviceId: service.id, serviceLabel: service.label, category: categoryLabel(service.category),
      serviceRole: service.role
    };
    const protocols = new Set(observations.map(item => item.protocol));
    if (protocols.has('FTP')) {
      const artifacts = indexes.filesByFlow.get(flowId) ?? [];
      const filename = observations.find(item => item.fileName)?.fileName ?? null;
      if (artifacts.length) {
        emitFile(flow, destination, artifacts, 'ftp-control-download');
        continue;
      }
      // The control flow names the file; the data flow carries the hash. Do
      // not narrate both: the data flow event will include the filename.
      const hashed = filename && [...indexes.filesByFlow.values()].flat().some(item => item.fileName === filename);
      if (!hashed) {
        emit(baseEvent({
          ...common, type: 'file-transfer',
          summary: `Transferred ${filename ?? 'a file'} via FTP with ${name}${serviceQualifier(destination)}.`,
          detail: { fileName: filename, source: 'ftp-control' }
        }));
      }
      continue;
    }
    if (protocols.has('SMTP')) {
      const summary = summarizeSmtp(observations, flowId);
      emit(baseEvent({
        ...common, type: 'email-send',
        summary: `Exchanged ${summary.messageCount || 1} email message${summary.messageCount === 1 ? '' : 's'} with ${name}${summary.attachmentFileNames.length ? ` (${summary.attachmentFileNames.length} attachment${summary.attachmentFileNames.length === 1 ? '' : 's'})` : ''}.`,
        detail: {
          commands: summary.commands, messageCount: summary.messageCount,
          attachmentFileNames: summary.attachmentFileNames, replyCodes: summary.replyCodes,
          authAttempted: summary.authAttempted
        }
      }));
      continue;
    }
    if (protocols.has('IRC')) {
      const summary = summarizeIrc(observations, flowId);
      const excerpts = options.messageExcerpts && summary.excerpts.length
        ? ` Excerpts: ${summary.excerpts.map(item => `"${item}"`).join('; ')}.` : '';
      emit(baseEvent({
        ...common, type: 'chat-activity',
        summary: `Chat activity with ${name}: ${summary.messageCount} message${summary.messageCount === 1 ? '' : 's'}${summary.channels.length ? ` in ${summary.channels.slice(0, 3).join(', ')}` : ''} (${formatBytes(summary.messageBytes)}).${excerpts}`,
        detail: {
          commands: summary.commands, channels: summary.channels,
          messageCount: summary.messageCount, messageBytes: summary.messageBytes,
          dccFileNames: summary.dccFileNames,
          excerpts: options.messageExcerpts ? summary.excerpts : []
        }
      }));
      continue;
    }
  }

  for (const [flowId, artifacts] of indexes.filesByFlow) {
    if (indexes.protocolByFlow.has(flowId)) continue;
    const flow = indexes.flowsById.get(flowId);
    if (!flow) continue;
    emitFile(flow, destinationForFlow(flow, indexes), artifacts, 'file-data');
  }
}

function findingEvents(db, indexes, emit) {
  const seen = new Set();
  for (const finding of db?.findings ?? []) {
    const hosts = new Set();
    for (const host of finding.affectedHosts ?? []) {
      if (!host) continue;
      const value = String(host);
      // Only observed source hosts may anchor the narrative.
      if (indexes.knownHosts.size && !indexes.knownHosts.has(value)) continue;
      hosts.add(value);
    }
    for (const ref of finding.evidenceRefs ?? []) {
      const host = indexes.packetHost.get(ref?.packetNumber);
      if (host) hosts.add(String(host));
    }
    if (!hosts.size) continue;
    const names = (finding.affectedDomains ?? [])
      .map(domain => safeDestinationName(domain?.canonical ?? domain))
      .filter(Boolean)
      .sort();
    let name = names[0];
    if (!name) {
      for (const ref of finding.evidenceRefs ?? []) {
        const flowId = indexes.flowByPacketNumber.get(ref?.packetNumber);
        const flow = flowId ? indexes.flowsById.get(flowId) : null;
        if (flow) { name = destinationForFlow(flow, indexes).name; break; }
      }
    }
    const destinationName = name ?? UNRESOLVED_DESTINATION;
    const severity = String(finding.severity ?? 'Info');
    const label = securityRuleLabel(finding.ruleId, finding.label);
    for (const host of [...hosts].sort()) {
      const key = `${finding.id}|${host}`;
      if (seen.has(key)) continue;
      seen.add(key);
      emit(baseEvent({
        host, type: 'security-indicator',
        serviceId: 'security', serviceLabel: 'Security indicator', category: 'Security indicator', serviceRole: 'primary',
        destinationName, destinationConfidence: destinationName === UNRESOLVED_DESTINATION ? ConfidenceClass.UNVERIFIED : ConfidenceClass.DIRECT,
        destinationBasis: 'finding evidence',
        timestamp: timestampOf(finding), endTimestamp: timestampOf(finding),
        summary: `Security indicator (${severity}): ${label} involving ${destinationName}. Analyst review required.`,
        detail: { findingId: finding.id, ruleId: finding.ruleId, severity },
        evidenceSources: [finding],
        findingIds: [finding.id]
      }));
    }
  }
}

/* -------------------------------------------------------------------------- */
/* Aggregation, episodes, narrative                                           */
/* -------------------------------------------------------------------------- */

const NON_AGGREGATABLE = new Set(['service-open', 'media-play', 'media-switch', 'security-indicator', 'remote-session', 'file-transfer']);

// Repeating low-level traffic (beacon POSTs, encrypted keepalives, background
// requests) is one activity, not hundreds of identical sentences.
const LONG_WINDOW_TYPES = Object.freeze(new Set([
  'message-send', 'encrypted-connection', 'background-activity', 'connection', 'chat-activity'
]));

function mergeSources(...groups) {
  const seen = new Set();
  const out = [];
  for (const group of groups) for (const source of group ?? []) {
    if (!source || seen.has(source)) continue;
    seen.add(source);
    out.push(source);
  }
  return out;
}

function mergeRefs(...sources) {
  const out = [];
  const seen = new Set();
  for (const source of sources) for (const ref of source ?? []) {
    if (!ref || !Number.isInteger(ref.packetNumber)) continue;
    const key = `${ref.packetNumber}|${ref.byteOffset ?? 0}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(ref);
  }
  return out.slice(0, 24);
}

function aggregatedSummary(event) {
  const count = event.count;
  const summary = String(event.summary ?? '');
  switch (event.type) {
    case 'message-send':
      return summary.replace(/^Sent \d+ short messages?/, `Sent ${count} short messages`);
    case 'encrypted-connection':
      return summary.replace(/^(?:Established (?:encrypted traffic|an encrypted connection)|Maintained \d+ encrypted connections)/, `Maintained ${count} encrypted connections`);
    case 'chat-activity':
      return summary.replace(/^Exchanged chat traffic/, `Had ${count} chat exchanges`);
    case 'background-activity':
      return summary.replace(/^Background service traffic/, `${count} background service requests`);
    case 'connection':
      return summary.replace(/^Connected to /, `Connected ${count} times to `);
    default:
      return summary;
  }
}

export function aggregateEvents(events, options = {}) {
  const baseWindow = options.aggregateWindowUs ?? 30_000_000;
  const longWindow = Math.max(baseWindow, options.idleGapUs ?? 300_000_000);
  const out = [];
  for (const event of events) {
    const key = detailKey(event);
    const window = LONG_WINDOW_TYPES.has(event.type) ? longWindow : baseWindow;
    const prior = out.length ? out[out.length - 1] : null;
    const canMerge = prior && prior._aggKey === key && !NON_AGGREGATABLE.has(event.type)
      && event.timestamp != null && prior.endTimestamp != null
      && Math.max(0, event.timestamp - prior.endTimestamp) <= window;
    if (canMerge) {
      prior.count += event.count || 1;
      prior.bytesSent += event.bytesSent || 0;
      prior.bytesReceived += event.bytesReceived || 0;
      prior.endTimestamp = Math.max(prior.endTimestamp ?? 0, event.endTimestamp ?? event.timestamp ?? 0);
      prior.timestamp = Math.min(prior.timestamp ?? Infinity, event.timestamp ?? Infinity);
      prior.evidenceSources = mergeSources(prior.evidenceSources, event.evidenceSources ?? []);
      prior.evidenceRefs = mergeRefs(prior.evidenceRefs, event.evidenceRefs ?? []);
      prior.findingIds = [...new Set([...prior.findingIds, ...(event.findingIds ?? [])])];
      if (prior.count > 1) prior.summary = aggregatedSummary(prior);
      if (event.type === 'dns-resolution' && event.detail?.rrTypes) {
        prior.detail.rrTypes = [...new Set([...(prior.detail.rrTypes ?? []), ...event.detail.rrTypes])].sort();
      }
      continue;
    }
    out.push({ ...event, _aggKey: key, count: event.count || 1 });
  }
  return out.map(event => {
    const { _aggKey, ...publicEvent } = event;
    return publicEvent;
  });
}

/**
 * Collapse identical activities that recur across an episode, even when other
 * events are interleaved between them. The first occurrence keeps its position
 * and all evidence is merged into the surviving event.
 */
export function consolidateRepeats(events, minimum = 4) {
  const groups = new Map();
  for (const event of events) {
    const key = [event.type, event.serviceId, event.destinationName, event.port ?? '', event.detail?.pathKey ?? '', event.detail?.mediaKey ?? ''].join('|');
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(event);
  }
  const replacements = new Map();
  for (const group of groups.values()) {
    if (group.length < minimum || NON_AGGREGATABLE.has(group[0].type)) continue;
    const first = group[0];
    const merged = {
      ...first,
      count: group.reduce((sum, event) => sum + (event.count || 1), 0),
      bytesSent: group.reduce((sum, event) => sum + event.bytesSent, 0),
      bytesReceived: group.reduce((sum, event) => sum + event.bytesReceived, 0),
      endTimestamp: Math.max(...group.map(event => event.endTimestamp ?? event.timestamp ?? 0)),
      evidenceSources: mergeSources(...group.map(event => event.evidenceSources ?? [])),
      evidenceRefs: mergeRefs(...group.map(event => event.evidenceRefs ?? [])),
      findingIds: [...new Set(group.flatMap(event => event.findingIds ?? []))].sort()
    };
    merged.summary = aggregatedSummary(merged);
    replacements.set(first, merged);
    for (const member of group.slice(1)) replacements.set(member, null);
  }
  const removed = new Set();
  for (const group of groups.values()) {
    if (group.length < minimum || NON_AGGREGATABLE.has(group[0].type)) continue;
    for (const member of group.slice(1)) removed.add(member);
  }
  return events.filter(event => !removed.has(event)).map(event => replacements.get(event) ?? event);
}

/** Collapse repeated name-resolution and background lines into one episode line. */
function summarizeRepeated(events) {
  const types = new Set(['dns-resolution', 'background-activity']);
  const picked = events.filter(event => types.has(event.type));
  if (picked.length < 2) return events;
  const kept = events.filter(event => !types.has(event.type));
  for (const type of [...types]) {
    const group = picked.filter(event => event.type === type);
    if (group.length < 2) { kept.push(...group); continue; }
    const ordered = [...group].sort((a, b) => (a.timestamp ?? 0) - (b.timestamp ?? 0));
    const names = [...new Set(group.map(event => event.destinationName).filter(name => name !== UNRESOLVED_DESTINATION))].sort();
    const merged = baseEvent({
      host: group[0].host,
      type,
      serviceId: group[0].serviceId,
      serviceLabel: group[0].serviceLabel,
      category: group[0].category,
      timestamp: ordered[0].timestamp,
      endTimestamp: Math.max(...group.map(event => event.endTimestamp ?? event.timestamp ?? 0)),
      destinationName: names[0] ?? UNRESOLVED_DESTINATION,
      destinationConfidence: group[0].destinationConfidence,
      summary: type === 'dns-resolution'
        ? `Resolved ${names.length} domain name${names.length === 1 ? '' : 's'}${names.length ? ` (${names.slice(0, 6).join(', ')}${names.length > 6 ? ', …' : ''})` : ''}.`
        : `Generated ${group.reduce((sum, event) => sum + (event.count || 1), 0)} background requests to ${names.length || 1} service${names.length === 1 ? '' : 's'}.`,
      detail: { names: names.slice(0, 32), groupedCount: group.length },
      evidenceSources: mergeSources(...group.map(event => event.evidenceSources ?? [])),
      evidenceRefs: mergeRefs(...group.map(event => event.evidenceRefs ?? [])),
      findingIds: [...new Set(group.flatMap(event => event.findingIds ?? []))]
    });
    merged.count = group.reduce((sum, event) => sum + (event.count || 1), 0);
    merged.bytesSent = group.reduce((sum, event) => sum + event.bytesSent, 0);
    merged.bytesReceived = group.reduce((sum, event) => sum + event.bytesReceived, 0);
    kept.push(merged);
  }
  return kept.sort((a, b) => (a.timestamp ?? 0) - (b.timestamp ?? 0)
    || narrativeRank(a) - narrativeRank(b)
    || String(a.type).localeCompare(String(b.type))
    || String(a.destinationName).localeCompare(String(b.destinationName)));
}

export function limitEvents(events, options) {
  if (events.length <= options.maxEventsPerHost) return events;
  const ranked = events.map((event, index) => ({ event, index, priority: EVENT_PRIORITY[event.type] ?? 5 }))
    .sort((a, b) => b.priority - a.priority || a.index - b.index)
    .slice(0, Math.max(1, options.maxEventsPerHost - 1));
  const kept = ranked.map(item => item.event).sort((a, b) => (a.timestamp ?? 0) - (b.timestamp ?? 0)
    || narrativeRank(a) - narrativeRank(b)
    || String(a.type).localeCompare(String(b.type)));
  const dropped = events.filter(event => !kept.includes(event));
  const byType = new Map();
  for (const event of dropped) byType.set(event.type, (byType.get(event.type) ?? 0) + 1);
  const omitted = [...byType.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([type, count]) => `${count} ${type.replaceAll('-', ' ')}`)
    .join(', ');
  const summary = baseEvent({
    host: events[0]?.host ?? 'unidentified source',
    type: 'activity-summary',
    serviceId: null, serviceLabel: 'Activity summary', category: null,
    destinationName: UNRESOLVED_DESTINATION,
    destinationConfidence: ConfidenceClass.UNVERIFIED,
    timestamp: dropped[0]?.timestamp ?? kept.at(-1)?.timestamp ?? null,
    endTimestamp: Math.max(...dropped.map(event => event.endTimestamp ?? event.timestamp ?? 0)),
    summary: `Additional routine activity omitted for brevity (${omitted}). Full evidence remains in packet and flow views.`,
    detail: { omitted: Object.fromEntries(byType) },
    evidenceSources: mergeSources(...dropped.slice(0, 6).map(event => event.evidenceSources ?? [])),
    evidenceRefs: mergeRefs(...dropped.slice(0, 6).map(event => event.evidenceRefs ?? []))
  });
  summary.count = dropped.length;
  return [...kept, summary];
}

function episodeTitle(events) {
  const counts = new Map();
  for (const event of events) {
    if (!event.category) continue;
    const label = categoryLabel(event.category);
    counts.set(label, (counts.get(label) ?? 0) + 1);
  }
  const secondary = new Set(['Background traffic', 'Name resolution', 'Web browsing']);
  const labels = [...counts.entries()]
    .filter(([label]) => counts.size === 1 || !secondary.has(label))
    .sort((a, b) => b[1] - a[1]
      || CATEGORY_PRIORITY.indexOf(a[0]) - CATEGORY_PRIORITY.indexOf(b[0])
      || a[0].localeCompare(b[0]))
    .slice(0, 2)
    .map(([label]) => label);
  if (!labels.length) labels.push('Network activity');
  if (labels.includes('Security indicator')) return `Security review — ${labels.filter(label => label !== 'Security indicator').join(' and ') || 'indicator review'}`;
  return labels.join(' and ');
}

export function buildEpisodes(host, events, options) {
  const sorted = [...events].sort((a, b) => (a.timestamp ?? 0) - (b.timestamp ?? 0)
    || narrativeRank(a) - narrativeRank(b)
    || String(a.type).localeCompare(String(b.type))
    || String(a.destinationName).localeCompare(String(b.destinationName)));
  const episodes = [];
  let current = [];
  const finalize = () => {
    if (!current.length) return;
    const start = current[0].timestamp;
    const end = Math.max(...current.map(event => event.endTimestamp ?? event.timestamp ?? start));
    episodes.push({
      id: `episode-${host}-${episodes.length + 1}`,
      host,
      index: episodes.length + 1,
      title: episodeTitle(current),
      start, end,
      durationUs: start != null && end != null ? Math.max(0, end - start) : 0,
      eventCount: current.length,
      bytesSent: current.reduce((sum, event) => sum + event.bytesSent, 0),
      bytesReceived: current.reduce((sum, event) => sum + event.bytesReceived, 0),
      services: [...new Set(current.map(event => event.serviceLabel).filter(Boolean))].slice(0, 6),
      findingIds: [...new Set(current.flatMap(event => event.findingIds ?? []))].sort(),
      evidenceRefs: mergeRefs(...current.map(event => event.evidenceRefs ?? [])).slice(0, 24),
      events: current
    });
    current = [];
  };
  for (const event of sorted) {
    if (current.length) {
      const previous = current[current.length - 1];
      const gap = event.timestamp != null && previous.endTimestamp != null
        ? event.timestamp - previous.endTimestamp : 0;
      if (gap > options.idleGapUs || current.length >= Math.max(20, Math.floor(options.maxEventsPerHost / 2))) finalize();
    }
    current.push(event);
  }
  finalize();
  return episodes;
}

function indent(text, spaces) { return `${' '.repeat(spaces)}${text}`; }

function evidenceLine(episode) {
  const packets = [...new Set(episode.evidenceRefs.map(ref => ref.packetNumber))].slice(0, 12);
  if (!packets.length) return 'Evidence: no packet references retained.';
  return `Evidence: ${packets.length === 1 ? 'packet' : 'packets'} ${packets.join(', ')}${episode.evidenceRefs.length > packets.length ? ` (${episode.evidenceRefs.length} references total)` : ''}.`;
}

/** Professional, human-readable narrative lines for one completed storyline. */
export function renderNarrative(story) {
  const lines = [];
  lines.push('ACTIVITY STORYLINE');
  lines.push('Deterministic, evidence-linked summary of observed host activity.');
  lines.push('Source hosts are identified by IP address; destinations are identified only by DNS name.');
  lines.push(`Hosts: ${story.summary.hosts} | Episodes: ${story.summary.episodes} | Events: ${story.summary.events} | Unresolved destinations: ${story.summary.unresolvedDestinations}`);
  for (const host of story.hosts) {
    lines.push('');
    lines.push(`${host.host}  ·  ${host.episodes.length} episode${host.episodes.length === 1 ? '' : 's'}  ·  ${host.eventCount} event${host.eventCount === 1 ? '' : 's'}  ·  ${(host.services ?? []).slice(0, 4).join(', ') || 'no named services'}`);
    for (const episode of host.episodes) {
      lines.push('');
      lines.push(indent(`Episode ${episode.index} — ${episode.title}  ·  ${formatTimestamp(episode.start)}–${formatTimestamp(episode.end)} (${formatDuration(episode.durationUs)})`, 2));
      for (const event of episode.events) {
        const time = event.timestamp == null ? '--:--:--' : formatTimestamp(event.timestamp);
        const count = event.count > 1 && !event.summary.includes(`${event.count} `)
          ? ` [${event.count} occurrences]` : '';
        lines.push(indent(`${time}  ${event.summary}${count}`, 4));
      }
      lines.push(indent(evidenceLine(episode), 4));
      if (episode.findingIds.length) {
        lines.push(indent(`Related security indicators: ${episode.findingIds.length} (see the Findings view for evidence).`, 4));
      }
    }
  }
  lines.push('');
  lines.push('Notes');
  lines.push('- Destinations without an observed DNS name are shown as "unresolved external destination"; packet and flow views retain the address for evidence.');
  lines.push('- Weak DNS associations are labelled explicitly and must not be read as confirmed domain identity.');
  lines.push('- Message excerpts are disabled by default. When enabled, they are short, redacted, and never include credentials.');
  lines.push('- All detection outputs are indicators for analyst review, not confirmed verdicts.');
  return lines;
}

/** Validate the hard destination rule before a storyline is returned. */
export function validateStoryline(story) {
  const allowedHosts = story.hosts.map(host => host.host).filter(Boolean);
  const checkLine = (line, allowed) => {
    const original = String(line ?? '');
    if (!containsIpAddress(original)) return;
    let text = original;
    for (const host of allowed) {
      if (isIpLiteral(host)) text = text.split(host).join('\u0000HOST\u0000');
    }
    if (containsIpAddress(text)) throw new Error(`storyline narrative contains a destination IP address: ${original.slice(0, 300)}`);
  };
  for (const host of story.hosts) {
    for (const episode of host.episodes) {
      for (const event of episode.events) {
        if (event.destinationName !== UNRESOLVED_DESTINATION && !safeDestinationName(event.destinationName)) {
          throw new Error(`invalid storyline destination: ${event.destinationName}`);
        }
        if (containsIpAddress(event.summary)) event.summary = redactDestinationIps(event.summary, host.host);
        redactDetailInPlace(event.detail ?? {}, host.host);
        checkLine(event.summary, [host.host]);
      }
    }
    for (const line of host.narrative ?? []) checkLine(line, [host.host]);
  }
  for (const line of story.narrative ?? []) checkLine(line, allowedHosts);
  return story;
}

/* -------------------------------------------------------------------------- */
/* Public entry point                                                         */
/* -------------------------------------------------------------------------- */

export function buildStoryline(db = {}, config = {}, overrides = {}) {
  const options = optionsFromConfig(config, overrides);
  if (!options.enabled) {
    const story = {
      settings: { enabled: false, messageExcerpts: false },
      summary: { hosts: 0, episodes: 0, events: 0, unresolvedDestinations: 0, findings: 0 },
      hosts: [], narrative: ['ACTIVITY STORYLINE', 'The activity storyline is disabled in the analysis settings.']
    };
    return story;
  }

  const indexes = buildIndexes(db);
  const collected = [];
  const emit = event => collected.push(event);
  flowEvents(db, indexes, options, emit);
  protocolStoryEvents(db, indexes, options, emit);
  dnsEvents(db, emit);
  findingEvents(db, indexes, emit);

  collected.sort((a, b) => (a.timestamp ?? 0) - (b.timestamp ?? 0)
    || narrativeRank(a) - narrativeRank(b)
    || String(a.type).localeCompare(String(b.type)));
  const byHost = new Map();
  for (const event of collected) {
    const host = event.host || 'unidentified source';
    if (!byHost.has(host)) byHost.set(host, []);
    byHost.get(host).push(event);
  }

  const hosts = [];
  for (const [host, events] of [...byHost.entries()].sort((a, b) => {
    const aTime = Math.min(...a[1].map(event => event.timestamp ?? Infinity));
    const bTime = Math.min(...b[1].map(event => event.timestamp ?? Infinity));
    return (aTime === Infinity ? 0 : aTime) - (bTime === Infinity ? 0 : bTime) || a[0].localeCompare(b[0]);
  })) {
    const aggregated = limitEvents(summarizeRepeated(consolidateRepeats(aggregateEvents(events, options))), options);
    // Materialise packet references only for surviving events.
    for (const event of aggregated) {
      event.evidenceRefs = eventRefs(...(event.evidenceSources ?? []));
      delete event.evidenceSources;
    }
    const episodes = buildEpisodes(host, aggregated, options).map((episode, index) => ({
      ...episode,
      id: `episode-${host}-${index + 1}`,
      events: episode.events.map((event, eventIndex) => {
        event.summary = redactDestinationIps(event.summary, host);
        event.detail = redactDetailInPlace(event.detail ?? {}, host);
        return { ...event, id: `activity-${host}-${index + 1}-${eventIndex + 1}` };
      })
    }));
    const narrative = renderNarrative({ hosts: [{ host, episodes }], summary: {
      hosts: 1, episodes: episodes.length,
      events: episodes.reduce((sum, episode) => sum + episode.eventCount, 0),
      unresolvedDestinations: episodes.reduce((sum, episode) => sum + episode.events
        .filter(event => event.destinationName === UNRESOLVED_DESTINATION).length, 0)
    } });
    hosts.push({
      host,
      sourceIp: host,
      firstSeen: episodes.length ? episodes[0].start : null,
      lastSeen: episodes.length ? Math.max(...episodes.map(episode => episode.end)) : null,
      episodeCount: episodes.length,
      eventCount: episodes.reduce((sum, episode) => sum + episode.eventCount, 0),
      bytesSent: episodes.reduce((sum, episode) => sum + episode.bytesSent, 0),
      bytesReceived: episodes.reduce((sum, episode) => sum + episode.bytesReceived, 0),
      services: [...new Set(episodes.flatMap(episode => episode.services))].slice(0, 8),
      findingIds: [...new Set(episodes.flatMap(episode => episode.findingIds))].sort(),
      episodes,
      narrative
    });
  }

  const allEvents = hosts.flatMap(host => host.episodes.flatMap(episode => episode.events));
  const story = {
    settings: {
      enabled: true,
      idleGapMs: options.idleGapUs / 1000,
      messageExcerpts: options.messageExcerpts,
      maxEventsPerHost: options.maxEventsPerHost
    },
    summary: {
      hosts: hosts.length,
      episodes: hosts.reduce((sum, host) => sum + host.episodeCount, 0),
      events: allEvents.length,
      unresolvedDestinations: allEvents.filter(event => event.destinationName === UNRESOLVED_DESTINATION).length,
      findings: new Set(allEvents.flatMap(event => event.findingIds ?? [])).size
    },
    hosts,
    narrative: []
  };
  story.narrative = renderNarrative(story);
  return validateStoryline(story);
}

export default buildStoryline;
