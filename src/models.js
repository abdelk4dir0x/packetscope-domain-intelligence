/** Serializable records and factories shared by every pipeline stage. */
export const ConfidenceClass = Object.freeze({
  DIRECT: 'Direct_Observation',
  STRONG: 'Strong_Correlation',
  WEAK: 'Weak_Correlation',
  UNVERIFIED: 'Unverified'
});
export const CONFIDENCE_CLASSES = Object.freeze(Object.values(ConfidenceClass));

export const EvidenceSourceType = Object.freeze({
  DNS_A: 'DNS_A', DNS_AAAA: 'DNS_AAAA', TLS_SNI: 'TLS_SNI',
  HTTP_HOST: 'HTTP_HOST', HTTP2_AUTHORITY: 'HTTP2_AUTHORITY', HTTP3_AUTHORITY: 'HTTP3_AUTHORITY',
  PTR: 'PTR', USER_CREATED: 'UserCreated', IMPORTED: 'ImportedIntelligence'
});
export const DnsSourceType = Object.freeze({ DNS: 'DNS', MDNS: 'mDNS', LLMNR: 'LLMNR' });
export const DnsResponseCode = Object.freeze({
  NOERROR: 'NOERROR', FORMERR: 'FORMERR', SERVFAIL: 'SERVFAIL', NXDOMAIN: 'NXDOMAIN',
  NOTIMP: 'NOTIMP', REFUSED: 'REFUSED'
});
export const HttpVersion = Object.freeze({ HTTP11: 'HTTP11', HTTP2: 'HTTP2', HTTP3: 'HTTP3' });
export const HttpEvidenceType = Object.freeze({
  HTTP11: 'HTTP/1.1 Host', HTTP11_STATUS: 'HTTP/1.1 Status',
  HTTP2: 'HTTP/2 :authority', HTTP3: 'HTTP/3 :authority'
});
export const OverlapPolicy = Object.freeze({ FIRST: 'FirstWins', LAST: 'LastWins' });
export const HostClassification = Object.freeze({
  INTERNAL: 'Internal', EXTERNAL: 'External', UNKNOWN: 'UnknownClassification'
});
export const Severity = Object.freeze({
  INFO: 'Info', LOW: 'Low', MEDIUM: 'Medium', HIGH: 'High', CRITICAL: 'Critical'
});
export const SEVERITY_ORDER = Object.freeze([Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]);

export const LIMITS = Object.freeze({
  MAX_DNS_MESSAGE: 65535,
  MAX_DOMAIN_LENGTH: 253,
  MAX_LABEL_LENGTH: 63,
  MAX_DNS_POINTER_HOPS: 128,
  MAX_TLS_RECORD: 1_048_576,
  MAX_HTTP_HEADER: 65_536
});

export function evidence(packet, layerOffset = 0, layerLength = 0) {
  if (!packet) return null;
  return {
    packetNumber: packet.packetNumber,
    byteOffset: packet.byteOffset,
    captureTimestamp: packet.captureTimestamp ?? null,
    layerOffset,
    layerLength
  };
}

export function evidenceList(...values) {
  const out = [];
  for (const value of values.flat(4)) {
    if (!value) continue;
    if (Array.isArray(value)) { out.push(...evidenceList(value)); continue; }
    if (typeof value.packetNumber === 'number') out.push(value);
  }
  return out;
}

export function parseError(component, byteOffset, reason, code = 'Malformed', extra = {}) {
  return { type: 'ParseError', code, component, byteOffset, reason, ...extra };
}
export function budgetExceeded(component, used, limit) {
  return parseError(component, 0, `budget exceeded: ${used} > ${limit}`, 'BudgetExceeded', { stepsOrBytesUsed: used, limit });
}
export function normalizationError(original, reason) {
  return { type: 'NormalizationError', original, reason };
}
export function id(kind, n) { return `${kind}-${n}`; }

function normalizeJsonValue(value) {
  if (Array.isArray(value)) return value.map(normalizeJsonValue);
  if (value && typeof value === 'object') {
    if (Buffer.isBuffer(value)) return { type: 'Buffer', length: value.length };
    return Object.fromEntries(Object.keys(value).sort().map(k => [k, normalizeJsonValue(value[k])]));
  }
  if (typeof value === 'number' && !Number.isFinite(value)) return null;
  return value;
}

/** Stable key-sorted JSON used for determinism comparisons. */
export function canonicalJson(value) { return JSON.stringify(normalizeJsonValue(value)); }

export function expectedSchema(value) {
  if (!value || typeof value !== 'object' || typeof value.scenarioId !== 'string') {
    throw new Error('expected result must contain scenarioId');
  }
  for (const field of ['domainMappings', 'findings', 'parseErrors']) {
    if (value[field] !== undefined && !Array.isArray(value[field])) throw new Error(`expected result ${field} must be an array`);
  }
  return value;
}

export function emptyFlags() { return { unanswered: false, unsolicited: false }; }

export function finding(ruleId, label, severity, values = {}) {
  return {
    id: values.id ?? `${ruleId}:${values.key ?? ''}`,
    ruleId, label, severity,
    description: values.description ?? label,
    significance: values.significance ?? 'Indicator for analyst review; not a confirmed verdict.',
    nextSteps: values.nextSteps ?? 'Review the cited packet evidence and surrounding traffic.',
    affectedDomains: values.domains ?? [],
    domainCount: values.domainCount ?? (values.domains ?? []).length,
    domainsPreview: values.domainsPreview ?? null,
    occurrences: values.occurrences ?? null,
    times: values.times ?? null,
    medianIntervalUs: values.medianIntervalUs ?? null,
    regularity: values.regularity ?? null,
    cv: values.cv ?? null,
    failedStatuses: values.failedStatuses ?? null,
    affectedIps: values.ips ?? [],
    affectedHosts: values.hosts ?? [],
    evidenceRefs: evidenceList(values.evidenceRefs ?? []),
    isIndicatorOnly: true,
    timestamp: values.timestamp ?? 0
  };
}
