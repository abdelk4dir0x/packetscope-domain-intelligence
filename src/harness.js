import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { analyze } from './pipeline.js';
import { DomainDB } from './db.js';
import { exportCsv, exportJson } from './export.js';
import { dashboard, explanation, graph, investigationPage, packetExplorer } from './ui.js';
import { canonicalJson, expectedSchema } from './models.js';

const confidenceRank = {
  Direct_Observation: 0, Strong_Correlation: 1, Weak_Correlation: 2, Unverified: 3
};
const canonical = value => value?.canonical ?? String(value ?? '').toLowerCase().replace(/\.$/, '');
const uniqueSorted = values => [...new Set(values.filter(value => value != null && value !== ''))].sort();

/** Structural diff. Missing and mismatched expected values are reported; at
 * projection level, additional actual fields are intentionally ignored so a
 * scenario can assert exactly the fields it cares about. */
export function diff(expected, actual, path = '$') {
  const out = [];
  if (Array.isArray(expected) || Array.isArray(actual)) {
    if (!Array.isArray(expected) || !Array.isArray(actual)) {
      out.push(`${path}: expected ${Array.isArray(expected) ? 'array' : typeof expected}, got ${Array.isArray(actual) ? 'array' : typeof actual}`);
      return out;
    }
    if (expected.length !== actual.length) out.push(`${path}: expected ${expected.length} items, got ${actual.length}`);
    for (let index = 0; index < Math.min(expected.length, actual.length); index++) {
      out.push(...diff(expected[index], actual[index], `${path}[${index}]`));
    }
    return out;
  }
  if (expected && typeof expected === 'object') {
    if (!actual || typeof actual !== 'object') {
      out.push(`${path}: expected object, got ${JSON.stringify(actual)}`);
      return out;
    }
    for (const key of Object.keys(expected)) {
      if (!(key in actual)) out.push(`${path}.${key}: missing (expected ${canonicalJson(expected[key])})`);
      else out.push(...diff(expected[key], actual[key], `${path}.${key}`));
    }
    return out;
  }
  if (expected !== actual) out.push(`${path}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
  return out;
}

function matchesSubset(actual, expected) {
  if (Array.isArray(expected)) {
    if (!Array.isArray(actual) || actual.length < expected.length) return false;
    return expected.every((value, index) => matchesSubset(actual[index], value));
  }
  if (expected && typeof expected === 'object') {
    if (!actual || typeof actual !== 'object') return false;
    return Object.keys(expected).every(key => matchesSubset(actual[key], expected[key]));
  }
  return actual === expected;
}

function includesDiff(expectedItems, actualItems, path) {
  const out = [];
  for (let index = 0; index < expectedItems.length; index++) {
    if (!actualItems.some(item => matchesSubset(item, expectedItems[index]))) {
      out.push(`${path}[${index}]: no actual item matched ${canonicalJson(expectedItems[index])}`);
    }
  }
  return out;
}

function dnsProjection(observation) {
  return {
    id: observation.id,
    sourceType: observation.sourceType,
    queryName: canonical(observation.queryName),
    queryType: observation.queryType,
    responseCode: observation.responseCode,
    answerRecords: (observation.answerRecords ?? []).map(record => ({
      name: canonical(record.name), rrType: record.rrType, rdata: record.rdata, ttl: record.ttl
    })),
    cnameChain: (observation.cnameChain ?? []).map(record => record.rdata),
    unanswered: observation.flags?.unanswered === true,
    unsolicited: observation.flags?.unsolicited === true,
    queryTimestamp: observation.queryTimestamp ?? null,
    responseTimestamp: observation.responseTimestamp ?? null
  };
}

function tlsProjection(observation) {
  return {
    id: observation.id,
    srcIp: observation.srcIp,
    dstIp: observation.dstIp,
    dstPort: observation.dstPort,
    sniKind: observation.sni?.kind ?? null,
    sniName: observation.sni?.name ?? null,
    outerName: observation.sni?.outerName ?? null,
    echReason: observation.sni?.reason ?? null,
    alpnValues: [...(observation.alpnValues ?? [])],
    ja3Hash: observation.ja3Hash ?? null,
    ja4Hash: observation.ja4Hash ?? null,
    tlsVersionLabel: observation.tlsVersionLabel ?? null,
    parseStatus: observation.parseStatus?.kind ?? null,
    parseReason: observation.parseStatus?.reason ?? null
  };
}

function httpProjection(observation) {
  return {
    id: observation.id,
    version: observation.version,
    srcIp: observation.srcIp,
    dstIp: observation.dstIp,
    hostValue: observation.hostValue,
    method: observation.method,
    path: observation.path,
    parseStatus: observation.parseStatus?.kind ?? null,
    parseReason: observation.parseStatus?.reason ?? null
  };
}

function mappingProjection(mapping) {
  return {
    domain: canonical(mapping.domain),
    ip: mapping.ipAddress,
    evidenceSourceType: mapping.evidenceSourceType,
    ttl: mapping.ttl ?? null,
    effectiveTtl: mapping.effectiveTtl ?? null,
    observationWindowStart: mapping.observationWindowStart ?? null,
    observationWindowEnd: mapping.observationWindowEnd ?? null,
    internalHosts: [...(mapping.internalHosts ?? [])].sort(),
    isUserCreated: mapping.isUserCreated === true
  };
}

function attributionProjection(attribution) {
  return {
    domain: attribution.domain ? canonical(attribution.domain) : null,
    ipAddress: attribution.ipAddress ?? null,
    evidenceSourceType: attribution.evidenceSourceType ?? null,
    confidenceClass: attribution.confidenceClass,
    ttlWindowValid: attribution.ttlWindowValid === true,
    directHostEvidence: attribution.directHostEvidence === true,
    internalHost: attribution.internalHost ?? null,
    flowId: attribution.flowId ?? null,
    unknownReason: attribution.unknownReason ?? null
  };
}

function flowProjection(flow) {
  return {
    id: flow.id,
    srcIp: flow.srcIp, srcPort: flow.srcPort, dstIp: flow.dstIp, dstPort: flow.dstPort,
    protocol: flow.protocol,
    internalHost: flow.internalHost ?? null,
    connectionInstance: flow.connectionInstance ?? 0,
    sawSyn: flow.sawSyn === true,
    preexistingSynAck: flow.preexistingSynAck === true
  };
}

function reassemblyProjection(db) {
  return (db.reassemblyEvents ?? []).map(event => ({
    type: event.type,
    reason: event.reason ?? null,
    policy: event.policy ?? null,
    streamId: event.streamId ?? null
  }));
}

function mappingConfidenceClasses(db, mapping) {
  const domain = canonical(mapping.domain);
  return uniqueSorted((db.flowAttributions ?? [])
    .filter(item =>
      canonical(item.domain) === domain &&
      item.ipAddress === mapping.ipAddress &&
      item.evidenceSourceType === mapping.evidenceSourceType)
    .map(item => item.confidenceClass))
    .sort((a, b) => (confidenceRank[a] ?? 9) - (confidenceRank[b] ?? 9));
}

function appProjection(x, spec = {}) {
  const { db, capture } = x;
  const out = {};
  const rows = db.packetRows ?? [];

  if (spec.dashboard) {
    const page = dashboard(db, capture.packets);
    out.dashboard = {
      summary: page.summary,
      dnsHealth: page.dnsHealth,
      topDomains: page.topDomains.map(entry => canonical(entry.domain)),
      rareDomains: page.rareDomains.map(entry => canonical(entry.domain)),
      encryptedDnsMessage: page.encryptedDns?.message ?? null,
      unknownTotal: page.unknownConnections?.total ?? 0,
      unknownByReason: page.unknownConnections?.byReason ?? {},
      allIndicatorOnly: page.findingsSummary?.allIndicatorOnly === true
    };
  }

  if (spec.explorer) {
    const page = packetExplorer(rows, spec.explorer.query ?? {});
    out.explorer = {
      total: page.total,
      pageCount: page.pageCount,
      rowIps: uniqueSorted(page.rows.map(row => row.destinationIp)),
      rowDomains: uniqueSorted(page.rows.map(row => row.domain?.canonical ?? row.destinationHostname))
    };
  }

  if (spec.graph) {
    const value = graph(db);
    const domainsByIp = new Map();
    for (const mapping of [...(db.mappings?.values?.() ?? db.mappings ?? [])]) {
      const ip = mapping.ipAddress;
      if (!domainsByIp.has(ip)) domainsByIp.set(ip, new Set());
      domainsByIp.get(ip).add(canonical(mapping.domain));
    }
    const shared = new Set([...domainsByIp].filter(([, domains]) => domains.size > 1).map(([ip]) => ip));
    out.graph = {
      edgeCount: value.edges.length,
      nodeCount: value.nodes.length,
      associationEdgeCount: value.edges.filter(edge => edge.associationOnly === true).length,
      falseSharedEdge: value.edges.some(edge => !edge.associationOnly && shared.has(edge.ipAddress) && edge.confidence !== 'Direct_Observation'),
      noFalseEdgeRule: typeof value.noFalseEdgeRule === 'string' && value.noFalseEdgeRule.length > 0
    };
  }

  if (spec.explanation) {
    const explanations = (db.flowAttributions ?? []).map(item => explanation(item));
    out.explanation = {
      count: explanations.length,
      allNonEmpty: explanations.every(text => typeof text === 'string' && text.trim().length > 0),
      directMentioned: explanations.some(text => text.startsWith('Direct observation:'))
    };
  }

  if (spec.exportJson) {
    const value = exportJson(db);
    out.exportJson = {
      format: value.format,
      formatVersion: value.formatVersion,
      mappingCount: value.mappings.length,
      findingCount: value.findings.length,
      requiredKeysPresent: (spec.exportJson.requiredKeys ?? []).every(key => key in value),
      allIndicators: value.findings.every(item => item.indicatorLabel === 'Indicator for analyst review')
    };
  }

  if (spec.exportCsv) {
    const csv = exportCsv(db);
    const lines = csv.trimEnd().split(/\r?\n/);
    out.exportCsv = {
      rowCount: Math.max(0, lines.length - 1),
      containsAll: (spec.exportCsv.contains ?? []).every(text => csv.includes(text)),
      headerPresent: lines[0]?.startsWith('domain,canonicalDomain,ipAddress') === true
    };
  }

  if (spec.journey) {
    const page = investigationPage(db, spec.journey.domain);
    out.journey = {
      domain: canonical(page.domain),
      totalClicks: page.journey?.totalClicks ?? null,
      withinLimit: (page.journey?.totalClicks ?? Infinity) <= (spec.journey.maxClicks ?? 3),
      hasPacketsRoute: page.navigation?.showPackets?.view === 'packets',
      hasReturnedPackets: page.navigation?.showPackets?.filters?.domain === canonical(spec.journey.domain)
    };
  }

  if (spec.notes) {
    const target = spec.notes.target;
    const note = db.createNote(target, spec.notes.text ?? 'analyst note', 1_000_000);
    const exported = db.canonicalExport();
    const restored = DomainDB.fromExport(exported, capture.packets);
    const restoredNotes = restored.notesFor(target);
    out.notes = {
      saved: Boolean(note.id),
      exportContains: exported.includes(JSON.stringify(spec.notes.text ?? 'analyst note').slice(1, -1)),
      restoredCount: restoredNotes.length,
      restoredText: restoredNotes[0]?.text ?? null
    };
  }

  if (spec.encryptedDns) {
    const page = dashboard(db, capture.packets);
    out.encryptedDns = {
      present: Boolean(page.encryptedDns),
      message: page.encryptedDns?.message ?? null,
      indicatorCount: page.encryptedDns?.findingIds?.length ?? 0
    };
  }

  if (spec.investigation) {
    const page = investigationPage(db, spec.investigation.domain);
    out.investigation = {
      domain: canonical(page.domain),
      dnsCount: page.dns.length,
      tlsCount: page.tls.length,
      httpCount: page.http.length,
      mappingCount: page.mappings.length,
      attributionCount: page.flowAttributions.length,
      perFlowConfidenceCount: page.perFlowConfidence.length,
      hasPacketsRoute: page.navigation?.showPackets?.view === 'packets'
    };
  }

  return out;
}

function appExpectation(spec = {}) {
  const expected = JSON.parse(JSON.stringify(spec));
  if (expected.explorer) delete expected.explorer.query;
  if (expected.exportJson) delete expected.exportJson.requiredKeys;
  if (expected.exportCsv) delete expected.exportCsv.contains;
  if (expected.journey) delete expected.journey.maxClicks;
  if (expected.notes) { delete expected.notes.target; delete expected.notes.text; }
  return expected;
}

export function projectResult(x, expected = {}) {
  const { db, capture, errors } = x;
  const mappings = [...(db.mappings instanceof Map ? db.mappings.values() : db.mappings ?? [])]
    .map(mapping => ({ ...mappingProjection(mapping), confidenceClasses: mappingConfidenceClasses(db, mapping) }))
    .sort((a, b) => a.domain.localeCompare(b.domain) || String(a.ip).localeCompare(String(b.ip)) || String(a.evidenceSourceType).localeCompare(String(b.evidenceSourceType)));
  const attributions = (db.flowAttributions ?? [])
    .map(attributionProjection)
    .sort((a, b) => String(a.domain ?? '').localeCompare(String(b.domain ?? '')) || String(a.flowId ?? '').localeCompare(String(b.flowId ?? '')) || String(a.evidenceSourceType ?? '').localeCompare(String(b.evidenceSourceType ?? '')));
  const flows = (db.flows ?? []).map(flowProjection).sort((a, b) => String(a.id).localeCompare(String(b.id)));
  return {
    packetCount: capture?.packets?.length ?? 0,
    dnsCount: (db.dns ?? []).length,
    dns: (db.dns ?? []).map(dnsProjection),
    tlsCount: (db.tls ?? []).length,
    tls: (db.tls ?? []).map(tlsProjection),
    quicCount: (db.quic ?? []).length,
    quic: (db.quic ?? []).map(tlsProjection),
    httpCount: (db.http ?? []).length,
    http: (db.http ?? []).map(httpProjection),
    flowCount: flows.length,
    flows,
    mappingCount: mappings.length,
    mappings,
    attributionCount: attributions.length,
    attributions,
    findingRuleIds: uniqueSorted((db.findings ?? []).map(item => item.ruleId)),
    parseErrorCodes: uniqueSorted((errors ?? []).map(item => item.code ?? item.type ?? 'Unknown')),
    reassemblyEvents: reassemblyProjection(db),
    notes: (db.notes ?? []).map(note => ({ target: note.targetId, text: note.text })),
    app: appProjection({ db, capture }, expected.app ?? {})
  };
}

/** Run a generated capture against its hand-authored expectation file. */
export function runScenario(pcapPath, expectedPath, options = {}) {
  const raw = JSON.parse(readFileSync(expectedPath, 'utf8'));
  const expected = expectedSchema(raw);
  const result = analyze(pcapPath, { ...(expected.config ?? {}), ...(options.config ?? {}) }, options);
  const actual = projectResult(result, { app: expected.expected?.app ?? expected.app });
  const problems = [];

  if (raw.packetCount != null) problems.push(...diff(raw.packetCount, actual.packetCount, '$.packetCount'));
  if (Array.isArray(raw.domainMappings)) {
    problems.push(...diff(raw.domainMappings, actual.mappings.map(mapping => ({
      domain: mapping.domain,
      ip: mapping.ip,
      evidenceSourceType: mapping.evidenceSourceType,
      confidenceClasses: mapping.confidenceClasses
    })), '$.domainMappings'));
  }
  if (Array.isArray(raw.findings)) {
    const required = raw.findings.map(item => typeof item === 'string' ? item : item.ruleId).filter(Boolean);
    problems.push(...includesDiff(required, actual.findingRuleIds, '$.findings'));
  }
  if (Array.isArray(raw.parseErrors)) {
    const required = raw.parseErrors.map(item => typeof item === 'string' ? item : item.code).filter(Boolean);
    problems.push(...includesDiff(required, actual.parseErrorCodes, '$.parseErrors'));
  }
  for (const value of raw.findingExcludes ?? []) {
    if (actual.findingRuleIds.includes(value)) problems.push(`$.findingExcludes: unexpected finding ${value}`);
  }
  for (const value of raw.parseErrorExcludes ?? []) {
    if (actual.parseErrorCodes.includes(value)) problems.push(`$.parseErrorExcludes: unexpected parse error ${value}`);
  }
  if (raw.expected) {
    const expectation = JSON.parse(JSON.stringify(raw.expected));
    const includeFields = {
      dnsIncludes: 'dns', tlsIncludes: 'tls', quicIncludes: 'quic', httpIncludes: 'http',
      flowIncludes: 'flows', mappingIncludes: 'mappings', attributionIncludes: 'attributions',
      reassemblyEventIncludes: 'reassemblyEvents',
      notesInclude: 'notes'
    };
    for (const [field, actualField] of Object.entries(includeFields)) {
      if (Array.isArray(expectation[field])) {
        problems.push(...includesDiff(expectation[field], actual[actualField], `$.expected.${field}`));
        delete expectation[field];
      }
    }
    if (expectation.app) expectation.app = appExpectation(raw.expected.app ?? {});
    problems.push(...diff(expectation, actual, '$.expected'));
  }

  return {
    scenarioId: expected.scenarioId,
    ok: problems.length === 0,
    problems,
    diff: problems,
    actual,
    expected,
    result
  };
}

/** Resolve the capture named by an expected document, falling back to the
 * legacy `<id>.pcap` convention when no captureFile field is present. */
export function capturePathFor(expectedPath, entry = {}) {
  if (entry.pcapPath) return entry.pcapPath;
  let captureFile = null;
  try {
    captureFile = JSON.parse(readFileSync(expectedPath, 'utf8')).captureFile ?? null;
  } catch {
    captureFile = null;
  }
  return captureFile ? join(dirname(expectedPath), captureFile) : expectedPath.replace(/\.expected\.json$/, '.pcap');
}

export function runScenarios(entries = [], options = {}) {
  const results = [];
  for (const entry of entries) {
    const path = typeof entry === 'string' ? entry : entry.expectedPath;
    const pcap = capturePathFor(path, typeof entry === 'string' ? {} : entry);
    try {
      results.push(runScenario(pcap, path, options));
    } catch (error) {
      results.push({ scenarioId: entry.scenarioId ?? path, ok: false, problems: [`threw ${error.name}: ${error.message}`], diff: [`threw ${error.name}: ${error.message}`] });
    }
  }
  return results;
}
