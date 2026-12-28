import { ConfidenceClass, CONFIDENCE_CLASSES, SEVERITY_ORDER, Severity } from './models.js';
import { normalizeDomain, normalizeHttpHostOrNull, sanitize, escapeHtml } from './normalize.js';
import { typeName } from './dns.js';
import { formatBytes, formatDuration, formatTimestamp } from './storyline.js';

const confidenceRank = {
  [ConfidenceClass.DIRECT]: 0,
  [ConfidenceClass.STRONG]: 1,
  [ConfidenceClass.WEAK]: 2,
  [ConfidenceClass.UNVERIFIED]: 3
};
const mappingValues = db => db?.mappings instanceof Map ? [...db.mappings.values()] : [...(db?.mappings ?? [])];
const attributionValues = db => [...(db?.flowAttributions ?? [])];
const flowsOf = db => [...(db?.flows ?? [])];
const rowsOf = (db, packets) => (Array.isArray(packets) && packets.length ? packets : (db?.packetRows ?? []));
const canonical = value => {
  if (value && typeof value === 'object' && value.canonical) return value.canonical;
  const source = typeof value === 'string' ? value : (value?.original ?? value?.canonical ?? '');
  const result = normalizeDomain(source);
  return result.error ? String(source).toLowerCase().replace(/\.$/, '') : result.value.canonical;
};
const domainOf = value => {
  if (value && typeof value === 'object' && value.canonical) return value;
  const result = normalizeDomain(String(value ?? ''));
  return result.error ? { canonical: String(value ?? ''), original: String(value ?? ''), unicodeForm: null } : result.value;
};
const rowTimestamp = row => row?.timestamp ?? row?.captureTimestamp ?? null;
const rowSourceIp = row => row?.srcIp ?? row?.sourceIp ?? null;
const rowDestinationIp = row => row?.dstIp ?? row?.destinationIp ?? null;
const rowSourcePort = row => row?.srcPort ?? row?.sourcePort ?? null;
const rowDestinationPort = row => row?.dstPort ?? row?.destinationPort ?? null;
const rowLength = row => row?.length ?? row?.capturedLength ?? row?.originalLength ?? 0;
const rangeValues = range => {
  if (Array.isArray(range)) return { start: range[0] ?? -Infinity, end: range[1] ?? Infinity };
  return { start: range?.start ?? -Infinity, end: range?.end ?? Infinity };
};
const inside = (timestamp, range) => timestamp == null || (timestamp >= range.start && timestamp <= range.end);
const flowById = db => new Map(flowsOf(db).map(flow => [flow.id, flow]));
const uniqueBy = (items, key) => {
  const seen = new Set();
  return items.filter(item => {
    const value = key(item);
    if (seen.has(value)) return false;
    seen.add(value);
    return true;
  });
};
const evidenceKey = ref => `${ref.packetNumber}|${ref.byteOffset}|${ref.captureTimestamp ?? ''}`;
const uniqueEvidence = refs => uniqueBy((refs ?? []).flat(4).filter(ref => ref && typeof ref.packetNumber === 'number'), evidenceKey);

function mappingConfidence(db, domain, ip) {
  const matches = attributionValues(db).filter(item => canonical(item.domain) === canonical(domain) && item.ipAddress === ip);
  return [...new Set(matches.map(item => item.confidenceClass).filter(Boolean))];
}

function inferUnknownReason(db, attribution) {
  if (!attribution) return 'missing packets';
  if (attribution.unknownReason) return attribution.unknownReason;
  const flow = flowById(db).get(attribution.flowId) ?? null;
  const ip = attribution.ipAddress;
  const domains = mappingValues(db).filter(mapping => mapping.ipAddress === ip).map(mapping => canonical(mapping.domain));
  if (new Set(domains).size > 1) return 'shared IP';
  const dnsAnswers = (db.dns ?? []).some(observation => (observation.answerRecords ?? []).some(record =>
    ['A', 'AAAA'].includes(record.rrType) && record.rdata === ip));
  const encryptedFlow = (db.findings ?? []).some(item =>
    ['dot-likely', 'doh-likely'].includes(item.ruleId) && item.id === `${item.ruleId}:${flow?.id}`);
  if (flow?.dstPort === 853 || flow?.srcPort === 853) return encryptedFlow ? 'encrypted DNS' : 'insufficient evidence';
  if ([flow?.srcPort, flow?.dstPort].some(port => [53, 5353, 5355].includes(port))) return 'resolver traffic';
  if (flow?.dstPort === 443) {
    if (encryptedFlow) return 'encrypted DNS';
    if (!dnsAnswers) return 'no SNI';
  }
  if (!dnsAnswers) return 'no DNS observed';
  return 'insufficient evidence';
}

/* -------------------------------------------------------------------------- */
/* Requirement 12: Overview Dashboard                                          */
/* -------------------------------------------------------------------------- */

export function dashboard(db, packets = [], range = [-Infinity, Infinity], options = {}) {
  const window = rangeValues(range);
  const rows = rowsOf(db, packets).filter(row => inside(rowTimestamp(row), window));
  const mappings = mappingValues(db).filter(mapping =>
    inside(mapping.firstSeen ?? mapping.observationWindowStart ?? 0, window)
    || inside(mapping.lastSeen ?? mapping.firstSeen ?? 0, window));
  const dns = (db.dns ?? []).filter(observation => inside(observation.responseTimestamp ?? observation.queryTimestamp ?? null, window));
  const flows = flowsOf(db).filter(flow => inside(flow.firstSeen ?? flow.timestamp ?? null, window));
  const attributions = attributionValues(db).filter(attribution => {
    const flow = flowById(db).get(attribution.flowId);
    return inside(flow?.firstSeen ?? flow?.timestamp ?? null, window);
  });
  const findings = (db.findings ?? []).filter(item => inside(item.timestamp ?? null, window));

  const internalHosts = new Set([
    ...flows.map(flow => flow.internalHost).filter(Boolean),
    ...attributions.map(item => item.internalHost).filter(Boolean),
    ...rows.map(row => row.internalHost).filter(Boolean),
    ...mappings.flatMap(mapping => mapping.internalHosts ?? []).filter(Boolean)
  ]);
  const domains = new Set([
    ...mappings.map(mapping => canonical(mapping.domain)).filter(Boolean),
    ...attributions.map(item => canonical(item.domain)).filter(Boolean)
  ]);
  const timestamps = rows.map(rowTimestamp).filter(value => value != null);
  const firstTimestamp = timestamps.length ? Math.min(...timestamps) : null;
  const lastTimestamp = timestamps.length ? Math.max(...timestamps) : null;

  const protocolMap = new Map();
  for (const row of rows) {
    const name = row.protocol ?? row.transport ?? 'Unknown';
    if (!protocolMap.has(name)) protocolMap.set(name, { protocol: name, packetCount: 0, byteCount: 0, parseErrors: 0 });
    const stats = protocolMap.get(name);
    stats.packetCount++;
    stats.byteCount += rowLength(row);
    if (row.parseError) stats.parseErrors++;
  }
  for (const error of db.errors ?? []) {
    const name = error.component ?? 'Unknown';
    if (!protocolMap.has(name)) protocolMap.set(name, { protocol: name, packetCount: 0, byteCount: 0, parseErrors: 0 });
    protocolMap.get(name).parseErrors++;
  }

  const domainConnections = new Map();
  for (const attribution of attributions) {
    const name = canonical(attribution.domain);
    if (!name) continue;
    if (!domainConnections.has(name)) domainConnections.set(name, { domain: domainOf(attribution.domain), connectionCount: 0, confidenceClasses: new Set() });
    const entry = domainConnections.get(name);
    entry.connectionCount++;
    if (attribution.confidenceClass) entry.confidenceClasses.add(attribution.confidenceClass);
  }
  for (const mapping of mappings) {
    const name = canonical(mapping.domain);
    if (!name) continue;
    if (!domainConnections.has(name)) domainConnections.set(name, { domain: domainOf(mapping.domain), connectionCount: 0, confidenceClasses: new Set() });
  }
  const topDomains = [...domainConnections.values()]
    .map(entry => ({
      domain: entry.domain,
      connectionCount: entry.connectionCount,
      confidenceClasses: [...entry.confidenceClasses].sort((a, b) => (confidenceRank[a] ?? 9) - (confidenceRank[b] ?? 9)),
      navigation: { view: 'investigation', domain: entry.domain.canonical }
    }))
    .sort((a, b) => b.connectionCount - a.connectionCount || canonical(a.domain).localeCompare(canonical(b.domain)))
    .slice(0, 10);

  const hostBytes = new Map();
  for (const flow of flows) {
    const host = flow.internalHost;
    if (!host) continue;
    if (!hostBytes.has(host)) hostBytes.set(host, { internalHost: host, bytesTransmitted: 0, bytesReceived: 0, packetCount: 0 });
    const entry = hostBytes.get(host);
    entry.bytesTransmitted += flow.bytesSent ?? 0;
    entry.bytesReceived += flow.bytesReceived ?? 0;
    entry.packetCount += flow.packetCount ?? 0;
  }
  const topInternalHosts = [...hostBytes.values()]
    .map(entry => ({ ...entry, navigation: { view: 'packets', filters: { internalHost: entry.internalHost } } }))
    .sort((a, b) => b.bytesTransmitted - a.bytesTransmitted || a.internalHost.localeCompare(b.internalHost))
    .slice(0, 10);

  const destinationMap = new Map();
  for (const row of rows) {
    const ip = rowDestinationIp(row);
    if (!ip) continue;
    if (!destinationMap.has(ip)) destinationMap.set(ip, { ipAddress: ip, packetCount: 0, byteCount: 0 });
    const entry = destinationMap.get(ip);
    entry.packetCount++;
    entry.byteCount += rowLength(row);
  }
  const topDestinationIps = [...destinationMap.values()]
    .sort((a, b) => b.packetCount - a.packetCount || b.byteCount - a.byteCount || a.ipAddress.localeCompare(b.ipAddress))
    .slice(0, 10)
    .map(entry => ({ ...entry, navigation: { view: 'packets', filters: { dstIp: entry.ipAddress } } }));

  const newlySeenDomains = [...mappings]
    .filter(mapping => !options.baseline || !(options.baseline instanceof Set ? options.baseline : new Set(options.baseline)).has(canonical(mapping.domain)))
    .sort((a, b) => (a.firstSeen ?? 0) - (b.firstSeen ?? 0) || canonical(a.domain).localeCompare(canonical(b.domain)))
    .slice(0, 50)
    .map(mapping => ({ domain: mapping.domain, firstSeen: mapping.firstSeen ?? null, ipAddress: mapping.ipAddress, navigation: { view: 'investigation', domain: canonical(mapping.domain) } }));
  const rareThreshold = options.rareThreshold ?? 2;
  const rareDomains = [...domainConnections.values()]
    .filter(entry => entry.connectionCount > 0 && entry.connectionCount <= rareThreshold)
    .sort((a, b) => a.connectionCount - b.connectionCount || canonical(a.domain).localeCompare(canonical(b.domain)))
    .slice(0, 50)
    .map(entry => ({ domain: entry.domain, connectionCount: entry.connectionCount, navigation: { view: 'investigation', domain: entry.domain.canonical } }));

  const dnsHealth = {
    nxdomain: dns.filter(observation => observation.responseCode === 'NXDOMAIN').length,
    servfail: dns.filter(observation => observation.responseCode === 'SERVFAIL').length,
    unanswered: dns.filter(observation => observation.flags?.unanswered).length,
    unsolicited: dns.filter(observation => observation.flags?.unsolicited).length,
    totalQueries: dns.filter(observation => observation.queryEvidence || observation.rawQueryBytes || observation.queryTimestamp != null).length,
    totalResponses: dns.filter(observation => observation.responseTimestamp != null).length
  };

  const unverified = attributions.filter(attribution => !attribution.domain || attribution.confidenceClass === ConfidenceClass.UNVERIFIED);
  const byReason = {};
  for (const attribution of unverified) {
    const reason = inferUnknownReason(db, attribution);
    byReason[reason] = (byReason[reason] ?? 0) + 1;
  }
  const unknownConnections = {
    total: new Set(unverified.map(item => item.flowId ?? item.id)).size,
    byReason,
    navigation: { view: 'packets', filters: { confidenceClass: ConfidenceClass.UNVERIFIED } }
  };

  const encryptedFindings = findings.filter(item => ['dot-likely', 'doh-likely'].includes(item.ruleId));
  const encryptedDns = encryptedFindings.length ? {
    message: 'Encrypted DNS likely, domain mapping may be incomplete.',
    findingIds: encryptedFindings.map(item => item.id),
    navigation: { view: 'packets', filters: { findingIds: encryptedFindings.map(item => item.id) } }
  } : null;

  const findingSummary = {};
  for (const severity of SEVERITY_ORDER) findingSummary[severity] = 0;
  for (const item of findings) findingSummary[item.severity] = (findingSummary[item.severity] ?? 0) + 1;
  const findingsBySeverity = SEVERITY_ORDER.map(severity => ({
    severity,
    count: findingSummary[severity] ?? 0,
    findings: findings.filter(item => item.severity === severity).map(item => ({
      id: item.id, ruleId: item.ruleId, label: item.label, severity: item.severity,
      isIndicatorOnly: true, navigation: { view: 'finding', findingId: item.id }
    }))
  }));

  return {
    timeRange: { start: firstTimestamp, end: lastTimestamp, selector: { start: window.start, end: window.end } },
    summary: {
      captureDuration: firstTimestamp != null && lastTimestamp != null ? lastTimestamp - firstTimestamp : 0,
      firstTimestamp, lastTimestamp,
      totalPacketCount: rows.length,
      totalUniqueInternalHosts: internalHosts.size,
      totalUniqueDomains: domains.size,
      totalMappings: mappings.length,
      totalFlowAttributions: attributions.length
    },
    perProtocolStats: [...protocolMap.values()].sort((a, b) => a.protocol.localeCompare(b.protocol)),
    topDomains,
    topInternalHosts,
    topDestinationIps,
    newlySeenDomains,
    rareDomains,
    dnsHealth,
    unknownConnections,
    encryptedDns,
    findingsSummary: {
      bySeverity: findingsBySeverity,
      total: findings.length,
      allIndicatorOnly: findings.every(item => item.isIndicatorOnly === true)
    },
    notices: [
      ...((db.config?.internalCIDR?.length ?? 0) === 0
        ? ['Internal host classification is unknown: no internal CIDR is configured.']
        : []),
      ...(encryptedDns ? [encryptedDns.message] : [])
    ],
    navigation: {
      packets: { view: 'packets', filters: { timeStart: firstTimestamp, timeEnd: lastTimestamp } },
      domains: { view: 'packetExplorer', filters: { viewMode: 'domain' } },
      dns: { view: 'packets', filters: { protocol: 'DNS' } },
      findings: { view: 'findings' }
    }
  };
}

/* -------------------------------------------------------------------------- */
/* Requirement 14: Enriched Packet Explorer                                    */
/* -------------------------------------------------------------------------- */

const COLUMN_KEYS = Object.freeze([
  'packetNumber', 'timestamp', 'sourceIp', 'sourceHostname', 'destinationIp',
  'destinationHostname', 'sourcePort', 'destinationPort', 'protocol', 'length'
]);

function matchesFilters(row, filters) {
  const sourceIp = rowSourceIp(row), destinationIp = rowDestinationIp(row);
  const sourcePort = rowSourcePort(row), destinationPort = rowDestinationPort(row);
  const domain = canonical(row.domain ?? row.dstHostname ?? '');
  const testIp = value => sourceIp === value || destinationIp === value;
  if (filters.ip && !testIp(filters.ip)) return false;
  if (filters.srcIp && sourceIp !== filters.srcIp) return false;
  if (filters.dstIp && destinationIp !== filters.dstIp) return false;
  if (filters.port != null && String(sourcePort) !== String(filters.port) && String(destinationPort) !== String(filters.port)) return false;
  if (filters.srcPort != null && String(sourcePort) !== String(filters.srcPort)) return false;
  if (filters.dstPort != null && String(destinationPort) !== String(filters.dstPort)) return false;
  if (filters.protocol && String(row.protocol ?? row.transport ?? '').toLowerCase() !== String(filters.protocol).toLowerCase()) return false;
  if (filters.domain && !domain.includes(canonical(filters.domain))) return false;
  if (filters.evidenceType && row.evidenceType !== filters.evidenceType) return false;
  if (filters.confidenceClass && row.domainConfidence !== filters.confidenceClass) return false;
  if (filters.internalHost && row.internalHost !== filters.internalHost) return false;
  if (filters.findingId && !(row.findingIds ?? []).includes(filters.findingId)) return false;
  if (filters.findingIds?.length && !filters.findingIds.some(id => (row.findingIds ?? []).includes(id))) return false;
  if (filters.timeStart != null && (rowTimestamp(row) == null || rowTimestamp(row) < filters.timeStart)) return false;
  if (filters.timeEnd != null && (rowTimestamp(row) == null || rowTimestamp(row) > filters.timeEnd)) return false;
  return true;
}

function searchableText(row) {
  return [
    rowSourceIp(row), rowDestinationIp(row), row.srcHostname, row.dstHostname,
    row.protocol, row.transport, row.domain?.canonical, row.evidenceType,
    rowSourcePort(row), rowDestinationPort(row)
  ].filter(value => value != null).join(' ').toLowerCase();
}

function displayRow(row, viewMode) {
  const ipOnly = viewMode === 'ip';
  const hasDomain = Boolean(row.domain?.canonical || row.dstHostname);
  const unknownText = `Domain unknown (${row.domainUnknownReason ?? 'insufficient evidence'})`;
  const destinationHostname = ipOnly ? null : (hasDomain ? (row.domain?.canonical ?? row.dstHostname) : unknownText);
  const sourceHostname = ipOnly ? null : (row.srcHostname ?? null);
  return {
    ...row,
    sourceHostname,
    destinationHostname,
    sourceIp: rowSourceIp(row),
    destinationIp: rowDestinationIp(row),
    sourcePort: rowSourcePort(row),
    destinationPort: rowDestinationPort(row),
    timestamp: rowTimestamp(row),
    length: rowLength(row),
    display: viewMode === 'ip'
      ? { source: rowSourceIp(row), destination: rowDestinationIp(row), hostname: null }
      : viewMode === 'domain'
        ? { source: destinationHostname ?? rowSourceIp(row), destination: destinationHostname ?? rowDestinationIp(row), hostname: destinationHostname }
        : { source: `${rowSourceIp(row)}${sourceHostname ? ` (${sourceHostname})` : ''}`, destination: `${rowDestinationIp(row)}${destinationHostname ? ` (${destinationHostname})` : ''}`, hostname: destinationHostname },
    navigation: {
      packets: { view: 'packets', filters: { packetNumber: row.packetNumber } },
      domain: hasDomain ? { view: 'investigation', domain: row.domain?.canonical ?? row.dstHostname } : null,
      host: row.internalHost ? { view: 'packets', filters: { internalHost: row.internalHost } } : null
    }
  };
}

function compareRows(a, b, key, direction) {
  const directionValue = direction === 'desc' ? -1 : 1;
  const get = row => {
    switch (key) {
      case 'timestamp': return rowTimestamp(row);
      case 'sourceIp': return rowSourceIp(row);
      case 'sourceHostname': return row.srcHostname ?? '';
      case 'destinationIp': return rowDestinationIp(row);
      case 'destinationHostname': return row.domain?.canonical ?? row.dstHostname ?? '';
      case 'sourcePort': return rowSourcePort(row);
      case 'destinationPort': return rowDestinationPort(row);
      case 'protocol': return row.protocol ?? '';
      case 'length': return rowLength(row);
      default: return row.packetNumber ?? 0;
    }
  };
  const left = get(a), right = get(b);
  let comparison;
  if (typeof left === 'number' && typeof right === 'number') comparison = left - right;
  else comparison = String(left ?? '').localeCompare(String(right ?? ''));
  if (comparison !== 0) return comparison * directionValue;
  return (a.packetNumber ?? 0) - (b.packetNumber ?? 0);
}

export function packetExplorer(packets = [], options = {}) {
  const page = Math.max(1, Math.floor(Number(options.page) || 1));
  const size = Math.min(5000, Math.max(1, Math.floor(Number(options.size) || 500)));
  const viewMode = ['ip', 'domain', 'combined'].includes(options.viewMode) ? options.viewMode : 'combined';
  const filters = options.filters ?? {};
  const text = String(options.text ?? '').trim().toLowerCase();
  const sortBy = COLUMN_KEYS.includes(options.sortBy) ? options.sortBy : 'packetNumber';
  const sortDir = options.sortDir === 'desc' ? 'desc' : 'asc';

  let filtered = packets;
  if (text || Object.keys(filters).length) {
    filtered = [];
    for (const row of packets) {
      if (!matchesFilters(row, filters)) continue;
      if (text && !searchableText(row).includes(text)) continue;
      filtered.push(row);
    }
  }
  if (sortBy !== 'packetNumber' || sortDir !== 'asc') {
    filtered = [...filtered].sort((a, b) => compareRows(a, b, sortBy, sortDir));
  }
  const total = filtered.length;
  const pageCount = Math.max(1, Math.ceil(total / size));
  const rows = filtered.slice((page - 1) * size, page * size).map(row => displayRow(row, viewMode));
  const filterNavigation = { ...filters, text, viewMode, sortBy, sortDir };
  return {
    total, page, size, pageCount, viewMode, sortBy, sortDir,
    columns: [
      { key: 'packetNumber', label: 'Packet' },
      { key: 'timestamp', label: 'Timestamp' },
      { key: 'sourceIp', label: 'Source IP' },
      { key: 'sourceHostname', label: 'Source hostname' },
      { key: 'destinationIp', label: 'Destination IP' },
      { key: 'destinationHostname', label: 'Destination hostname' },
      { key: 'sourcePort', label: 'Source port' },
      { key: 'destinationPort', label: 'Destination port' },
      { key: 'protocol', label: 'Protocol' },
      { key: 'length', label: 'Packet length' }
    ],
    rows,
    filters: filterNavigation,
    navigation: {
      packets: { view: 'packets', filters: filterNavigation },
      investigation: rows.find(row => row.domain?.canonical)?.navigation?.domain ?? null,
      nextPage: page < pageCount ? { view: 'packetExplorer', page: page + 1, filters: filterNavigation } : null,
      previousPage: page > 1 ? { view: 'packetExplorer', page: page - 1, filters: filterNavigation } : null
    },
    glossary: tooltips()
  };
}

/* -------------------------------------------------------------------------- */
/* Requirement 15: Communication Intelligence                                 */
/* -------------------------------------------------------------------------- */

function emptyHost(ip) {
  return {
    ipAddress: ip, domains: [], directions: new Set(), protocols: new Set(), ports: new Set(),
    packetCount: 0, bytesSent: 0, bytesReceived: 0, firstSeen: null, lastSeen: null,
    packetNumbers: new Set()
  };
}

export function communicationIntelligence(db, packets = []) {
  const hosts = new Map();
  const ensure = ip => {
    if (!ip) return null;
    if (!hosts.has(ip)) hosts.set(ip, emptyHost(ip));
    return hosts.get(ip);
  };
  for (const attribution of attributionValues(db)) {
    const domain = domainOf(attribution.domain);
    const name = canonical(domain);
    // Unverified attributions can have no domain at all. They must not create
    // a blank domain entry (or a link to an empty investigation page).
    if (!name) continue;
    const host = ensure(attribution.internalHost);
    if (!host) continue;
    const key = `${name}|${attribution.evidenceSourceType ?? ''}|${attribution.confidenceClass ?? ''}`;
    if (!host.domains.some(entry => `${canonical(entry.domain)}|${entry.evidenceSourceType ?? ''}|${entry.confidenceClass ?? ''}` === key)) {
      host.domains.push({
        domain,
        evidenceSourceType: attribution.evidenceSourceType ?? null,
        confidenceClass: attribution.confidenceClass ?? null,
        flowId: attribution.flowId ?? null,
        navigation: { view: 'investigation', domain: name }
      });
    }
  }
  const rows = rowsOf(db, packets);
  const knownHosts = new Set(hosts.keys());
  for (const row of rows) {
    const ip = row.internalHost
      ?? (knownHosts.has(rowSourceIp(row)) ? rowSourceIp(row) : null)
      ?? (knownHosts.has(rowDestinationIp(row)) ? rowDestinationIp(row) : null)
      ?? (row.internalHost ? row.internalHost : null);
    if (!ip) continue;
    const host = ensure(ip);
    const timestamp = rowTimestamp(row);
    if (rowSourceIp(row) === ip) {
      host.directions.add('outbound');
      host.bytesSent += rowLength(row);
    }
    if (rowDestinationIp(row) === ip) {
      host.directions.add('inbound');
      host.bytesReceived += rowLength(row);
    }
    const protocol = row.protocol ?? row.transport;
    if (protocol) host.protocols.add(protocol);
    if (rowSourceIp(row) === ip && rowSourcePort(row) != null) host.ports.add(rowSourcePort(row));
    if (rowDestinationIp(row) === ip && rowDestinationPort(row) != null) host.ports.add(rowDestinationPort(row));
    host.packetCount++;
    if (row.packetNumber != null) host.packetNumbers.add(row.packetNumber);
    if (timestamp != null) {
      host.firstSeen = host.firstSeen == null ? timestamp : Math.min(host.firstSeen, timestamp);
      host.lastSeen = host.lastSeen == null ? timestamp : Math.max(host.lastSeen, timestamp);
    }
  }
  return [...hosts.values()]
    .sort((a, b) => a.ipAddress.localeCompare(b.ipAddress))
    .map(host => ({
      ipAddress: host.ipAddress,
      domains: host.domains.sort((a, b) => canonical(a.domain).localeCompare(canonical(b.domain)) || String(a.evidenceSourceType).localeCompare(String(b.evidenceSourceType))),
      directions: [...host.directions].sort(),
      protocols: [...host.protocols].sort(),
      ports: [...host.ports].sort((a, b) => a - b),
      packetCount: host.packetCount,
      packetNumbers: [...host.packetNumbers].sort((a, b) => a - b),
      bytesSent: host.bytesSent,
      bytesReceived: host.bytesReceived,
      firstSeen: host.firstSeen,
      lastSeen: host.lastSeen,
      navigation: {
        packets: { view: 'packets', filters: { internalHost: host.ipAddress } },
        domains: host.domains.map(entry => entry.navigation)
      }
    }));
}

/* -------------------------------------------------------------------------- */
/* Requirement 16: Domain Investigation Page                                   */
/* -------------------------------------------------------------------------- */

function timestampOfObservation(observation) {
  return observation?.responseTimestamp ?? observation?.queryTimestamp ?? observation?.captureTimestamp ?? 0;
}

function addTimeline(timeline, entry) {
  if (!entry) return;
  timeline.push({
    id: entry.id ?? `${entry.type}-${timeline.length}`,
    timestamp: entry.timestamp ?? 0,
    type: entry.type,
    summary: entry.summary,
    evidenceRefs: entry.evidenceRefs ?? [],
    navigation: entry.navigation ?? null
  });
}

export function investigationPage(db, canonicalInput, options = {}) {
  const domain = canonical(canonicalInput);
  const mappings = mappingValues(db).filter(mapping => canonical(mapping.domain) === domain);
  const flowAttributions = attributionValues(db).filter(item => canonical(item.domain) === domain);
  const dns = (db.dns ?? []).filter(observation =>
    canonical(observation.queryName) === domain
    || (observation.answerRecords ?? []).some(record => canonical(record.name) === domain || canonical(record.rdata) === domain)
    || (observation.cnameChain ?? []).some(record => canonical(record.name) === domain || canonical(record.rdata) === domain));
  const tls = [...(db.tls ?? []), ...(db.quic ?? [])].filter(observation => observation.sni?.kind === 'Present' && canonical(observation.sni.name) === domain);
  const http = (db.http ?? []).filter(observation =>
    normalizeHttpHostOrNull(observation.hostValue)?.canonical === domain);
  const findings = (db.findings ?? []).filter(item =>
    (item.affectedDomains ?? []).some(value => canonical(value) === domain)
    || String(item.description ?? '').toLowerCase().includes(domain));

  // A host is associated with the domain only when it has its own DNS or
  // direct evidence. A flow that merely reached the same resolved IP is
  // reported separately as "same IP only".
  const evidenceHosts = new Set([
    ...mappings.flatMap(mapping => mapping.internalHosts ?? []),
    ...flowAttributions.filter(item => !item.sameIpOnly).map(item => item.internalHost),
    ...dns.map(observation => observation.clientIp),
    ...tls.map(observation => observation.srcIp),
    ...http.map(observation => observation.srcIp)
  ].filter(Boolean));
  const sameIpOnlyHosts = new Set(flowAttributions
    .filter(item => item.sameIpOnly && item.internalHost && !evidenceHosts.has(item.internalHost))
    .map(item => item.internalHost));

  const ips = [...new Set([
    ...mappings.map(mapping => mapping.ipAddress),
    ...flowAttributions.map(item => item.ipAddress),
    ...tls.map(observation => observation.dstIp),
    ...http.map(observation => observation.dstIp)
  ].filter(Boolean))].sort().map(ipAddress => {
    const related = flowAttributions.filter(item => item.ipAddress === ipAddress);
    const relatedMappings = mappings.filter(mapping => mapping.ipAddress === ipAddress);
    return {
      ipAddress,
      confidenceClasses: [...new Set(related.map(item => item.confidenceClass).filter(Boolean))].sort((a, b) => (confidenceRank[a] ?? 9) - (confidenceRank[b] ?? 9)),
      internalHosts: [...new Set([
        ...relatedMappings.flatMap(mapping => mapping.internalHosts ?? []),
        ...related.filter(item => !item.sameIpOnly).map(item => item.internalHost)
      ].filter(Boolean))].sort(),
      sameIpOnlyHosts: [...new Set(related.filter(item => item.sameIpOnly).map(item => item.internalHost).filter(Boolean))].sort(),
      evidenceSourceTypes: [...new Set([
        ...relatedMappings.map(mapping => mapping.evidenceSourceType),
        ...related.map(item => item.evidenceSourceType)
      ].filter(Boolean))].sort(),
      navigation: { view: 'packets', filters: { ip: ipAddress, domain } }
    };
  });
  const hostNavigation = host => ({
    ipAddress: host,
    navigation: { view: 'packets', filters: { internalHost: host, domain } }
  });
  const internalHosts = [...evidenceHosts].sort().map(hostNavigation);
  const separatedSameIpOnlyHosts = [...sameIpOnlyHosts].sort().map(hostNavigation);

  const timeline = [];
  for (const observation of dns) {
    addTimeline(timeline, {
      id: observation.id, timestamp: timestampOfObservation(observation), type: observation.sourceType ?? 'DNS',
      summary: `${observation.sourceType ?? 'DNS'} ${observation.queryName?.canonical ?? domain}${observation.responseCode ? ` ${observation.responseCode}` : ''}`,
      evidenceRefs: uniqueEvidence([observation.queryEvidence, observation.responseEvidence]),
      navigation: { view: 'packets', filters: { dnsObservationId: observation.id } }
    });
  }
  for (const observation of tls) {
    addTimeline(timeline, {
      id: observation.id, timestamp: observation.captureTimestamp ?? 0, type: observation.quicVersion != null ? 'QUIC' : 'TLS',
      summary: `TLS/QUIC SNI ${domain} to ${observation.dstIp ?? 'unknown address'}`,
      evidenceRefs: uniqueEvidence(observation.evidence),
      navigation: { view: 'packets', filters: { tlsObservationId: observation.id } }
    });
  }
  for (const observation of http) {
    addTimeline(timeline, {
      id: observation.id, timestamp: observation.captureTimestamp ?? 0, type: observation.version ?? 'HTTP',
      summary: `${observation.version ?? 'HTTP'} ${observation.method ?? ''} ${observation.path ?? ''} Host ${domain}`.trim(),
      evidenceRefs: uniqueEvidence(observation.evidence),
      navigation: { view: 'packets', filters: { httpObservationId: observation.id } }
    });
  }
  timeline.sort((a, b) => a.timestamp - b.timestamp || a.id.localeCompare(b.id));

  const packetNumbers = new Set();
  const collectRefs = refs => (refs ?? []).flat(4).forEach(ref => { if (ref?.packetNumber != null) packetNumbers.add(ref.packetNumber); });
  for (const mapping of mappings) collectRefs(mapping.evidenceRefs);
  for (const attribution of flowAttributions) collectRefs(attribution.evidenceRefs);
  for (const observation of dns) collectRefs([observation.queryEvidence, observation.responseEvidence]);
  for (const observation of tls) collectRefs(observation.evidence);
  for (const observation of http) collectRefs(observation.evidence);
  for (const finding of findings) collectRefs(finding.evidenceRefs);
  let byteCount = 0;
  if (db.packets instanceof Map) {
    for (const number of packetNumbers) {
      const packet = db.packets.get(number);
      if (packet) byteCount += packet.capturedLength ?? packet.originalLength ?? 0;
    }
  }

  const notes = typeof db.notesFor === 'function' ? db.notesFor(`domain:${domain}`) : (db.notes ?? []).filter(note => note.targetId === `domain:${domain}`);
  const tags = typeof db.tagsFor === 'function' ? db.tagsFor(`domain:${domain}`) : (db.tags ?? []).filter(tag => tag.targetId === `domain:${domain}`);
  const userCreatedMappings = mappings.filter(mapping => mapping.isUserCreated).map(mapping => ({
    ...mapping, label: 'User-created'
  }));
  const evidenceMappings = mappings.filter(mapping => !mapping.isUserCreated).map(mapping => ({
    ...mapping, label: 'Evidence-derived'
  }));

  return {
    domain: domainOf(mappings[0]?.domain ?? domain),
    mappings,
    userCreatedMappings,
    evidenceMappings,
    ips,
    internalHosts,
    sameIpOnlyHosts: separatedSameIpOnlyHosts,
    flowAttributions: flowAttributions.map(attribution => ({
      ...attribution,
      plainEnglish: explanation(attribution),
      navigation: { view: 'packets', filters: { flowId: attribution.flowId, domain } }
    })),
    perFlowConfidence: flowAttributions.map(attribution => ({
      domain: domainOf(attribution.domain), ipAddress: attribution.ipAddress,
      internalHost: attribution.internalHost, flowId: attribution.flowId,
      confidenceClass: attribution.confidenceClass, evidenceSourceType: attribution.evidenceSourceType,
      sameIpOnly: Boolean(attribution.sameIpOnly),
      explanation: explanation(attribution)
    })),
    dns: dns.map(observation => ({
      ...observation,
      queryTypeName: observation.queryType == null ? null : typeName(observation.queryType)
    })),
    tls, http, findings, timeline,
    totalByteCount: byteCount,
    totalPacketCount: packetNumbers.size,
    notes, tags,
    glossary: tooltips(),
    navigation: {
      showPackets: { view: 'packets', domain, filters: { domain } },
      showHost: internalHosts[0]?.navigation ?? null,
      showIp: ips[0]?.navigation ?? null,
      showFinding: findings[0] ? { view: 'finding', findingId: findings[0].id } : null,
      addNote: { action: 'createNote', target: `domain:${domain}` },
      editNote: { action: 'updateNote', target: `domain:${domain}` },
      deleteNote: { action: 'deleteNote', target: `domain:${domain}` },
      applyTag: { action: 'applyTag', target: `domain:${domain}` },
      removeTag: { action: 'removeTag', target: `domain:${domain}` },
      addUserMapping: { action: 'createUserMapping', domain }
    },
    journey: {
      dashboardToDomain: { clicks: 1, route: { view: 'investigation', domain } },
      domainToPackets: { clicks: 1, route: { view: 'packets', filters: { domain } } },
      totalClicks: 2
    },
    ...(options.includeRaw ? { raw: { dns, tls, http } } : {})
  };
}

/* -------------------------------------------------------------------------- */
/* Requirement 17: Domain-Aware Network Graph                                  */
/* -------------------------------------------------------------------------- */

export function graph(db, options = {}) {
  const mappings = mappingValues(db);
  const attributions = attributionValues(db);
  const flows = flowById(db);
  const sharedIps = new Set();
  const domainsByIp = new Map();
  for (const mapping of mappings) {
    const ip = mapping.ipAddress;
    if (!ip) continue;
    if (!domainsByIp.has(ip)) domainsByIp.set(ip, new Set());
    domainsByIp.get(ip).add(canonical(mapping.domain));
  }
  for (const [ip, domains] of domainsByIp) if (domains.size > 1) sharedIps.add(ip);

  const confidenceFilter = options.confidenceClass ?? options.confidenceClasses;
  const allowedConfidence = confidenceFilter == null ? null : new Set(Array.isArray(confidenceFilter) ? confidenceFilter : [confidenceFilter]);
  const range = options.timeRange ? rangeValues(options.timeRange) : null;

  const nodes = new Map();
  const addNode = node => { if (!nodes.has(node.id)) nodes.set(node.id, node); };
  const hostNode = ip => ({ id: `host:${ip}`, type: 'internal', label: ip, ipAddress: ip, navigation: { view: 'packets', filters: { internalHost: ip } } });
  const domainNode = (value, associatedIps = []) => {
    const item = domainOf(value);
    const expanded = (options.expandDomains ?? []).map(canonical).includes(item.canonical);
    return {
      id: `domain:${item.canonical}`, type: 'domain', label: item.canonical,
      domain: item, expandable: true, expanded, associatedIps: [...new Set(associatedIps)].sort(),
      navigation: { view: 'investigation', domain: item.canonical }
    };
  };
  const ipNode = ip => ({ id: `ip:${ip}`, type: 'ip', label: ip, ipAddress: ip, navigation: { view: 'packets', filters: { ip } } });

  const edges = [];
  const edgeKeys = new Set();
  for (const attribution of attributions) {
    const flow = flows.get(attribution.flowId) ?? null;
    const timestamp = flow?.firstSeen ?? flow?.timestamp ?? attribution.timestamp ?? null;
    if (range && !inside(timestamp, range)) continue;
    if (options.protocol && String(flow?.protocol ?? '').toLowerCase() !== String(options.protocol).toLowerCase()) continue;
    if (options.evidenceType && attribution.evidenceSourceType !== options.evidenceType) continue;
    if (options.internalHost && attribution.internalHost !== options.internalHost) continue;
    if (allowedConfidence && !allowedConfidence.has(attribution.confidenceClass)) continue;
    const domain = canonical(attribution.domain);
    if (!domain) continue;
    const isDirect = attribution.directHostEvidence === true || attribution.confidenceClass === ConfidenceClass.DIRECT;
    const isStrong = attribution.confidenceClass === ConfidenceClass.STRONG && attribution.ttlWindowValid === true && !sharedIps.has(attribution.ipAddress);
    if (!isDirect && !isStrong) continue;
    const from = attribution.internalHost ? hostNode(attribution.internalHost) : null;
    const to = domainNode(attribution.domain, domainsByIp.get(attribution.ipAddress) ? [...domainsByIp.get(attribution.ipAddress)].map(ip => attribution.ipAddress) : []);
    if (!from) continue;
    addNode(from); addNode(to);
    const key = `${from.id}|${to.id}|${attribution.evidenceSourceType}|${attribution.confidenceClass}|${attribution.flowId}`;
    if (edgeKeys.has(key)) continue;
    edgeKeys.add(key);
    edges.push({
      id: `edge-${edges.length + 1}`,
      from: from.id, to: to.id,
      fromIp: attribution.internalHost, toDomain: domain,
      ipAddress: attribution.ipAddress,
      evidenceType: attribution.evidenceSourceType ?? null,
      confidence: attribution.confidenceClass ?? null,
      label: `${attribution.evidenceSourceType ?? 'association'} (${attribution.confidenceClass ?? 'unknown'})`,
      flowId: attribution.flowId ?? null,
      timestamp,
      navigation: { view: 'packets', filters: { flowId: attribution.flowId, domain, confidenceClass: attribution.confidenceClass } }
    });
    if (attribution.ipAddress) addNode(ipNode(attribution.ipAddress));
  }
  for (const mapping of mappings) {
    const domain = canonical(mapping.domain);
    if (domain) {
      const associated = domainsByIp.get(mapping.ipAddress) ? [mapping.ipAddress] : [];
      addNode(domainNode(mapping.domain, associated));
    }
    if (mapping.ipAddress) addNode(ipNode(mapping.ipAddress));
    for (const host of mapping.internalHosts ?? []) addNode(hostNode(host));
  }
  for (const host of options.internalHosts ?? []) addNode(hostNode(host));

  const expanded = new Set((options.expandDomains ?? []).map(canonical));
  for (const mapping of mappings) {
    const domain = canonical(mapping.domain);
    if (!expanded.has(domain) || !mapping.ipAddress) continue;
    const from = domainNode(mapping.domain, [mapping.ipAddress]);
    const to = ipNode(mapping.ipAddress);
    addNode(from); addNode(to);
    const key = `assoc|${from.id}|${to.id}`;
    if (edgeKeys.has(key)) continue;
    edgeKeys.add(key);
    edges.push({
      id: `assoc-${edges.length + 1}`, from: from.id, to: to.id,
      evidenceType: mapping.evidenceSourceType ?? null, confidence: null,
      label: `DNS association (${mapping.evidenceSourceType ?? 'unknown'})`,
      associationOnly: true,
      navigation: { view: 'packets', filters: { domain, ip: mapping.ipAddress } }
    });
  }

  return {
    nodes: [...nodes.values()].sort((a, b) => a.id.localeCompare(b.id)),
    edges: edges.sort((a, b) => a.from.localeCompare(b.from) || a.to.localeCompare(b.to) || a.id.localeCompare(b.id)),
    filters: {
      confidenceClass: confidenceFilter ?? null,
      protocol: options.protocol ?? null,
      evidenceType: options.evidenceType ?? null,
      timeRange: options.timeRange ?? null,
      internalHost: options.internalHost ?? null
    },
    noFalseEdgeRule: 'DNS-derived edges are rendered only for Strong_Correlation inside a valid TTL window when the IP is not shared by multiple domains; direct evidence is always tied to the identical flow.'
  };
}

/* -------------------------------------------------------------------------- */
/* Requirement 13: Explanation Layer                                          */
/* -------------------------------------------------------------------------- */

export function explanation(attribution) {
  if (!attribution) return 'No connection evidence is available for explanation.';
  const domain = canonical(attribution.domain);
  const ip = attribution.ipAddress ?? 'unknown address';
  const source = attribution.evidenceSourceType ?? 'no evidence source';
  if (!domain) {
    if (attribution.unknownReason === 'resolver traffic') {
      return `This flow carries DNS traffic to ${ip}. The queried name is evidence on the DNS observation, not a destination-domain attribution for the resolver connection.`;
    }
    return `No domain could be determined for the connection to ${ip}. ${attribution.unknownReason ? `Reason: ${attribution.unknownReason}.` : ''} No domain association is inferred without DNS, TLS SNI, or HTTP Host evidence.`;
  }
  const evidenceIds = (attribution.observationsUsed ?? []).join(', ') || 'no observation identifier recorded';
  if (attribution.directHostEvidence === true || attribution.confidenceClass === ConfidenceClass.DIRECT) {
    return `Direct observation: ${domain} was observed as ${source} on the identical flow to ${ip}. This is not an inference; the name came from the connection itself. Evidence identifiers: ${evidenceIds}.`;
  }
  const inference = 'Inference: this domain-to-IP association is derived from DNS and is not proof that the connection belongs to the domain.';
  const confidence = attribution.confidenceClass ? ` Confidence class: ${attribution.confidenceClass}.` : '';
  const ttl = attribution.ttlWindowValid ? ' The connection timestamp is inside the effective TTL window.' : ' The connection timestamp is outside or could not be verified against the effective TTL window.';
  const ptr = source === 'PTR' ? ' PTR evidence is enrichment only and is never treated as direct or strong evidence.' : '';
  return `${inference} ${source} associated ${domain} with ${ip}.${ttl}${confidence}${ptr} Evidence identifiers: ${evidenceIds}.`;
}

/**
 * DNS observation helpers used by packet details. They derive the direction
 * of the specific packet, the full CNAME chain, and the effective TTL so the
 * plain-English text matches what actually appears on the wire.
 */
export function dnsPacketRole(observation, packetNumber, row = null) {
  if (observation?.queryEvidence?.packetNumber === packetNumber) return 'query';
  if (observation?.responseEvidence?.packetNumber === packetNumber) return 'response';
  if (row && observation?.clientIp) return row.srcIp === observation.clientIp ? 'query' : 'response';
  return null;
}

export function dnsResolution(observation) {
  const query = canonical(observation?.queryName) || observation?.queryName?.original || 'the queried name';
  const aliases = [];
  for (const record of observation?.cnameChain ?? []) {
    const target = canonical(record.rdata) || String(record.rdata ?? '').replace(/\.$/, '').toLowerCase();
    if (target && !aliases.includes(target)) aliases.push(target);
  }
  const addresses = (observation?.answerRecords ?? [])
    .filter(record => ['A', 'AAAA'].includes(record.rrType) && record.rdata)
    .map(record => ({ address: record.rdata, ttl: record.ttl }));
  const ttls = [
    ...(observation?.cnameChain ?? []).map(record => record.ttl),
    ...addresses.map(record => record.ttl)
  ].filter(value => Number.isFinite(value));
  const effectiveTtl = ttls.length ? Math.min(...ttls) : null;
  const chains = addresses.map(record => [query, ...aliases, record.address].join(' -> '));
  return {
    query,
    aliases,
    addresses,
    effectiveTtl,
    chains,
    chainDisplay: chains.join('; ')
  };
}

export function dnsPacketExplanation(observation, role = null) {
  if (!observation) return null;
  const client = observation.clientIp ?? 'the host';
  const server = observation.serverIp ?? 'the DNS server';
  const name = canonical(observation.queryName) || observation.queryName?.original || 'the queried name';
  const type = observation.queryType == null ? '' : ` (${typeName(observation.queryType)})`;

  if (role === 'query') {
    return `Host ${client} asked DNS server ${server} for ${name}${type}.`;
  }
  if (role === 'response') {
    if (observation.responseCode === 'NXDOMAIN') {
      return `Server ${server} answered ${client}'s query for ${name}${type}: the name does not exist.`;
    }
    const resolution = dnsResolution(observation);
    if (resolution.chains.length) {
      const ttl = resolution.effectiveTtl == null ? '' : ` (effective TTL ${resolution.effectiveTtl} s)`;
      return `Server ${server} answered ${client}'s query for ${name}${type}: ${resolution.chainDisplay}${ttl}.`;
    }
    if (observation.flags?.unanswered) {
      return `No response was observed for ${client}'s query for ${name}${type}.`;
    }
    const outcome = !observation.responseCode || observation.responseCode === 'NOERROR'
      ? 'no address records returned'
      : String(observation.responseCode).toLowerCase();
    return `Server ${server} answered ${client}'s query for ${name}${type}: ${outcome}.`;
  }
  return `DNS observation for ${name}${type} between ${client} and ${server}.`;
}

export function findingExplanation(finding) {
  const description = String(finding?.description || finding?.label || 'A detection rule matched observed evidence.');
  const significance = String(finding?.significance || 'This is an indicator for analyst review, not a confirmed verdict.');
  const nextSteps = String(finding?.nextSteps || 'Review the cited packet evidence and surrounding traffic.');
  return {
    description,
    significance,
    nextSteps,
    plainEnglish: `${description} ${significance} Next steps: ${nextSteps}`,
    isIndicatorOnly: true,
    label: finding?.label ?? finding?.ruleId ?? 'finding'
  };
}

export function findingExplanationSentence(finding) { return findingExplanation(finding).plainEnglish; }

/* -------------------------------------------------------------------------- */
/* Glossary and tooltips                                                      */
/* -------------------------------------------------------------------------- */

export const glossary = Object.freeze({
  SNI: 'TLS Server Name Indication: the hostname a TLS client requests from the server.',
  CNAME: 'DNS canonical-name alias: an alias record that points one DNS name to another.',
  TTL: 'DNS time to live: how long a DNS answer may be cached, in seconds.',
  PTR: 'Reverse DNS pointer record used for IP-to-hostname enrichment; never sufficient for high confidence alone.',
  ECH: 'Encrypted Client Hello: encrypts the TLS SNI, making direct hostname observation unavailable.',
  DoH: 'DNS over HTTPS: DNS queries carried inside HTTPS, which hides query names from passive DNS parsing.',
  ALPN: 'Application-Layer Protocol Negotiation: TLS extension selecting a protocol such as h2 or h3.',
  mDNS: 'Multicast DNS: local-link name resolution, typically to port 5353.',
  LLMNR: 'Link-Local Multicast Name Resolution: local-link name resolution, typically to port 5355.',
  DGA: 'Domain generation algorithm: automatically generated domain names often used by malware.',
  JA3: 'JA3: a fingerprint of TLS ClientHello fields used to compare client behavior.',
  JA34: 'JA3/JA4: TLS ClientHello fingerprints used to compare client behavior across flows.',
  'JA3/JA4': 'TLS ClientHello fingerprints used to compare client behavior across flows.',
  QUIC: 'QUIC: a UDP-based encrypted transport that carries HTTP/3.',
  'Domain unknown': 'No domain could be assigned from the available evidence; the reason is displayed.'
});
export const glossaryEntries = Object.freeze(Object.entries(glossary).map(([term, definition]) => ({ term, definition })));
export function tooltips() { return glossary; }

/* -------------------------------------------------------------------------- */
/* Activity storyline (DNS-name destinations only)                            */
/* -------------------------------------------------------------------------- */

/** Standalone HTML fragment for the storyline, reused by the report export. */
export function storylineSection(story) {
  if (!story || !story.hosts?.length) {
    return '<h2>Activity storyline</h2><p class="muted">No host activity was available for the storyline.</p>';
  }
  const hostBlocks = story.hosts.map(host => {
    const episodes = host.episodes.map(episode => {
      const rows = episode.events.map(event => `<tr>
        <td>${escapeHtml(formatTimestamp(event.timestamp))}</td>
        <td>${escapeHtml(event.summary)}${event.count > 1 ? ` <span class="muted">(${event.count} occurrences)</span>` : ''}</td>
        <td>${escapeHtml((event.evidenceRefs ?? []).slice(0, 6).map(ref => `p${ref.packetNumber}`).join(', ')) || '<span class="muted">—</span>'}</td>
      </tr>`).join('');
      return `<section class="story-episode">
        <h4>Episode ${escapeHtml(String(episode.index))} — ${escapeHtml(episode.title)}</h4>
        <p class="muted">${escapeHtml(formatTimestamp(episode.start))} – ${escapeHtml(formatTimestamp(episode.end))} · ${escapeHtml(formatDuration(episode.durationUs))} · ${escapeHtml(formatBytes(episode.bytesSent + episode.bytesReceived))}</p>
        <table><thead><tr><th>Time</th><th>Observed activity</th><th>Evidence</th></tr></thead><tbody>${rows}</tbody></table>
      </section>`;
    }).join('');
    return `<section class="story-host">
      <h3>${escapeHtml(host.host)}</h3>
      <p class="muted">${host.episodeCount} episode${host.episodeCount === 1 ? '' : 's'} · ${host.eventCount} event${host.eventCount === 1 ? '' : 's'} · ${escapeHtml((host.services ?? []).slice(0, 5).join(', ') || 'no named services')}</p>
      ${episodes}
    </section>`;
  }).join('');
  return `<h2>Activity storyline</h2>
<p>Destinations are DNS names only. Source hosts are IP addresses. Every line is derived from stored evidence; weak DNS associations are labelled explicitly.</p>
${hostBlocks}`;
}

/** Metadata-only file artifact table; no file content is ever present. */
export function fileArtifactsSection(db) {
  const files = [...(db?.files ?? [])].sort((a, b) => String(a.id).localeCompare(String(b.id)));
  if (!files.length) return '';
  const rows = files.map(file => [
    escapeHtml(file.fileName ?? '(name unavailable)'),
    escapeHtml(formatBytes(file.sizeBytes)),
    escapeHtml(file.sha256 ? `${file.sha256.slice(0, 16)}…` : 'unavailable'),
    escapeHtml(file.hashStatus ?? 'unknown'),
    escapeHtml(file.source ?? ''),
    htmlEvidenceRefs(file.evidenceRefs)
  ]);
  return `<h2>File artifacts (metadata only)</h2>
<p>Files are never stored or reproduced. Hashes are reported only for complete streams within the configured size limit.</p>
${htmlTable(['File name', 'Size', 'SHA-256', 'Hash status', 'Source', 'Evidence'], rows)}`;
}

function htmlEvidenceRefs(refs) {
  const items = uniqueEvidence(refs);
  if (!items.length) return '<span class="muted">none</span>';
  return items.slice(0, 8).map(ref => `pkt ${escapeHtml(String(ref.packetNumber))}`).join(', ');
}

/* -------------------------------------------------------------------------- */
/* HTML report                                                                */
/* -------------------------------------------------------------------------- */

function htmlEvidence(refs) {
  const items = uniqueEvidence(refs);
  if (!items.length) return '<span class="muted">none</span>';
  return items.map(ref => `pkt ${escapeHtml(String(ref.packetNumber))} @ offset ${escapeHtml(String(ref.byteOffset))}${ref.captureTimestamp != null ? `, t=${escapeHtml(String(ref.captureTimestamp))}` : ''}`).join('<br>');
}

function htmlTable(headers, rows) {
  return `<table><thead><tr>${headers.map(header => `<th>${escapeHtml(header)}</th>`).join('')}</tr></thead><tbody>${rows.map(row => `<tr>${row.map(cell => `<td>${cell}</td>`).join('')}</tr>`).join('')}</tbody></table>`;
}

export function htmlReport(db, options = {}) {
  const mappings = mappingValues(db);
  const findings = db.findings ?? [];
  const attributions = attributionValues(db);
  const notes = db.notes ?? [];
  const tags = db.tags ?? [];
  const domainRows = mappings.map(mapping => {
    const classes = mappingConfidence(db, mapping.domain, mapping.ipAddress);
    return [
      escapeHtml(mapping.domain?.original ?? ''),
      escapeHtml(mapping.domain?.canonical ?? ''),
      escapeHtml(mapping.ipAddress ?? ''),
      escapeHtml(classes.length ? classes.join(', ') : 'see per-flow attribution'),
      escapeHtml(mapping.evidenceSourceType ?? ''),
      escapeHtml(String(mapping.firstSeen ?? '')),
      escapeHtml(String(mapping.lastSeen ?? '')),
      htmlEvidence(mapping.evidenceRefs),
      mapping.isUserCreated ? '<strong>User-created</strong>' : 'Evidence-derived',
      escapeHtml((mapping.notes ?? []).map(note => note.text ?? note).join('; ')),
      escapeHtml((mapping.tags ?? []).map(tag => tag.value ?? tag).join(', '))
    ];
  });
  const flowRows = attributions.map(attribution => [
    escapeHtml(canonical(attribution.domain) || 'Domain unknown'),
    escapeHtml(attribution.ipAddress ?? ''),
    escapeHtml(attribution.evidenceSourceType ?? ''),
    escapeHtml(attribution.confidenceClass ?? ''),
    escapeHtml(attribution.internalHost ?? ''),
    htmlEvidence(attribution.evidenceRefs),
    escapeHtml(explanation(attribution))
  ]);
  const findingRows = findings.map(finding => {
    const parts = findingExplanation(finding);
    return [
      escapeHtml(parts.label), escapeHtml(finding.severity ?? ''),
      escapeHtml(parts.description), escapeHtml(parts.significance), escapeHtml(parts.nextSteps),
      htmlEvidence(finding.evidenceRefs),
      '<strong>Indicator only</strong>'
    ];
  });
  const noteRows = notes.map(note => [escapeHtml(note.targetId ?? ''), escapeHtml(note.text ?? ''), escapeHtml(String(note.updatedAt ?? note.createdAt ?? ''))]);
  const tagRows = tags.map(tag => [escapeHtml(tag.targetId ?? ''), escapeHtml(tag.value ?? '')]);
  const notice = (db.config?.internalCIDR?.length ?? 0) === 0
    ? '<p class="notice">Internal host classification is unknown: no internal CIDR is configured.</p>' : '';
  const encrypted = findings.some(item => ['dot-likely', 'doh-likely'].includes(item.ruleId))
    ? '<p class="notice">Encrypted DNS likely, domain mapping may be incomplete.</p>' : '';
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>PacketScope Domain Intelligence Report</title>
<style>
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;margin:2rem;color:#17202a;line-height:1.45}
h1,h2{color:#0b3d5c} table{border-collapse:collapse;width:100%;margin:.75rem 0 1.5rem;font-size:.9rem}
th,td{border:1px solid #b9c6cf;padding:.35rem .45rem;text-align:left;vertical-align:top}
th{background:#eaf2f7} .muted{color:#62727d} .notice{background:#fff4ce;border-left:4px solid #b7791f;padding:.6rem}
.indicator{color:#8a4b08;font-weight:600} .user-created{background:#fff7e6}
.story-host{margin:1rem 0 1.5rem;padding:.75rem 1rem;border-left:3px solid #1e4627}
.story-episode{margin:.75rem 0 1rem;padding-left:.75rem} .story-episode h4{margin:.5rem 0 .25rem}
</style></head><body>
<h1>PacketScope Domain Intelligence Report</h1>
<p>Generated deterministically from stored capture evidence. All detection outputs are indicators for analyst review, not confirmed verdicts.</p>
${notice}${encrypted}
<h2>Summary</h2>
<p>Mappings: ${escapeHtml(String(mappings.length))} | Flow attributions: ${escapeHtml(String(attributions.length))} | Findings: ${escapeHtml(String(findings.length))} | Notes: ${escapeHtml(String(notes.length))} | Tags: ${escapeHtml(String(tags.length))}</p>
<h2>IP-to-domain mappings</h2>
${htmlTable(['Original domain', 'Canonical domain', 'IP address', 'Confidence class(es)', 'Evidence source', 'First seen', 'Last seen', 'Evidence references', 'Origin', 'Notes', 'Tags'], domainRows)}
<h2>Per-flow confidence attribution</h2>
${htmlTable(['Domain', 'IP address', 'Evidence source', 'Confidence class', 'Internal host', 'Evidence references', 'Explanation'], flowRows)}
${storylineSection(db.storyline)}
${fileArtifactsSection(db)}
<h2>Findings (indicators for analyst review)</h2>
${htmlTable(['Finding', 'Severity', 'What was observed', 'Why it may matter', 'What to investigate next', 'Evidence', 'Status'], findingRows)}
<h2>Analyst notes</h2>
${htmlTable(['Target', 'Note', 'Updated'], noteRows)}
<h2>Tags</h2>
${htmlTable(['Target', 'Tag'], tagRows)}
<h2>Glossary</h2>
${htmlTable(['Term', 'Definition'], glossaryEntries.map(entry => [escapeHtml(entry.term), escapeHtml(entry.definition)]))}
${options.extraHtml ? String(options.extraHtml) : ''}
</body></html>`;
}
