import {
  communicationIntelligence, dashboard, graph, investigationPage, packetExplorer, tooltips
} from '../ui.js';
import {
  mappingConfidence, packetDetail, publicAttribution, publicDns, publicDomain, publicError, publicFinding,
  publicHttp, publicMapping, publicPacketRow, publicRefs, publicTls, sortFindings
} from './presentation.js';
import { normalizeHttpHostOrNull } from '../normalize.js';

const BASIC_FILTERS = Object.freeze([
  'ip', 'srcIp', 'dstIp', 'port', 'srcPort', 'dstPort', 'protocol', 'domain',
  'evidenceType', 'confidenceClass', 'internalHost', 'timeStart', 'timeEnd'
]);

const numberValue = value => {
  if (value == null || value === '') return null;
  const number = Number(value);
  return Number.isFinite(number) ? number : null;
};

function timeRange(searchParams) {
  const start = numberValue(searchParams.get('start'));
  const end = numberValue(searchParams.get('end'));
  return [start ?? -Infinity, end ?? Infinity];
}

function refsForObservation(db, type, id) {
  if (type === 'dns') {
    const observation = (db.dns ?? []).find(item => item.id === id);
    return observation ? [observation.queryEvidence, observation.responseEvidence] : [];
  }
  const list = type === 'tls' ? [...(db.tls ?? []), ...(db.quic ?? [])] : (db.http ?? []);
  const observation = list.find(item => item.id === id);
  return observation?.evidence ?? [];
}

function refsForDnsStatus(db, status) {
  const observations = (db.dns ?? []).filter(observation => {
    if (status === 'nxdomain') return observation.responseCode === 'NXDOMAIN';
    if (status === 'servfail') return observation.responseCode === 'SERVFAIL';
    if (status === 'unanswered') return observation.flags?.unanswered === true;
    if (status === 'unsolicited') return observation.flags?.unsolicited === true;
    if (status === 'query') return Boolean(observation.queryEvidence);
    if (status === 'response') return Boolean(observation.responseEvidence);
    return false;
  });
  return observations.flatMap(observation => [observation.queryEvidence, observation.responseEvidence]);
}

function packetNumbersFromRefs(refs = []) {
  return new Set((refs ?? []).flat(4).filter(ref => typeof ref?.packetNumber === 'number').map(ref => ref.packetNumber));
}

function filteredPacketRows(db, searchParams) {
  let rows = [...(db.packetRows ?? [])];
  const filters = [];

  const flowId = searchParams.get('flowId');
  if (flowId) filters.push(row => row.flowId === flowId);

  const unknownReason = searchParams.get('unknownReason');
  if (unknownReason) filters.push(row => (row.domain ? null : row.domainUnknownReason) === unknownReason);

  const dnsStatus = searchParams.get('dnsStatus');
  if (dnsStatus) {
    const numbers = packetNumbersFromRefs(refsForDnsStatus(db, dnsStatus));
    filters.push(row => numbers.has(row.packetNumber));
  }

  for (const type of ['dns', 'tls', 'http']) {
    const id = searchParams.get(`${type}ObservationId`);
    if (id) {
      const numbers = packetNumbersFromRefs(refsForObservation(db, type, id));
      filters.push(row => numbers.has(row.packetNumber));
    }
  }

  const findingIds = [
    ...(searchParams.get('findingId') ? [searchParams.get('findingId')] : []),
    ...String(searchParams.get('findingIds') ?? '').split(',').map(item => item.trim()).filter(Boolean)
  ];
  if (findingIds.length) {
    const numbers = new Set();
    for (const id of findingIds) {
      const finding = (db.findings ?? []).find(item => item.id === id);
      for (const number of packetNumbersFromRefs(finding?.evidenceRefs ?? [])) numbers.add(number);
    }
    filters.push(row => numbers.has(row.packetNumber));
  }

  for (const filter of filters) rows = rows.filter(filter);
  return rows;
}

function flatFilters(searchParams) {
  const filters = {};
  for (const key of BASIC_FILTERS) {
    const value = searchParams.get(key);
    if (value != null && value !== '') filters[key] = value;
  }
  return filters;
}

export function dashboardView(db, searchParams, meta) {
  const [start, end] = timeRange(searchParams);
  const value = dashboard(db, [], [start, end], {
    baseline: db.config?.baseline,
    rareThreshold: db.config?.rareThreshold
  });
  value.timeRange.selector = {
    start: Number.isFinite(start) ? start : null,
    end: Number.isFinite(end) ? end : null
  };
  value.errors = (db.errors ?? []).map(publicError).filter(Boolean);
  value.meta = meta;
  return value;
}

export function packetsView(db, searchParams) {
  const page = Math.max(1, Math.floor(numberValue(searchParams.get('page')) ?? 1));
  const size = Math.min(500, Math.max(10, Math.floor(numberValue(searchParams.get('size')) ?? 100)));
  const requestedView = searchParams.get('view') ?? searchParams.get('viewMode');
  const viewMode = ['ip', 'domain', 'combined'].includes(requestedView) ? requestedView : 'combined';
  const sortBy = searchParams.get('sort') ?? 'packetNumber';
  const sortDir = searchParams.get('dir') === 'desc' ? 'desc' : 'asc';
  const text = searchParams.get('text') ?? '';
  const filters = flatFilters(searchParams);
  let rows = filteredPacketRows(db, searchParams);
  if (filters.confidenceClass === 'Unverified') {
    delete filters.confidenceClass;
    rows = rows.filter(row => !row.domain || row.domainConfidence === 'Unverified');
  }
  const value = packetExplorer(rows, { page, size, viewMode, sortBy, sortDir, text, filters });
  value.rows = value.rows.map(row => ({
    ...publicPacketRow(row),
    display: row.display,
    navigation: row.navigation
  }));
  value.unknownReasons = [...new Set((db.packetRows ?? [])
    .filter(row => !row.domain && row.domainUnknownReason)
    .map(row => row.domainUnknownReason))].sort();
  return value;
}

export function packetDetailView(db, packetNumber) {
  return packetDetail(db, packetNumber);
}

export function investigationView(db, domain) {
  const page = investigationPage(db, domain);
  const mappings = (page.mappings ?? []).map(mapping => publicMapping(db, mapping));
  return {
    ...page,
    domain: publicDomain(page.domain),
    mappings,
    userCreatedMappings: mappings.filter(mapping => mapping.isUserCreated),
    evidenceMappings: mappings.filter(mapping => !mapping.isUserCreated),
    flowAttributions: (page.flowAttributions ?? []).map(attribution => ({
      ...publicAttribution(attribution),
      plainEnglish: attribution.plainEnglish,
      navigation: attribution.navigation
    })),
    perFlowConfidence: (page.perFlowConfidence ?? []).map(item => ({
      ...item,
      domain: publicDomain(item.domain)
    })),
    dns: (page.dns ?? []).map(publicDns),
    tls: (page.tls ?? []).map(publicTls),
    http: (page.http ?? []).map(publicHttp),
    findings: (page.findings ?? []).map(publicFinding),
    timeline: (page.timeline ?? []).map(entry => ({
      ...entry,
      evidenceRefs: publicRefs(entry.evidenceRefs ?? [])
    }))
  };
}

export function hostsView(db) {
  return { hosts: communicationIntelligence(db) };
}

/** Activity storyline view: DNS-name destinations, source-IP anchors. */
export function storylineView(db) {
  const story = db.storyline ?? null;
  return {
    available: Boolean(story?.hosts?.length),
    settings: story?.settings ?? null,
    summary: story?.summary ?? null,
    hosts: (story?.hosts ?? []).map(host => ({
      host: host.host,
      sourceIp: host.sourceIp ?? host.host,
      firstSeen: host.firstSeen,
      lastSeen: host.lastSeen,
      episodeCount: host.episodeCount,
      eventCount: host.eventCount,
      bytesSent: host.bytesSent,
      bytesReceived: host.bytesReceived,
      services: host.services ?? [],
      findingIds: host.findingIds ?? [],
      episodes: (host.episodes ?? []).map(episode => ({
        id: episode.id,
        index: episode.index,
        title: episode.title,
        start: episode.start,
        end: episode.end,
        durationUs: episode.durationUs,
        bytesSent: episode.bytesSent,
        bytesReceived: episode.bytesReceived,
        services: episode.services ?? [],
        findingIds: episode.findingIds ?? [],
        evidenceRefs: publicRefs(episode.evidenceRefs ?? []),
        events: (episode.events ?? []).map(event => ({
          id: event.id,
          type: event.type,
          timestamp: event.timestamp,
          endTimestamp: event.endTimestamp,
          serviceId: event.serviceId,
          serviceLabel: event.serviceLabel,
          category: event.category,
          destinationName: event.destinationName,
          destinationConfidence: event.destinationConfidence,
          destinationBasis: event.destinationBasis,
          bytesSent: event.bytesSent,
          bytesReceived: event.bytesReceived,
          count: event.count,
          summary: event.summary,
          detail: event.detail ?? {},
          findingIds: event.findingIds ?? [],
          evidenceRefs: publicRefs(event.evidenceRefs ?? [])
        }))
      }))
    })),
    narrative: story?.narrative ?? [],
    decryption: db.decryption ?? null,
    files: (db.files ?? []).map(file => ({
      id: file.id,
      fileName: file.fileName ?? null,
      sizeBytes: file.sizeBytes,
      sha256: file.sha256 ?? null,
      hashStatus: file.hashStatus ?? null,
      source: file.source ?? null,
      evidenceRefs: publicRefs(file.evidenceRefs ?? [])
    }))
  };
}

export function domainsIndexView(db, searchParams = new URLSearchParams()) {
  const text = String(searchParams.get('text') ?? '').trim().toLowerCase();
  const confidence = searchParams.get('confidenceClass');
  const groups = new Map();
  for (const mapping of db.mappings instanceof Map ? db.mappings.values() : (db.mappings ?? [])) {
    const domain = publicDomain(mapping.domain);
    if (!domain?.canonical) continue;
    if (!groups.has(domain.canonical)) {
      groups.set(domain.canonical, {
        domain,
        mappingCount: 0,
        ips: new Set(),
        internalHosts: new Set(),
        evidenceSourceTypes: new Set(),
        confidenceClasses: new Set(),
        firstSeen: null,
        lastSeen: null,
        isUserCreated: false
      });
    }
    const group = groups.get(domain.canonical);
    group.mappingCount++;
    if (mapping.ipAddress) group.ips.add(mapping.ipAddress);
    for (const host of mapping.internalHosts ?? []) group.internalHosts.add(host);
    if (mapping.evidenceSourceType) group.evidenceSourceTypes.add(mapping.evidenceSourceType);
    for (const value of mappingConfidence(db, mapping)) group.confidenceClasses.add(value);
    if (mapping.firstSeen != null && (group.firstSeen == null || mapping.firstSeen < group.firstSeen)) group.firstSeen = mapping.firstSeen;
    if (mapping.lastSeen != null && (group.lastSeen == null || mapping.lastSeen > group.lastSeen)) group.lastSeen = mapping.lastSeen;
    if (mapping.isUserCreated) group.isUserCreated = true;
  }
  const domainList = [...groups.values()]
    .filter(group => !text || group.domain.canonical.includes(text) || String(group.domain.original ?? '').toLowerCase().includes(text))
    .filter(group => {
      if (!confidence) return true;
      if (confidence === 'Unverified') return group.confidenceClasses.size === 0 || group.confidenceClasses.has('Unverified');
      return group.confidenceClasses.has(confidence);
    })
    .map(group => ({
      domain: group.domain,
      mappingCount: group.mappingCount,
      ips: [...group.ips].sort(),
      internalHosts: [...group.internalHosts].sort(),
      evidenceSourceTypes: [...group.evidenceSourceTypes].sort(),
      confidenceClasses: [...group.confidenceClasses].sort(),
      firstSeen: group.firstSeen,
      lastSeen: group.lastSeen,
      isUserCreated: group.isUserCreated
    }))
    .sort((a, b) => a.domain.canonical.localeCompare(b.domain.canonical));
  return {
    total: domainList.length,
    query: { text, confidenceClass: confidence ?? null },
    domains: domainList,
    glossary: tooltips()
  };
}

export function graphView(db, searchParams) {
  const [start, end] = timeRange(searchParams);
  const confidence = searchParams.get('confidence');
  const expand = String(searchParams.get('expand') ?? '').split(',').map(item => item.trim()).filter(Boolean);
  const options = {
    confidenceClass: confidence ? (confidence.includes(',') ? confidence.split(',').filter(Boolean) : confidence) : null,
    protocol: searchParams.get('protocol') || null,
    evidenceType: searchParams.get('evidenceType') || null,
    internalHost: searchParams.get('internalHost') || null,
    expandDomains: expand
  };
  if (searchParams.get('start') != null || searchParams.get('end') != null) options.timeRange = [start, end];
  return graph(db, options);
}

/** Cross-link findings by shared IP, domain, or flow; same-host-only links
 * are kept separately. Links are symmetric and deduplicated by rule. */
function withRelatedFindings(findings, db = {}) {
  const rows = db.packetRows ?? [];
  const enriched = findings.map(finding => {
    const packetNumbers = new Set((finding.evidenceRefs ?? []).flat(4)
      .filter(ref => ref?.packetNumber != null).map(ref => ref.packetNumber));
    return {
      finding,
      hosts: new Set(finding.affectedHosts ?? []),
      ips: new Set(finding.affectedIps ?? []),
      domains: new Set((finding.affectedDomains ?? []).map(domain => domain.canonical).filter(Boolean)),
      flows: new Set(rows
        .filter(row => packetNumbers.has(row.packetNumber))
        .map(row => row.flowId).filter(Boolean))
    };
  });
  // Relations are decided per rule pair: if any two findings of two rules
  // share context, every finding of those rules gets the same link. This
  // guarantees symmetry while still showing one link per rule.
  const representative = new Map();
  for (const entry of enriched) {
    const current = representative.get(entry.finding.ruleId);
    if (!current || entry.finding.id.localeCompare(current.id) < 0) {
      representative.set(entry.finding.ruleId, entry.finding);
    }
  }
  const primaryRules = new Map(enriched.map(entry => [entry.finding.ruleId, new Set()]));
  const secondaryRules = new Map(enriched.map(entry => [entry.finding.ruleId, new Set()]));
  const intersects = (left, right) => [...left].some(value => right.has(value));
  for (let left = 0; left < enriched.length; left++) {
    for (let right = left + 1; right < enriched.length; right++) {
      const a = enriched[left], b = enriched[right];
      if (a.finding.ruleId === b.finding.ruleId) continue;
      const sharedContext = intersects(a.ips, b.ips)
        || intersects(a.domains, b.domains)
        || intersects(a.flows, b.flows);
      const sharedHost = intersects(a.hosts, b.hosts);
      if (!sharedContext && !sharedHost) continue;
      const target = sharedContext ? primaryRules : secondaryRules;
      target.get(a.finding.ruleId).add(b.finding.ruleId);
      target.get(b.finding.ruleId).add(a.finding.ruleId);
    }
  }
  const asLinks = (ruleIds, ownRule) => [...ruleIds]
    .filter(ruleId => ruleId !== ownRule && representative.has(ruleId))
    .map(ruleId => representative.get(ruleId))
    .sort((a, b) => a.id.localeCompare(b.id))
    .map(item => ({
      id: item.id,
      label: item.label ?? item.ruleId,
      ruleId: item.ruleId,
      severity: item.severity,
      timestamp: item.timestamp
    }));
  return findings.map(finding => ({
    ...finding,
    relatedFindings: asLinks(primaryRules.get(finding.ruleId) ?? new Set(), finding.ruleId),
    sameHostFindings: asLinks(
      new Set([...(secondaryRules.get(finding.ruleId) ?? new Set())]
        .filter(ruleId => !(primaryRules.get(finding.ruleId) ?? new Set()).has(ruleId))),
      finding.ruleId)
  }));
}

/** Rule scoring panel data, including the concrete beacon threshold result. */
function ruleEvaluation(db = {}) {
  const config = db.config ?? {};
  const settings = {
    beaconMinimum: config.beaconMinimum ?? 10,
    beaconCv: config.beaconCv ?? 0.3,
    beaconRegularity: config.beaconRegularity ?? 0.8,
    beaconTolerance: config.beaconTolerance ?? 0.1,
    beaconSpanUs: config.beaconSpanUs ?? 300_000_000
  };
  const context = new Map();
  for (const observation of [...(db.tls ?? []), ...(db.http ?? [])]) {
    const key = `${observation.srcIp}|${observation.srcPort}|${observation.dstIp}|${observation.dstPort}|${observation.connectionInstance ?? 0}`;
    const name = observation.sni?.kind === 'Present'
      ? observation.sni.name
      : normalizeHttpHostOrNull(observation.hostValue)?.canonical;
    if (name) context.set(key, name);
  }
  const groups = new Map();
  for (const flow of db.flows ?? []) {
    if (!flow.dstIp || flow.timestamp == null) continue;
    const host = flow.internalHost ?? flow.srcIp;
    const flowKey = `${flow.srcIp}|${flow.srcPort}|${flow.dstIp}|${flow.dstPort}|${flow.connectionInstance ?? 0}`;
    const name = context.get(flowKey) ?? '';
    const key = `${host}|${flow.dstIp}|${flow.dstPort}|${name}`;
    if (!groups.has(key)) groups.set(key, { host, ip: flow.dstIp, port: flow.dstPort, name, times: [] });
    groups.get(key).times.push(flow.timestamp);
  }
  const beaconExamples = [];
  for (const group of groups.values()) {
    const times = [...new Set(group.times)].sort((a, b) => a - b);
    if (times.length < Math.max(2, settings.beaconMinimum - 2)) continue;
    const gaps = times.slice(1).map((time, index) => time - times[index]);
    const sorted = [...gaps].sort((a, b) => a - b);
    const median = sorted.length
      ? (sorted.length % 2 ? sorted[Math.floor(sorted.length / 2)]
        : (sorted[sorted.length / 2 - 1] + sorted[sorted.length / 2]) / 2)
      : 0;
    const tolerance = median * settings.beaconTolerance;
    const regularity = gaps.length
      ? gaps.filter(gap => Math.abs(gap - median) <= tolerance).length / gaps.length : 0;
    const span = times.length ? times.at(-1) - times[0] : 0;
    const reasons = [];
    if (times.length < settings.beaconMinimum) reasons.push('below minimum observations');
    if (span < settings.beaconSpanUs) reasons.push('span below minimum');
    if (regularity < settings.beaconRegularity) reasons.push('intervals not regular enough');
    beaconExamples.push({
      host: group.host, ip: group.ip, port: group.port, name: group.name,
      count: times.length,
      medianIntervalUs: median,
      regularity,
      spanUs: span,
      fired: reasons.length === 0,
      reason: reasons.length ? reasons.join('; ') : 'all beacon thresholds met'
    });
  }
  return {
    settings,
    scoring: 'Beaconing needs at least beaconMinimum connections, a span of at least beaconSpanUs, and a share of intervals within +/- beaconTolerance of the median of at least beaconRegularity. Beaconing alone is Medium; High requires another indicator on the same host or a blocklist match. Allowlisted or baseline domains are downgraded one level.',
    beaconExamples: beaconExamples.sort((a, b) => a.ip.localeCompare(b.ip) || a.port - b.port)
  };
}

export function findingsView(db, searchParams) {
  const severity = searchParams.get('severity');
  const findings = withRelatedFindings(sortFindings((db.findings ?? [])
    .filter(finding => !severity || finding.severity === severity)
    .map(publicFinding)), db);
  const summary = {};
  for (const finding of sortFindings((db.findings ?? []).map(publicFinding))) {
    summary[finding.severity] = (summary[finding.severity] ?? 0) + 1;
  }
  return {
    severity: severity ?? null,
    total: findings.length,
    allIndicatorOnly: findings.every(finding => finding.isIndicatorOnly),
    summary,
    findings,
    ruleEvaluation: ruleEvaluation(db),
    glossary: tooltips()
  };
}
