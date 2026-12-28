import { ConfidenceClass } from '../models.js';
import { typeName } from '../dns.js';
import {
  dnsPacketExplanation, dnsPacketRole, dnsResolution, explanation, findingExplanation
} from '../ui.js';

const confidenceRank = {
  [ConfidenceClass.DIRECT]: 0,
  [ConfidenceClass.STRONG]: 1,
  [ConfidenceClass.WEAK]: 2,
  [ConfidenceClass.UNVERIFIED]: 3
};

const refKey = ref => `${ref.packetNumber}|${ref.byteOffset}|${ref.captureTimestamp ?? ''}|${ref.layerOffset ?? 0}|${ref.layerLength ?? 0}`;
const canonical = value => value?.canonical ?? String(value ?? '').toLowerCase().replace(/\.$/, '');

export function publicDomain(value) {
  if (!value) return null;
  if (typeof value === 'string') return { canonical: value.toLowerCase().replace(/\.$/, ''), original: value, unicodeForm: null };
  return {
    canonical: value.canonical ?? null,
    original: value.original ?? value.canonical ?? null,
    unicodeForm: value.unicodeForm ?? null
  };
}

export function publicRef(ref) {
  if (!ref || typeof ref.packetNumber !== 'number') return null;
  return {
    packetNumber: ref.packetNumber,
    byteOffset: ref.byteOffset ?? null,
    captureTimestamp: ref.captureTimestamp ?? null,
    layerOffset: ref.layerOffset ?? null,
    layerLength: ref.layerLength ?? null
  };
}

export function publicRefs(refs = []) {
  const seen = new Set();
  const out = [];
  for (const ref of (refs ?? []).flat(4)) {
    const value = publicRef(ref);
    if (!value) continue;
    const key = refKey(value);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(value);
  }
  return out.sort((a, b) => (a.packetNumber - b.packetNumber) || ((a.byteOffset ?? 0) - (b.byteOffset ?? 0)));
}

export function publicError(error) {
  if (!error) return null;
  return {
    type: error.type ?? 'Error',
    code: error.code ?? 'Error',
    component: error.component ?? null,
    packetNumber: error.packetNumber ?? null,
    byteOffset: error.byteOffset ?? null,
    reason: error.reason ?? error.message ?? String(error),
    actualSize: error.actualSize ?? null,
    maxSize: error.maxSize ?? null
  };
}

export function publicQuestion(question) {
  const qtype = question?.qtype ?? null;
  return {
    name: publicDomain(question?.name),
    qtype,
    qtypeName: qtype == null ? null : typeName(qtype),
    qclass: question?.qclass ?? null
  };
}

export function publicRecord(record) {
  return {
    name: publicDomain(record?.name),
    rrType: record?.rrType ?? null,
    rrTypeCode: record?.rrTypeCode ?? null,
    class: record?.class ?? null,
    ttl: record?.ttl ?? null,
    rdata: record?.rdata ?? null,
    section: record?.section ?? null,
    rdataOffset: record?.rdataOffset ?? null,
    rdataLength: record?.rdataLength ?? null
  };
}

export function publicDns(observation) {
  if (!observation) return null;
  const queryType = observation.queryType ?? null;
  const resolution = dnsResolution(observation);
  return {
    id: observation.id,
    sourceType: observation.sourceType ?? 'DNS',
    clientIp: observation.clientIp ?? null,
    serverIp: observation.serverIp ?? null,
    transactionId: observation.transactionId ?? null,
    queryName: publicDomain(observation.queryName),
    queryType,
    queryTypeName: queryType == null ? null : typeName(queryType),
    questions: (observation.questions ?? []).map(publicQuestion),
    responseCode: observation.responseCode ?? null,
    queryTimestamp: observation.queryTimestamp ?? null,
    responseTimestamp: observation.responseTimestamp ?? null,
    answerRecords: (observation.answerRecords ?? []).map(publicRecord),
    cnameChain: (observation.cnameChain ?? []).map(publicRecord),
    chainDisplay: resolution.chainDisplay,
    effectiveTtl: resolution.effectiveTtl,
    authorityRecords: (observation.authorityRecords ?? []).map(publicRecord),
    additionalRecords: (observation.additionalRecords ?? []).map(publicRecord),
    flags: {
      unanswered: Boolean(observation.flags?.unanswered),
      unsolicited: Boolean(observation.flags?.unsolicited)
    },
    queryEvidence: publicRef(observation.queryEvidence),
    responseEvidence: publicRef(observation.responseEvidence),
    rawQueryByteLength: observation.rawQueryBytes?.length ?? null,
    rawResponseByteLength: observation.rawResponseBytes?.length ?? null,
    rawWireByteLength: observation.rawWireBytes?.length ?? null
  };
}

export function publicTls(observation) {
  if (!observation) return null;
  return {
    id: observation.id,
    srcIp: observation.srcIp ?? null,
    srcPort: observation.srcPort ?? null,
    dstIp: observation.dstIp ?? null,
    dstPort: observation.dstPort ?? null,
    connectionInstance: observation.connectionInstance ?? 0,
    quicVersion: observation.quicVersion ?? null,
    sni: {
      kind: observation.sni?.kind ?? 'Unavailable',
      name: observation.sni?.name ?? null,
      reason: observation.sni?.reason ?? null
    },
    tlsVersion: observation.tlsVersion ?? null,
    tlsVersionLabel: observation.tlsVersionLabel ?? null,
    alpnValues: [...(observation.alpnValues ?? [])],
    cipherSuites: [...(observation.cipherSuites ?? [])],
    extensions: [...(observation.extensions ?? [])],
    ja3String: observation.ja3String ?? null,
    ja3Hash: observation.ja3Hash ?? null,
    ja4Hash: observation.ja4Hash ?? null,
    captureTimestamp: observation.captureTimestamp ?? null,
    evidence: publicRefs(observation.evidence ?? []),
    parseStatus: {
      kind: observation.parseStatus?.kind ?? 'Complete',
      reason: observation.parseStatus?.reason ?? null
    }
  };
}

export function publicHttp(observation) {
  if (!observation) return null;
  return {
    id: observation.id,
    version: observation.version ?? null,
    srcIp: observation.srcIp ?? null,
    srcPort: observation.srcPort ?? null,
    dstIp: observation.dstIp ?? null,
    dstPort: observation.dstPort ?? null,
    connectionInstance: observation.connectionInstance ?? 0,
    captureTimestamp: observation.captureTimestamp ?? null,
    hostValue: observation.hostValue ?? null,
    method: observation.method ?? null,
    path: observation.path ?? null,
    headers: Array.isArray(observation.headers) ? observation.headers.slice(0, 200).map(header => ({
      name: String(header?.name ?? ''),
      value: String(header?.value ?? '')
    })) : [],
    evidenceType: observation.evidenceType ?? null,
    headerNames: [...(observation.headerNames ?? [])],
    hasBasicAuthorization: Boolean(observation.hasBasicAuthorization),
    evidence: publicRefs(observation.evidence ?? []),
    parseStatus: {
      kind: observation.parseStatus?.kind ?? 'Complete',
      reason: observation.parseStatus?.reason ?? null
    }
  };
}

export function mappingConfidence(db, mapping) {
  const domain = canonical(mapping.domain);
  const classes = (db.flowAttributions ?? [])
    .filter(item => canonical(item.domain) === domain && item.ipAddress === mapping.ipAddress)
    .map(item => item.confidenceClass)
    .filter(Boolean);
  return [...new Set(classes)].sort((a, b) => (confidenceRank[a] ?? 9) - (confidenceRank[b] ?? 9));
}

export function publicMapping(db, mapping) {
  return {
    id: mapping.id ?? null,
    domain: publicDomain(mapping.domain),
    ipAddress: mapping.ipAddress ?? null,
    evidenceSourceType: mapping.evidenceSourceType ?? null,
    observationsUsed: [...(mapping.observationsUsed ?? [])],
    internalHosts: [...(mapping.internalHosts ?? [])],
    ttl: mapping.ttl ?? null,
    effectiveTtl: mapping.effectiveTtl ?? null,
    observationWindowStart: mapping.observationWindowStart ?? null,
    observationWindowEnd: mapping.observationWindowEnd ?? null,
    firstSeen: mapping.firstSeen ?? null,
    lastSeen: mapping.lastSeen ?? null,
    evidenceRefs: publicRefs(mapping.evidenceRefs ?? []),
    isUserCreated: Boolean(mapping.isUserCreated),
    userCreatedLabel: mapping.isUserCreated ? 'User-created' : 'Evidence-derived',
    confidenceClasses: mappingConfidence(db, mapping),
    notes: (mapping.notes ?? []).map(note => typeof note === 'string' ? note : note?.text ?? '').filter(Boolean),
    tags: (mapping.tags ?? []).map(tag => typeof tag === 'string' ? tag : tag?.value ?? '').filter(Boolean)
  };
}

export function publicAttribution(attribution) {
  if (!attribution) return null;
  return {
    id: attribution.id ?? null,
    domain: publicDomain(attribution.domain),
    ipAddress: attribution.ipAddress ?? null,
    evidenceSourceType: attribution.evidenceSourceType ?? null,
    internalHost: attribution.internalHost ?? null,
    flowId: attribution.flowId ?? null,
    confidenceClass: attribution.confidenceClass ?? null,
    confidenceExplanation: attribution.confidenceExplanation ?? null,
    observationsUsed: [...(attribution.observationsUsed ?? [])],
    ttlWindowValid: attribution.ttlWindowValid ?? false,
    directHostEvidence: attribution.directHostEvidence ?? false,
    sameIpOnly: attribution.sameIpOnly ?? false,
    evidenceRefs: publicRefs(attribution.evidenceRefs ?? []),
    unknownReason: attribution.unknownReason ?? null,
    timestamp: attribution.timestamp ?? null
  };
}

export function publicFinding(finding) {
  if (!finding) return null;
  const parts = findingExplanation(finding);
  return {
    id: finding.id ?? null,
    ruleId: finding.ruleId ?? null,
    label: finding.label ?? null,
    severity: finding.severity ?? 'Info',
    description: parts.description,
    significance: parts.significance,
    nextSteps: parts.nextSteps,
    plainEnglish: parts.plainEnglish,
    affectedDomains: (finding.affectedDomains ?? []).map(publicDomain).filter(Boolean),
    domainCount: finding.domainCount ?? (finding.affectedDomains ?? []).length,
    domainsPreview: finding.domainsPreview ?? null,
    occurrences: finding.occurrences ?? null,
    times: finding.times ?? null,
    medianIntervalUs: finding.medianIntervalUs ?? null,
    regularity: finding.regularity ?? null,
    cv: finding.cv ?? null,
    failedStatuses: finding.failedStatuses ?? null,
    affectedIps: [...(finding.affectedIps ?? [])],
    affectedHosts: [...(finding.affectedHosts ?? [])],
    evidenceRefs: publicRefs(finding.evidenceRefs ?? []),
    isIndicatorOnly: true,
    timestamp: finding.timestamp ?? null
  };
}

export function publicFlow(flow) {
  if (!flow) return null;
  return {
    id: flow.id ?? null,
    srcIp: flow.srcIp ?? null,
    srcPort: flow.srcPort ?? null,
    dstIp: flow.dstIp ?? null,
    dstPort: flow.dstPort ?? null,
    protocol: flow.protocol ?? null,
    internalHost: flow.internalHost ?? null,
    connectionInstance: flow.connectionInstance ?? 0,
    firstSeen: flow.firstSeen ?? flow.timestamp ?? null,
    lastSeen: flow.lastSeen ?? null,
    packetCount: flow.packetCount ?? 0,
    bytesSent: flow.bytesSent ?? 0,
    bytesReceived: flow.bytesReceived ?? 0,
    closed: Boolean(flow.closed),
    packetNumbers: [...(flow.packetNumbers ?? [])],
    evidenceRefs: publicRefs(flow.evidenceRefs ?? [])
  };
}

export function publicPacketRow(row) {
  if (!row) return null;
  return {
    packetNumber: row.packetNumber ?? null,
    timestamp: row.timestamp ?? row.captureTimestamp ?? null,
    srcIp: row.srcIp ?? null,
    srcPort: row.srcPort ?? null,
    dstIp: row.dstIp ?? null,
    dstPort: row.dstPort ?? null,
    protocol: row.protocol ?? null,
    transport: row.transport ?? null,
    length: row.length ?? row.capturedLength ?? row.originalLength ?? 0,
    capturedLength: row.capturedLength ?? null,
    originalLength: row.originalLength ?? null,
    srcHostname: row.srcHostname ?? null,
    dstHostname: row.dstHostname ?? null,
    domain: publicDomain(row.domain),
    domainConfidence: row.domainConfidence ?? null,
    evidenceType: row.evidenceType ?? null,
    domainUnknownReason: row.domainUnknownReason ?? null,
    internalHost: row.internalHost ?? null,
    flowId: row.flowId ?? null,
    connectionInstance: row.connectionInstance ?? 0,
    fragment: Boolean(row.fragment),
    truncated: Boolean(row.truncated),
    parseError: row.parseError ?? null,
    evidence: publicRef(row.evidence)
  };
}

export function publicFlowAttribution(db, row) {
  const candidates = (db.flowAttributions ?? []).filter(attribution => {
    if (row?.flowId && attribution.flowId === row.flowId) return true;
    if (!row?.dstIp) return false;
    return attribution.ipAddress === row.dstIp && canonical(attribution.domain) === canonical(row.domain);
  });
  if (!candidates.length) return null;
  return candidates.slice().sort((a, b) =>
    (confidenceRank[a.confidenceClass] ?? 9) - (confidenceRank[b.confidenceClass] ?? 9)
    || String(a.id).localeCompare(String(b.id)))[0];
}

function refsIncludePacket(refs, packetNumber) {
  return (refs ?? []).flat(4).some(ref => ref?.packetNumber === packetNumber);
}

/** Evidence links are labelled by packet, so show each packet number once. */
function packetLevelRefs(refs) {
  const seen = new Set();
  return publicRefs(refs).filter(ref => {
    if (seen.has(ref.packetNumber)) return false;
    seen.add(ref.packetNumber);
    return true;
  });
}

export function packetDetail(db, packetNumber) {
  const row = (db.packetRows ?? []).find(item => item.packetNumber === packetNumber);
  if (!row) return null;
  const packet = db.packets instanceof Map ? db.packets.get(packetNumber) : null;
  const attribution = publicFlowAttribution(db, row);
  const flow = (db.flows ?? []).find(item => item.id === row.flowId) ?? null;
  const dns = (db.dns ?? []).filter(observation =>
    refsIncludePacket([observation.queryEvidence, observation.responseEvidence], packetNumber));
  const dnsDetails = dns.map(observation => {
    const role = dnsPacketRole(observation, packetNumber, row);
    return {
      ...publicDns(observation),
      packetRole: role,
      plainEnglish: dnsPacketExplanation(observation, role)
    };
  });
  const dnsExplanation = dnsDetails.map(detail => detail.plainEnglish).filter(Boolean).join(' ');
  const tls = [...(db.tls ?? []), ...(db.quic ?? [])]
    .filter(observation => refsIncludePacket(observation.evidence, packetNumber));
  const http = (db.http ?? []).filter(observation => refsIncludePacket(observation.evidence, packetNumber));
  const evidenceRefs = packetLevelRefs([
    row.evidence,
    ...(attribution?.evidenceRefs ?? []),
    ...dns.flatMap(observation => [observation.queryEvidence, observation.responseEvidence]),
    ...tls.flatMap(observation => observation.evidence ?? []),
    ...http.flatMap(observation => observation.evidence ?? [])
  ]);
  const domain = row.domain ? publicDomain(row.domain) : attribution?.domain ? publicDomain(attribution.domain) : null;
  const unknownReason = row.domain ? null : (row.domainUnknownReason ?? attribution?.unknownReason ?? 'insufficient evidence');
  return {
    packet: {
      ...publicPacketRow(row),
      byteOffset: packet?.byteOffset ?? row.evidence?.byteOffset ?? null,
      captureTimestamp: packet?.captureTimestamp ?? null,
      linkType: packet?.linkType ?? null,
      interfaceId: packet?.interfaceId ?? null
    },
    flow: publicFlow(flow),
    attribution: publicAttribution(attribution),
    domain,
    domainConfidence: row.domainConfidence ?? attribution?.confidenceClass ?? null,
    evidenceSourceType: row.evidenceType ?? attribution?.evidenceSourceType ?? null,
    domainUnknownReason: unknownReason,
    explanation: dnsExplanation || (attribution ? explanation(attribution) : (row.domain
      ? 'A domain association is displayed for this packet, but no per-flow attribution record was found.'
      : unknownReason === 'resolver traffic'
        ? 'This packet is DNS traffic to a resolver. The queried name is shown below as evidence, but the resolver flow itself is not attributed to a destination domain.'
        : `No domain could be determined. Reason: ${unknownReason}.`)),
    evidenceRefs,
    observations: {
      dns: dnsDetails,
      tls: tls.map(publicTls),
      http: http.map(publicHttp)
    }
  };
}

export function sortFindings(findings = []) {
  const severityRank = { Critical: 5, High: 4, Medium: 3, Low: 2, Info: 1 };
  return [...findings].sort((a, b) =>
    (severityRank[b.severity] ?? 0) - (severityRank[a.severity] ?? 0)
    || String(a.ruleId).localeCompare(String(b.ruleId))
    || String(a.id).localeCompare(String(b.id)));
}

export { canonical };
