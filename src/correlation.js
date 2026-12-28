import { ConfidenceClass, EvidenceSourceType, evidenceList } from './models.js';
import { normalizeDomain, normalizeHttpHost } from './normalize.js';
import { isIpLiteral } from './ip.js';

function normalizedDomain(value) {
  if (value && typeof value === 'object' && value.canonical) {
    return isIpLiteral(value.canonical) ? null : value;
  }
  const text = typeof value === 'string' ? value : value?.original ?? '';
  if (isIpLiteral(text)) return null;
  const result = normalizeDomain(text);
  return result.error || isIpLiteral(result.value.canonical) ? null : result.value;
}

function httpSource(observation) {
  if (observation.version === 'HTTP2' || observation.evidenceType?.includes('HTTP/2')) return EvidenceSourceType.HTTP2_AUTHORITY;
  if (observation.version === 'HTTP3' || observation.evidenceType?.includes('HTTP/3')) return EvidenceSourceType.HTTP3_AUTHORITY;
  return EvidenceSourceType.HTTP_HOST;
}

function mergeCandidates(candidates) {
  const merged = new Map();
  for (const candidate of candidates) {
    const key = `${candidate.domain.canonical}|${candidate.source}`;
    const prior = merged.get(key);
    if (!prior) { merged.set(key, candidate); continue; }
    prior.observationsUsed = [...new Set([...prior.observationsUsed, ...candidate.observationsUsed])];
    prior.evidenceRefs = evidenceList(prior.evidenceRefs, candidate.evidenceRefs);
    if (candidate.ttl != null && (prior.ttl == null || candidate.ttl < prior.ttl)) prior.ttl = candidate.ttl;
    if (candidate.timestamp != null && (prior.timestamp == null || candidate.timestamp < prior.timestamp)) prior.timestamp = candidate.timestamp;
  }
  return [...merged.values()];
}

/**
 * Build lookup indexes once so correlation stays linear in the number of
 * observations plus the number of matching (flow, evidence) pairs. Without
 * these indexes, every flow scans every TLS, HTTP, DNS answer, and mapping
 * record, which is quadratic on captures with many short flows.
 */
function flowKey(item) {
  const part = value => value == null ? '~' : `${typeof value}:${value}`;
  return [
    part(item.srcIp), part(item.srcPort), part(item.dstIp), part(item.dstPort),
    part(item.connectionInstance ?? 0)
  ].join('|');
}

function groupBy(items, keyOf) {
  const groups = new Map();
  for (const item of items) {
    const key = keyOf(item);
    if (key == null) continue;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(item);
  }
  return groups;
}

export function correlate(flows, { dns = [], tls = [], http = [], dnsMappings = [], ptrMappings = [] } = {}) {
  const attributions = [], assignments = [], mappingInputs = [];
  let sequence = 0;

  const tlsByFlow = groupBy(tls, flowKey);
  const httpByFlow = groupBy(http, flowKey);
  const dnsMappingsByIp = groupBy(dnsMappings, mapping => mapping.ipAddress);
  const ptrMappingsByIp = groupBy(ptrMappings, mapping => mapping.ipAddress);
  const dnsOrder = new Map();
  for (let index = 0; index < dns.length; index++) {
    const id = dns[index].id;
    if (id != null && !dnsOrder.has(id)) dnsOrder.set(id, index);
  }
  const observationFor = mapping => {
    let selected = null, selectedIndex = Infinity;
    for (const id of mapping.observationsUsed ?? []) {
      const index = dnsOrder.get(id);
      if (index != null && index < selectedIndex) {
        selected = dns[index];
        selectedIndex = index;
      }
    }
    return selected;
  };
  // Only the answer-derived fallback needs an address index; the normal
  // pipeline path supplies already-extracted mappings.
  const answersByIp = new Map();
  if (!dnsMappings.length) {
    for (const observation of dns) {
      for (const rr of observation.answerRecords ?? []) {
        if (!['A', 'AAAA'].includes(rr.rrType) || !rr.rdata) continue;
        if (!answersByIp.has(rr.rdata)) answersByIp.set(rr.rdata, []);
        answersByIp.get(rr.rdata).push({ observation, rr });
      }
    }
  }

  for (const flow of flows) {
    const key = flowKey(flow);
    const direct = [];
    for (const observation of tlsByFlow.get(key) ?? []) {
      if (observation.sni?.kind !== 'Present') continue;
      const domain = normalizedDomain(observation.sni.name);
      if (!domain) continue;
      direct.push({
        domain, source: EvidenceSourceType.TLS_SNI,
        observationsUsed: [observation.id].filter(Boolean), evidenceRefs: evidenceList(observation.evidence),
        timestamp: observation.captureTimestamp ?? null
      });
    }
    for (const observation of httpByFlow.get(key) ?? []) {
      if (!observation.hostValue) continue;
      const normalizedHost = normalizeHttpHost(observation.hostValue);
      const domain = normalizedHost.error ? null : normalizedHost.value;
      if (!domain) continue;
      direct.push({
        domain, source: httpSource(observation),
        observationsUsed: [observation.id].filter(Boolean), evidenceRefs: evidenceList(observation.evidence),
        timestamp: observation.captureTimestamp ?? null
      });
    }

    const dnsCandidates = [];
    if (dnsMappings.length) {
      for (const mapping of dnsMappingsByIp.get(flow.dstIp) ?? []) {
        if (!mapping.domain?.canonical) continue;
        if (!(mapping.evidenceSourceType === 'DNS_A' || mapping.evidenceSourceType === 'DNS_AAAA')) continue;
        const observation = observationFor(mapping);
        dnsCandidates.push({
          domain: mapping.domain, source: mapping.evidenceSourceType, ttl: mapping.effectiveTtl ?? mapping.ttl,
          windowStart: mapping.observationWindowStart, windowEnd: mapping.observationWindowEnd,
          clientIp: observation?.clientIp ?? mapping.clientIp ?? null,
          observationsUsed: mapping.observationsUsed ?? [], evidenceRefs: mapping.evidenceRefs ?? [],
          timestamp: observation?.responseTimestamp ?? mapping.observationWindowStart ?? null
        });
      }
    } else {
      for (const { observation, rr } of answersByIp.get(flow.dstIp) ?? []) {
        const domain = normalizedDomain(observation.queryName);
        if (!domain) continue;
        const chain = (observation.cnameChain ?? []).map(record => record.ttl);
        const ttl = Math.min(rr.ttl, ...(chain.length ? chain : [rr.ttl]));
        const start = observation.responseTimestamp ?? null;
        dnsCandidates.push({
          domain, source: rr.rrType === 'A' ? EvidenceSourceType.DNS_A : EvidenceSourceType.DNS_AAAA,
          ttl, windowStart: start, windowEnd: start == null ? null : start + ttl * 1e6,
          clientIp: observation.clientIp,
          observationsUsed: [observation.id].filter(Boolean), evidenceRefs: evidenceList(observation.evidence, observation.responseEvidence),
          timestamp: start
        });
      }
    }
    for (const mapping of ptrMappingsByIp.get(flow.dstIp) ?? []) {
      if (!mapping.domain?.canonical) continue;
      const observation = observationFor(mapping);
      dnsCandidates.push({
        domain: mapping.domain, source: EvidenceSourceType.PTR, ttl: mapping.ttl,
        windowStart: mapping.observationWindowStart, windowEnd: mapping.observationWindowEnd,
        clientIp: observation?.clientIp ?? null,
        observationsUsed: mapping.observationsUsed ?? [], evidenceRefs: mapping.evidenceRefs ?? [],
        timestamp: observation?.responseTimestamp ?? mapping.observationWindowStart ?? null
      });
    }

    const directMerged = mergeCandidates(direct);
    const dnsMerged = mergeCandidates(dnsCandidates);
    const emit = (candidate, confidenceClass, details) => {
      const attribution = {
        id: `flowattr-${++sequence}`,
        domain: candidate.domain,
        ipAddress: flow.dstIp,
        evidenceSourceType: candidate.source,
        internalHost: flow.internalHost ?? flow.srcIp,
        flowId: flow.id,
        confidenceClass,
        confidenceExplanation: details.explanation,
        observationsUsed: [...new Set(candidate.observationsUsed ?? [])],
        ttlWindowValid: details.ttlWindowValid,
        directHostEvidence: details.directHostEvidence,
        sameIpOnly: Boolean(details.sameIpOnly),
        evidenceRefs: candidate.evidenceRefs ?? []
      };
      attributions.push(attribution);
      assignments.push({
        flowAttributionId: attribution.id,
        assignedClass: confidenceClass,
        dnsObservationIds: details.directHostEvidence ? [] : attribution.observationsUsed,
        directEvidenceIds: details.directHostEvidence ? attribution.observationsUsed : [],
        internalHost: attribution.internalHost,
        dstIp: flow.dstIp,
        ttlWindowValid: details.ttlWindowValid,
        directHostEvidence: details.directHostEvidence,
        sameIpOnly: Boolean(details.sameIpOnly),
        explanation: details.explanation
      });
      mappingInputs.push({
        domain: candidate.domain,
        ipAddress: flow.dstIp,
        evidenceSourceType: candidate.source,
        observationsUsed: attribution.observationsUsed,
        // Same-IP-only attributions must not pollute the domain's host list;
        // they are reported separately on the investigation page.
        internalHosts: details.sameIpOnly ? [] : [attribution.internalHost].filter(Boolean),
        ttl: candidate.ttl ?? null,
        effectiveTtl: candidate.ttl ?? null,
        observationWindowStart: candidate.windowStart ?? null,
        observationWindowEnd: candidate.windowEnd ?? null,
        firstSeen: candidate.timestamp ?? flow.timestamp ?? 0,
        lastSeen: flow.timestamp ?? candidate.timestamp ?? 0,
        evidenceRefs: attribution.evidenceRefs,
        isUserCreated: false
      });
      return attribution;
    };

    for (const candidate of directMerged) {
      emit(candidate, ConfidenceClass.DIRECT, {
        explanation: `Direct ${candidate.source} evidence was extracted from the identical flow ${flow.id}.`,
        ttlWindowValid: false,
        directHostEvidence: true,
        sameIpOnly: false
      });
    }
    for (const candidate of dnsMerged) {
      const ptr = candidate.source === EvidenceSourceType.PTR;
      const hostOk = candidate.clientIp != null && candidate.clientIp === (flow.internalHost ?? flow.srcIp);
      const ttlOk = candidate.windowStart != null && candidate.windowEnd != null
        && flow.timestamp != null && flow.timestamp >= candidate.windowStart && flow.timestamp <= candidate.windowEnd;
      const strong = !ptr && hostOk && ttlOk;
      const confidenceClass = ptr ? ConfidenceClass.WEAK : strong ? ConfidenceClass.STRONG : ConfidenceClass.WEAK;
      const reasons = [];
      if (ptr) reasons.push('PTR evidence is enrichment only');
      if (!hostOk) reasons.push('the DNS query did not originate from the same Internal_Host');
      if (!ttlOk) reasons.push('the connection is outside the TTL-bounded observation window');
      emit(candidate, confidenceClass, {
        explanation: strong
          ? `DNS ${candidate.source} maps ${candidate.domain.canonical} to ${flow.dstIp}; the query came from the same Internal_Host and the connection is inside the effective TTL window.`
          : `DNS ${candidate.source} associates ${candidate.domain.canonical} with ${flow.dstIp}, but ${reasons.join(' and ')}.`,
        ttlWindowValid: ttlOk,
        directHostEvidence: false,
        // A host with no DNS query of its own for this domain is linked only
        // by sharing the resolved IP, never an independent domain association.
        sameIpOnly: !ptr && !hostOk
      });
    }
    if (!directMerged.length && !dnsMerged.length) {
      const attribution = {
        id: `flowattr-${++sequence}`,
        domain: null,
        ipAddress: flow.dstIp,
        evidenceSourceType: null,
        internalHost: flow.internalHost ?? flow.srcIp ?? null,
        flowId: flow.id,
        confidenceClass: ConfidenceClass.UNVERIFIED,
        confidenceExplanation: 'No usable DNS, TLS, or HTTP evidence supports a domain association for this flow.',
        observationsUsed: [],
        ttlWindowValid: false,
        directHostEvidence: false,
        sameIpOnly: false,
        evidenceRefs: []
      };
      attributions.push(attribution);
      assignments.push({
        flowAttributionId: attribution.id,
        assignedClass: ConfidenceClass.UNVERIFIED,
        dnsObservationIds: [],
        directEvidenceIds: [],
        internalHost: attribution.internalHost,
        dstIp: flow.dstIp,
        ttlWindowValid: false,
        directHostEvidence: false,
        sameIpOnly: false,
        explanation: attribution.confidenceExplanation
      });
    }
  }
  return { attributions, assignments, mappingInputs };
}
