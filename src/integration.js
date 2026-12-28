import { investigationPage } from './ui.js';

/**
 * PacketScope core integration adapter (R24).
 *
 * The module never duplicates PacketScope's packet/host/flow/finding stores.
 * This adapter overlays domain-intelligence fields onto the existing records
 * and supplies the search, pivot, and evidence-resolution hooks that a host
 * application mounts into its central models.
 */

const confidenceRank = {
  Direct_Observation: 0, Strong_Correlation: 1, Weak_Correlation: 2, Unverified: 3
};
const canonical = value => value?.canonical ?? String(value ?? '').toLowerCase().replace(/\.$/, '');

/** Confidence classes attached to one mapping's exact evidence source. */
function mappingConfidenceClasses(db, mapping) {
  const domain = canonical(mapping.domain);
  return [...new Set((db.flowAttributions ?? [])
    .filter(item =>
      canonical(item.domain) === domain &&
      item.ipAddress === mapping.ipAddress &&
      item.evidenceSourceType === mapping.evidenceSourceType)
    .map(item => item.confidenceClass)
    .filter(Boolean))]
    .sort((a, b) => (confidenceRank[a] ?? 9) - (confidenceRank[b] ?? 9));
}

/** Every domain name a central model exposes, including nested overlays. */
function domainsOf(item) {
  const values = [];
  if (item?.domain) values.push(item.domain);
  if (Array.isArray(item?.domains)) values.push(...item.domains);
  if (Array.isArray(item?.affectedDomains)) values.push(...item.affectedDomains);
  for (const entry of item?.domainIntelligence?.domains ?? []) values.push(entry?.domain ?? entry);
  return values.map(canonical).filter(Boolean);
}

/** Every confidence class a central model exposes, including per-flow rows. */
function confidenceClassesOf(item) {
  const values = [];
  if (item?.confidenceClass) values.push(item.confidenceClass);
  if (Array.isArray(item?.confidenceClasses)) values.push(...item.confidenceClasses);
  if (item?.domainIntelligence?.confidenceClass) values.push(item.domainIntelligence.confidenceClass);
  for (const entry of item?.domainIntelligence?.domains ?? []) {
    if (entry?.confidenceClass) values.push(entry.confidenceClass);
  }
  return values;
}

function packetModels(db) {
  return (db.packetRows ?? []).map(row => ({
    ...row,
    domainIntelligence: {
      domain: row.domain ?? null,
      confidenceClass: row.domainConfidence ?? null,
      evidenceType: row.evidenceType ?? null,
      unknownReason: row.domainUnknownReason ?? null,
      flowId: row.flowId ?? null
    }
  }));
}

function flowModels(db) {
  const domainsByFlow = new Map();
  for (const attribution of db.flowAttributions ?? []) {
    if (!attribution.flowId || !attribution.domain) continue;
    const list = domainsByFlow.get(attribution.flowId) ?? [];
    list.push({
      domain: attribution.domain,
      confidenceClass: attribution.confidenceClass,
      evidenceSourceType: attribution.evidenceSourceType
    });
    domainsByFlow.set(attribution.flowId, list);
  }
  return (db.flows ?? []).map(flow => ({
    ...flow,
    domainIntelligence: {
      domains: domainsByFlow.get(flow.id) ?? [],
      navigation: { view: 'packets', filters: { flowId: flow.id } }
    }
  }));
}

function hostModels(db) {
  const hosts = new Map();
  const ensure = ip => {
    if (!ip) return null;
    if (!hosts.has(ip)) hosts.set(ip, { id: `host:${ip}`, ipAddress: ip, domains: new Set(), protocols: new Set(), flows: new Set(), packetCount: 0 });
    return hosts.get(ip);
  };
  for (const flow of db.flows ?? []) {
    const host = ensure(flow.internalHost);
    if (!host) continue;
    host.protocols.add(flow.protocol);
    host.flows.add(flow.id);
  }
  for (const attribution of db.flowAttributions ?? []) {
    const host = ensure(attribution.internalHost);
    if (host && attribution.domain) host.domains.add(canonical(attribution.domain));
  }
  for (const row of db.packetRows ?? []) {
    const host = ensure(row.internalHost);
    if (host) host.packetCount++;
  }
  return [...hosts.values()]
    .map(host => ({
      ...host,
      domains: [...host.domains].sort(),
      protocols: [...host.protocols].sort(),
      flows: [...host.flows].sort(),
      navigation: { view: 'packets', filters: { internalHost: host.ipAddress } }
    }))
    .sort((a, b) => a.ipAddress.localeCompare(b.ipAddress));
}

function findingModels(db) {
  return (db.findings ?? []).map(item => ({
    ...item,
    indicatorOnly: item.isIndicatorOnly === true,
    navigation: { view: 'finding', findingId: item.id }
  }));
}

function domainModels(db) {
  return [...(db.mappings instanceof Map ? db.mappings.values() : db.mappings ?? [])]
    .map(mapping => ({
      id: mapping.id,
      domain: mapping.domain,
      ipAddress: mapping.ipAddress,
      evidenceSourceType: mapping.evidenceSourceType,
      isUserCreated: mapping.isUserCreated === true,
      confidenceClasses: mappingConfidenceClasses(db, mapping),
      navigation: { view: 'investigation', domain: canonical(mapping.domain) },
      related: {
        packets: { view: 'packets', filters: { domain: canonical(mapping.domain) } },
        ip: { view: 'packets', filters: { dstIp: mapping.ipAddress } }
      }
    }))
    .sort((a, b) => canonical(a.domain).localeCompare(canonical(b.domain)) || String(a.ipAddress).localeCompare(String(b.ipAddress)));
}

export function packetScopeModels(result) {
  const db = result?.db ?? result;
  return {
    packets: packetModels(db),
    hosts: hostModels(db),
    flows: flowModels(db),
    domains: domainModels(db),
    findings: findingModels(db),
    navigation: {
      dashboard: { view: 'dashboard' },
      domain: domain => ({ view: 'investigation', domain: canonical(domain) }),
      host: host => ({ view: 'packets', filters: { internalHost: host } }),
      ip: ip => ({ view: 'packets', filters: { dstIp: ip } }),
      flow: flowId => ({ view: 'packets', filters: { flowId } }),
      packet: packetNumber => ({ view: 'packet', packetNumber }),
      finding: findingId => ({ view: 'finding', findingId })
    }
  };
}

/** Resolve an Evidence_Reference against the central packet store (R24.5). */
export function resolveEvidence(result, reference) {
  const packets = result?.capture?.packets ?? result?.packets ?? [];
  const packet = packets.find(item => item.packetNumber === reference?.packetNumber) ?? null;
  if (!packet) return { valid: false, reason: 'packet not found', packet: null };
  if (packet.byteOffset !== reference.byteOffset) return { valid: false, reason: 'byte offset mismatch', packet };
  if ((packet.captureTimestamp ?? null) !== (reference.captureTimestamp ?? null)) return { valid: false, reason: 'timestamp mismatch', packet };
  return { valid: true, reason: null, packet };
}

function searchable(value) {
  return [
    ...domainsOf(value), value.ipAddress, value.dstIp, value.srcIp,
    value.internalHost, value.protocol, value.evidenceSourceType, value.evidenceType,
    value.ruleId, value.label, value.description, value.significance, value.text, value.value
  ].filter(item => item != null).join(' ').toLowerCase();
}

/**
 * Search every central model with one query and optional type/field filters.
 * This is the hook mounted into PacketScope screens that already expose search.
 */
export function searchModels(result, query, filters = {}) {
  const models = result?.packets && result?.hosts ? result : packetScopeModels(result);
  const text = String(query ?? '').trim().toLowerCase();
  const wanted = filters.type ? new Set(Array.isArray(filters.type) ? filters.type : [filters.type]) : null;
  const out = [];
  const push = (type, items) => {
    if (wanted && !wanted.has(type)) return;
    for (const item of items) {
      if (text && !searchable(item).includes(text)) continue;
      if (filters.domain && !domainsOf(item).includes(canonical(filters.domain))) continue;
      if (filters.ip && ![item.ipAddress, item.dstIp, item.srcIp].includes(filters.ip)) continue;
      if (filters.internalHost && (item.internalHost ?? item.ipAddress) !== filters.internalHost) continue;
      if (filters.confidenceClass && !confidenceClassesOf(item).includes(filters.confidenceClass)) continue;
      out.push({ type, item });
    }
  };
  push('domain', models.domains);
  push('host', models.hosts);
  push('flow', models.flows);
  push('packet', models.packets);
  push('finding', models.findings);
  return out.sort((a, b) => a.type.localeCompare(b.type)
    || String(a.item.id ?? a.item.packetNumber ?? canonical(a.item.domain)).localeCompare(String(b.item.id ?? b.item.packetNumber ?? canonical(b.item.domain))));
}

export const investigateDomain = investigationPage;
