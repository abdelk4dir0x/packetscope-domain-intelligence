import { domainToUnicode } from 'node:url';
import { makeConfig } from './config.js';
import { isInternalHost } from './config.js';
import { SEVERITY_ORDER, Severity, evidenceList, finding } from './models.js';
import { normalizeDomain, normalizeHttpHost } from './normalize.js';
import { isIpLiteral } from './ip.js';

/**
 * Deterministic, offline detection rules (R18, R8.1-R8.3).
 * Every rule is a pure function of the supplied DomainDB state and configuration.
 * Rules run in a fixed order and findings are sorted by stable id.
 */

function editDistanceLookalike(domain, config) {
  const registrable = baseDomain(domain);
  const maxDistance = config.lookalikeMaxDistance ?? 1;
  for (const target of config.lookalikeTargets ?? []) {
    const canonicalTarget = canonicalDomain(target);
    if (!canonicalTarget || canonicalTarget === registrable) continue;
    const distance = levenshtein(registrable, canonicalTarget);
    if (distance > 0 && distance <= maxDistance) return { target: canonicalTarget, distance };
  }
  return null;
}

function embeddedTargetLookalike(domain, config) {
  const value = canonicalDomain(domain);
  for (const target of config.lookalikeTargets ?? []) {
    const canonicalTarget = canonicalDomain(target);
    if (!canonicalTarget || canonicalTarget === value) continue;
    if (value.endsWith(`.${canonicalTarget}`) || baseDomain(value) === canonicalTarget) continue;
    const index = value.indexOf(canonicalTarget);
    if (index <= 0) continue;
    const before = value[index - 1];
    // A dot means the target is a whole DNS label — a normal first-party
    // subdomain such as clients4.google.com or www.whatsapp.com. Only a
    // hyphen inside a single label (login-example.com) is suspicious here.
    if (before === '-') return { target: canonicalTarget };
  }
  return null;
}

export const DETECTION_RULES = Object.freeze([
  'dot-likely', 'doh-likely', 'no-preceding-dns', 'dga-like-domain',
  'dga-like-domain-resolved-contacted', 'dns-tunneling-indicator',
  'rare-first-seen-domain', 'sni-dns-ip-mismatch', 'sni-http-host-mismatch',
  'punycode-idn-lookalike', 'excessive-nxdomain-rate', 'beaconing-indicator', 'beacon-domain',
  'encrypted-client-hello-used', 'possible-doh-sni', 'interactive-remote-session',
  'lateral-movement-indicator', 'brute-force-login-indicator', 'web-attack-probe-indicator',
  'network-scan-indicator', 'llmnr-poisoning-indicator', 'fast-flux-indicator',
  'cleartext-credentials-indicator', 'large-upload-indicator', 'icmp-tunnel-indicator',
  'blocklist-match', 'known-bad-file-hash'
]);

/** Report which rules ran and which were skipped for lack of configuration. */
export function ruleStatuses(config = {}) {
  return DETECTION_RULES.map(id => {
    if (id === 'blocklist-match' && !(config.blocklist ?? []).length) {
      return { id, status: 'skipped', reason: 'no blocklist configured' };
    }
    if (id === 'known-bad-file-hash' && !(config.fileHashBlocklist ?? []).length) {
      return { id, status: 'skipped', reason: 'no file hash blocklist configured' };
    }
    return { id, status: 'evaluated', reason: null };
  });
}

const DNS_PORTS = new Set([53, 5353, 5355, 853]);
const MULTI_PART_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'net.uk', 'sch.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'co.nz', 'net.nz', 'org.nz',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp', 'co.kr', 'or.kr',
  'co.za', 'org.za', 'com.br', 'net.br', 'org.br', 'com.cn', 'net.cn', 'org.cn',
  'com.mx', 'com.tr', 'com.sg', 'com.hk', 'com.tw', 'co.in', 'net.in', 'org.in',
  'com.ar', 'com.pl', 'co.il', 'org.il', 'com.ua', 'co.id', 'com.my', 'com.ph'
]);

/** Common English bigrams, used for the n-gram deviation heuristic. */
const COMMON_BIGRAMS = new Set((
  'th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as ou io le ve co me de hi ri ro ic ne ea ra ce li ch ll be ma si om ur ca el ta la ns di fo ho pe ec pr no ct us ac ot il tr ly nc et ut ss so rs un lo wa ge ie wh ee wi em ad ol rt po we na ul ni ts mo ow pa im mi ai sh ir su id os iv ia am fi ci vi pl ig tu ev ld ry mp fe bl ab gh ty op wo sa ay ex ke fr oo av ag if ap gr od bo sp rd do uc bu ei ov by rm ep tt oc fa ef cu rn sc gi da yo cr cl du ga qu ue ff ba ey ls va um pp ua up lu go ht ru'
).split(' '));

const HOMOGLYPHS = new Map(Object.entries({
  '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0441': 'c',
  '\u0443': 'y', '\u0445': 'x', '\u0456': 'i', '\u0458': 'j', '\u0455': 's',
  '\u0501': 'd', '\u04bb': 'h', '\u04cf': 'l', '\u0261': 'g',
  '\u03b1': 'a', '\u03b5': 'e', '\u03b9': 'i', '\u03ba': 'k', '\u03bd': 'v',
  '\u03bf': 'o', '\u03c1': 'p', '\u03c4': 't', '\u03c5': 'u', '\u03c7': 'x'
}));

const domainText = value => {
  if (!value) return '';
  if (typeof value === 'string') return value;
  return value.canonical ?? value.original ?? '';
};
const canonicalDomain = value => {
  if (value && typeof value === 'object' && value.canonical) return value.canonical;
  const normalized = normalizeDomain(domainText(value));
  return normalized.error ? domainText(value).toLowerCase().replace(/\.$/, '') : normalized.value.canonical;
};
// Host/:authority may legitimately include a port; the port is connection
// context, never part of the domain name.
const canonicalHost = value => {
  const normalized = normalizeHttpHost(value);
  return normalized.error ? '' : normalized.value.canonical;
};
const hostDomainObject = value => {
  const name = canonicalHost(value);
  return name ? domainObject(name) : null;
};
const domainObject = value => {
  if (value && typeof value === 'object' && value.canonical) return value;
  const normalized = normalizeDomain(domainText(value));
  return normalized.error ? { canonical: domainText(value), original: domainText(value), unicodeForm: null } : normalized.value;
};
const mapValues = mappings => mappings instanceof Map ? [...mappings.values()] : [...(mappings ?? [])];
const refs = (...values) => evidenceList(...values);
const uniqueEvidence = values => {
  const seen = new Set();
  return evidenceList(values).filter(ref => {
    const key = `${ref.packetNumber}|${ref.byteOffset}|${ref.captureTimestamp}|${ref.layerOffset ?? 0}|${ref.layerLength ?? 0}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
};

function registrableLabel(domain) {
  const labels = canonicalDomain(domain).split('.').filter(Boolean);
  if (!labels.length) return '';
  if (labels.length >= 3 && MULTI_PART_SUFFIXES.has(labels.slice(-2).join('.'))) return labels.at(-3);
  return labels.at(-2) ?? labels[0];
}

/**
 * Word-list DGA labels are readable concatenations of common words, so entropy
 * and consonant/vowel heuristics miss them. Only accept labels that decompose
 * completely into 2-3 dictionary words; the rule still needs volume and a
 * resolved-and-contacted relationship before reporting anything.
 */
const DGA_WORDS = Object.freeze((
  'apple appleriver applemeadow bridge candle candlelight cloud cloudforest falcon forest garden harbor ' +
  'harborcloud meadow orange planet river silver stone violet window willow riverstone meadoworange ' +
  'forestviolet cloudviolet planetgreen stonegate greenfield brightwater northwind ridgefield ' +
  'quartz meadowfield silverstone harborview gardenpath orchard fieldstone brookstone redwood ' +
  'pinecrest lakeview highland lowland maple cedar birch willowbrook meadowbrook sunrise sunset ' +
  'harborlight stonecloud violetharbor forestbridge planetriver candlewindow orangefield'
).split(/\s+/u));
const DGA_WORDS_SORTED = [...DGA_WORDS].sort((a, b) => b.length - a.length);
function wordlistDgaParts(label) {
  if (!/^[a-z]{10,}$/u.test(label)) return 0;
  const walk = (remaining, parts) => {
    if (parts > 3) return 0;
    if (!remaining) return parts >= 2 ? parts : 0;
    for (const word of DGA_WORDS_SORTED) {
      if (remaining.startsWith(word)) {
        const found = walk(remaining.slice(word.length), parts + 1);
        if (found) return found;
      }
    }
    return 0;
  };
  return walk(label, 0);
}

function baseDomain(domain) {
  const labels = canonicalDomain(domain).split('.').filter(Boolean);
  if (labels.length <= 2) return labels.join('.');
  if (labels.length >= 3 && MULTI_PART_SUFFIXES.has(labels.slice(-2).join('.'))) return labels.slice(-3).join('.');
  return labels.slice(-2).join('.');
}

function subdomainOf(domain, base) {
  const text = canonicalDomain(domain);
  if (!base || text === base) return '';
  return text.endsWith(`.${base}`) ? text.slice(0, -(base.length + 1)) : text;
}

function isAllowlisted(domain, config) {
  const host = canonicalDomain(domain);
  const matches = entry => {
    const value = canonicalDomain(entry);
    return value && (host === value || host.endsWith(`.${value}`));
  };
  if ((config.allowlist ?? []).some(matches)) return true;
  if ((config.popularDomains ?? []).some(matches)) return true;
  if ((config.baselineAllowed ?? []).some(matches)) return true;
  if (config.baseline instanceof Set && config.baseline.has(host)) return true;
  if ((config.hashAddressDomains ?? []).some(matches)) {
    const label = subdomainOf(host, baseDomain(host)).split('.').at(-1);
    if (/^[a-f0-9]{24,}$/i.test(label) || /^[a-z2-7]{24,}$/i.test(label)) return true;
  }
  return false;
}

/** True when a domain is one of the analyst's known sites or a subdomain of one. */
/** Spread into Math.min/max overflows for large finding groups. */
function minOf(values) {
  let result = Infinity;
  for (const value of values) if (value < result) result = value;
  return result === Infinity ? 0 : result;
}

function maxOf(values) {
  let result = -Infinity;
  for (const value of values) if (value > result) result = value;
  return result === -Infinity ? 0 : result;
}

function isBaselineRelated(domain, config) {
  const baseline = config.baseline instanceof Set ? config.baseline : null;
  if (!baseline?.size) return false;
  const value = canonicalDomain(domain);
  const base = baseDomain(value);
  for (const entry of baseline) {
    const known = canonicalDomain(entry);
    if (!known) continue;
    const knownBase = baseDomain(known);
    if (value === known || base === knownBase
      || value.endsWith(`.${known}`) || value.endsWith(`.${knownBase}`)
      || base.endsWith(`.${knownBase}`)) return true;
  }
  return false;
}

function hasServiceLabel(domain) {
  return String(domain ?? '').split('.').some(label => label.startsWith('_'));
}

function isInfrastructureName(domain) {
  const value = canonicalDomain(domain);
  if (/(^|\.)(in-addr|ip6)\.arpa$/iu.test(value)) return true;
  // Single-label LLMNR/NetBIOS names are not domains; malformed strings with
  // spaces are still kept so they remain explainable in findings.
  if (!value.includes('.') && /^[a-z0-9_-]+$/iu.test(value)) return true;
  if (/\.local$/iu.test(value)) return true; // mDNS/LLMNR discovery suffixes
  return false;
}

function isBenignTunnelName(name) {
  const text = canonicalDomain(name);
  return /(^|\.)_?(domainkey|dmarc)(\.|$)/i.test(text)
    || /(^|\.)_acme-challenge(\.|$)/i.test(text)
    || /(^|\.)acme-challenge(\.|$)/i.test(text);
}

function englishDeviation(label) {
  const letters = [...String(label ?? '').toLowerCase()];
  if (letters.length < 2) return 0;
  let total = 0, common = 0;
  for (let i = 0; i < letters.length - 1; i++) {
    const pair = `${letters[i]}${letters[i + 1]}`;
    if (!/^[a-z]{2}$/.test(pair)) continue;
    total++;
    if (COMMON_BIGRAMS.has(pair)) common++;
  }
  return total ? 1 - common / total : 0;
}

function dgaIndicators(label, config) {
  const text = String(label ?? '').toLowerCase();
  if (!text) return { count: 0, indicators: [] };
  const vowels = (text.match(/[aeiou]/g) ?? []).length;
  const consonants = (text.match(/[bcdfghjklmnpqrstvwxyz]/g) ?? []).length;
  const indicators = {
    consonantVowel: vowels === 0 ? consonants > 3 : consonants / vowels > 3.5,
    ngram: englishDeviation(text) > (config.dgaNgramThreshold ?? 0.85),
    distinct: new Set(text).size / text.length > (config.dgaDistinctRatio ?? 0.7),
    length: text.length > (config.dgaLength ?? 15),
    numeric: (text.match(/[0-9]/g) ?? []).length / text.length > (config.dgaNumericRatio ?? 0.2)
  };
  const active = Object.entries(indicators).filter(([, value]) => value).map(([key]) => key);
  return { count: active.length, indicators: active };
}

/**
 * A digit-bearing label with no separators is a weak extra signal for names
 * that never resolved. It is only added when NXDOMAIN/unanswered evidence
 * already exists, so ordinary mixed alphanumeric service names (h2c, http11)
 * are not promoted to DGA findings.
 */
function unresolvedAlphanumericLabel(label) {
  const text = String(label ?? '').toLowerCase();
  if (text.length < 10 || text.includes('-')) return false;
  return /[a-z]/.test(text) && /\d/.test(text);
}

function levenshtein(a, b) {
  const left = [...String(a)], right = [...String(b)];
  if (!right.length) return left.length;
  let prior = Array.from({ length: right.length + 1 }, (_, i) => i);
  for (let i = 1; i <= left.length; i++) {
    const current = [i];
    for (let j = 1; j <= right.length; j++) {
      current[j] = Math.min(prior[j] + 1, current[j - 1] + 1, prior[j - 1] + (left[i - 1] === right[j - 1] ? 0 : 1));
    }
    prior = current;
  }
  return prior[right.length];
}

function visualSkeleton(label) {
  return [...String(label).toLowerCase()]
    .map(char => HOMOGLYPHS.get(char) ?? (/[a-z0-9-]/.test(char) ? char : ''))
    .join('');
}

function isMixedScript(label) {
  const text = String(label);
  const hasLatin = /[a-z]/i.test(text);
  const hasCyrillic = /[\u0400-\u04ff]/u.test(text);
  const hasGreek = /[\u0370-\u03ff]/u.test(text);
  return hasLatin && (hasCyrillic || hasGreek);
}

function punycodeLookalike(domain, config) {
  const canonical = canonicalDomain(domain);
  const labels = canonical.split('.');
  if (!labels.some(label => label.startsWith('xn--'))) return false;
  const decodedLabels = [];
  for (const label of labels) {
    if (!label.startsWith('xn--')) { decodedLabels.push(label); continue; }
    const decoded = domainToUnicode(label);
    if (!decoded || decoded === label) return false;
    decodedLabels.push(decoded);
  }
  const decoded = decodedLabels.join('.');
  const targetLabel = decodedLabels.length >= 2 ? decodedLabels.at(-2) : decodedLabels[0];
  if (isMixedScript(targetLabel)) return true;
  const skeleton = visualSkeleton(targetLabel);
  if (!skeleton) return false;
  const maxDistance = config.lookalikeMaxDistance ?? 1;
  return (config.lookalikeTargets ?? []).some(target => {
    const normalized = String(target).toLowerCase();
    return skeleton === normalized || (skeleton.length > 3 && levenshtein(skeleton, normalized) <= maxDistance);
  });
}

function flowEvidence(flow) {
  return uniqueEvidence(flow?.evidenceRefs ?? flow?.evidence ?? []);
}

function dnsEvidence(observation) {
  return uniqueEvidence([observation?.responseEvidence, observation?.queryEvidence, observation?.evidence]);
}

function addressesOf(observation) {
  return (observation?.answerRecords ?? []).filter(rr => rr.rrType === 'A' || rr.rrType === 'AAAA' || (!rr.rrType && rr.rdata));
}

function priorDnsAnswer(dns, ip, timestamp) {
  return dns.some(observation => {
    if (observation.responseTimestamp == null) return false;
    if (timestamp != null && observation.responseTimestamp > timestamp) return false;
    return addressesOf(observation).some(rr => rr.rdata === ip);
  });
}

/** Broadcast, multicast, and unspecified addresses are not unicast peers. */
function isNonUnicastAddress(ip) {
  const value = String(ip ?? '');
  if (!value) return true;
  if (value === '0.0.0.0' || value === '255.255.255.255' || value === '::' || value === '::1') return true;
  if (/^2(?:2[4-9]|3\d)\./u.test(value)) return true;
  if (/^ff[0-9a-f]{2}:/iu.test(value)) return true;
  return false;
}

function make(ruleId, label, severity, values) {
  return finding(ruleId, label, severity, {
    ...values,
    id: `${ruleId}:${values.key}`,
    description: values.description,
    significance: values.significance,
    nextSteps: values.nextSteps
  });
}

export function detect(state = {}, overrides = {}) {
  const config = makeConfig(overrides);
  const mappings = mapValues(state.mappings);
  const dns = [...(state.dns ?? [])].sort((a, b) => (a.id ?? '').localeCompare(b.id ?? ''));
  const tls = [...(state.tls ?? [])].sort((a, b) => (a.id ?? '').localeCompare(b.id ?? ''));
  const http = [...(state.http ?? [])].sort((a, b) => (a.id ?? '').localeCompare(b.id ?? ''));
  const flows = [...(state.flows ?? [])].sort((a, b) => (a.id ?? '').localeCompare(b.id ?? ''));
  const packetRows = state.packetRows ?? [];
  const httpResponses = state.httpResponses ?? [];
  const findings = [];
  const midSession = Boolean(config.captureStartedMidSession || state.captureStartedMidSession);

  /* R8.1 / R8.2: encrypted DNS indicators. */
  const tlsByFlow = new Map();
  for (const observation of tls) {
    const key = `${observation.srcIp}|${observation.srcPort}|${observation.dstIp}|${observation.dstPort}|${observation.connectionInstance ?? 0}`;
    if (!tlsByFlow.has(key)) tlsByFlow.set(key, []);
    tlsByFlow.get(key).push(observation);
  }
  const httpByFlow = new Map();
  for (const observation of http) {
    const key = `${observation.srcIp}|${observation.srcPort}|${observation.dstIp}|${observation.dstPort}|${observation.connectionInstance ?? 0}`;
    if (!httpByFlow.has(key)) httpByFlow.set(key, []);
    httpByFlow.get(key).push(observation);
  }

  for (const flow of flows) {
    if (flow.srcPort === 853 || flow.dstPort === 853) {
      findings.push(make('dot-likely', 'DoT likely', Severity.INFO, {
        key: flow.id,
        ips: [flow.dstIp],
        hosts: [flow.internalHost ?? flow.srcIp].filter(Boolean),
        evidenceRefs: flowEvidence(flow),
        timestamp: flow.timestamp ?? flow.firstSeen ?? 0,
        description: 'A connection to TCP/UDP port 853 was observed, which is the standard DNS-over-TLS port.',
        significance: 'Encrypted DNS hides query names; domain mappings based on DNS may be incomplete for this host.',
        nextSteps: 'Inspect TLS SNI and certificate metadata for this flow and correlate with endpoint inventory.'
      }));
    }
    // Plain DNS (53/5353/5355) and DoT (853) traffic to a configured resolver
    // address is not DoH. Without this guard, preloading 8.8.8.8 would label
    // ordinary UDP/53 queries as DoH.
    const dnsOrDotFlow = DNS_PORTS.has(flow.srcPort) || DNS_PORTS.has(flow.dstPort);
    const destinationIsDoh = !dnsOrDotFlow
      && (config.knownDohResolvers ?? []).map(String).includes(String(flow.dstIp));
    const flowNames = [
      ...(tlsByFlow.get(`${flow.srcIp}|${flow.srcPort}|${flow.dstIp}|${flow.dstPort}|${flow.connectionInstance ?? 0}`) ?? [])
        .map(x => canonicalDomain(x.sni?.name)),
      ...(httpByFlow.get(`${flow.srcIp}|${flow.srcPort}|${flow.dstIp}|${flow.dstPort}|${flow.connectionInstance ?? 0}`) ?? [])
        .map(x => canonicalHost(x.hostValue))
    ].filter(Boolean);
    const endpointIsDoh = (config.knownDohEndpoints ?? []).some(endpoint => {
      const value = canonicalDomain(endpoint);
      return value && flowNames.some(name => name === value || name.endsWith(`.${value}`));
    });
    if (!dnsOrDotFlow && (destinationIsDoh || endpointIsDoh)) {
      findings.push(make('doh-likely', 'DoH likely', Severity.INFO, {
        key: flow.id,
        domains: [...new Set(flowNames)].map(domainObject),
        ips: [flow.dstIp],
        hosts: [flow.internalHost ?? flow.srcIp].filter(Boolean),
        evidenceRefs: flowEvidence(flow),
        timestamp: flow.timestamp ?? flow.firstSeen ?? 0,
        description: destinationIsDoh
          ? `A connection was observed to configured DoH resolver address ${flow.dstIp}.`
          : `A connection was observed to a configured DoH endpoint name (${flowNames.join(', ')}).`,
        significance: 'Encrypted DNS hides query names; domain mapping from DNS may be incomplete for this host.',
        nextSteps: 'Review TLS/QUIC metadata and consider endpoint-based attribution for this resolver connection.'
      }));
    }
  }

  /* R18.2: connections with no preceding DNS answer.
   * One lead per source host, not one per packet flow or destination address:
   * a P2P-style fan-out otherwise produces dozens of identical Info findings
   * with exactly the same explanation and no additional context. */
  const noDnsGroups = new Map();
  for (const flow of flows) {
    if (DNS_PORTS.has(flow.srcPort) || DNS_PORTS.has(flow.dstPort)) continue; // resolver traffic itself is exempt
    if (midSession) continue;
    if (flow.preexistingSynAck || flow.establishedBeforeCapture) continue;
    if (isInternalHost(flow.dstIp, config)) continue;
    if (isNonUnicastAddress(flow.dstIp)) continue;
    if (flow.dstIp == null) continue;
    if (priorDnsAnswer(dns, flow.dstIp, flow.timestamp ?? flow.firstSeen ?? null)) continue;
    const host = flow.internalHost ?? flow.srcIp ?? 'unknown';
    const key = host;
    if (!noDnsGroups.has(key)) {
      noDnsGroups.set(key, { host, ips: new Set(), flows: [], ports: new Set(), times: [] });
    }
    const group = noDnsGroups.get(key);
    group.flows.push(flow);
    group.ips.add(flow.dstIp);
    if (flow.dstPort != null) group.ports.add(flow.dstPort);
    const timestamp = flow.timestamp ?? flow.firstSeen ?? 0;
    if (Number.isFinite(timestamp)) group.times.push(timestamp);
  }
  for (const key of [...noDnsGroups.keys()].sort()) {
    const group = noDnsGroups.get(key);
    const times = [...new Set(group.times)].sort((a, b) => a - b);
    const destinationText = group.ips.size === 1
      ? `to ${[...group.ips][0]}`
      : `to ${group.ips.size} distinct destination address${group.ips.size === 1 ? '' : 'es'}`;
    const portText = group.ports.size ? ` across ${group.ports.size} port${group.ports.size === 1 ? '' : 's'}` : '';
    findings.push(make('no-preceding-dns', 'connection with no preceding DNS', Severity.INFO, {
      key,
      ips: [...group.ips].sort(),
      hosts: group.host === 'unknown' ? [] : [group.host],
      evidenceRefs: refs(group.flows.map(flowEvidence)),
      timestamp: times.length ? minOf(times) : 0,
      occurrences: group.flows.length,
      times,
      description: `${group.flows.length} connection${group.flows.length === 1 ? '' : 's'} from ${group.host} ${destinationText}${portText} ha${group.flows.length === 1 ? 's' : 've'} no earlier DNS A/AAAA answer in the capture.`,
      significance: 'A domain association could not be established from DNS; traffic may use a cached answer, hard-coded address, or encrypted DNS.',
      nextSteps: 'Check TLS SNI/HTTP Host for direct evidence and confirm whether the host had a cached DNS answer before capture start.'
    }));
  }

  const dnsByName = new Map();
  for (const observation of dns) {
    const name = canonicalDomain(observation.queryName);
    if (!name) continue;
    if (!dnsByName.has(name)) dnsByName.set(name, []);
    dnsByName.get(name).push(observation);
  }

  /* R18.3: DGA-like domain heuristic.
   * Evaluate observed DNS names as well as resolved mappings. A DGA campaign
   * usually produces NXDOMAIN answers, so limiting this rule to mappings hid
   * exactly the names the heuristic is meant to surface. Unresolved names use
   * a lower indicator threshold but must still carry structural randomness.
   * Findings are grouped per querying host so one campaign produces one
   * inspectable finding with the complete domain list and count. */
  const dgaCandidates = new Map();
  for (const [domain, observations] of dnsByName) {
    dgaCandidates.set(domain, { observations, mappings: [] });
  }
  for (const mapping of mappings) {
    const domain = canonicalDomain(mapping.domain);
    if (!domain) continue;
    const entry = dgaCandidates.get(domain) ?? { observations: [], mappings: [] };
    entry.mappings.push(mapping);
    dgaCandidates.set(domain, entry);
  }
  const dgaDomains = new Set();
  const dgaUnresolvedByHost = new Map();
  const dgaResolvedByHost = new Map();
  const dgaResolvedUncontactedByHost = new Map();
  const contactedHostIp = new Set(flows.map(flow => `${flow.internalHost ?? flow.srcIp}|${flow.dstIp}`));
  const addDga = (target, host, domain, entry) => {
    if (!target.has(host)) target.set(host, { domains: [], observations: [], mappings: [] });
    const group = target.get(host);
    group.domains.push(domain);
    group.observations.push(...entry.observations);
    group.mappings.push(...entry.mappings);
  };
  for (const domain of [...dgaCandidates.keys()].sort()) {
    if (!domain || isAllowlisted(domain, config) || isBaselineRelated(domain, config)
      || hasServiceLabel(domain)) continue;
    const entry = dgaCandidates.get(domain);
    const label = registrableLabel(domain);
    // Very short service labels (nx0, h2c) can trip three structural
    // indicators by accident; DGA labels are materially longer.
    if (label.length < 8) continue;
    const resolvedMinimum = config.dgaMinimumIndicators ?? 3;
    const unresolvedMinimum = config.dgaUnresolvedMinimumIndicators ?? 2;
    const unresolvedResponse = entry.observations.some(observation =>
      observation.responseCode === 'NXDOMAIN' || observation.flags?.unanswered);
    const resolved = entry.observations.some(observation => addressesOf(observation).length > 0)
      || entry.mappings.length > 0;
    const canUseUnresolvedThreshold = !resolved && unresolvedResponse
      && label.length >= (config.dgaUnresolvedMinimumLength ?? 10);
    const indicators = dgaIndicators(label, config);
    let count = indicators.count;
    if (canUseUnresolvedThreshold && unresolvedAlphanumericLabel(label)) {
      count += 1;
      indicators.indicators.push('mixed-alphanumeric');
    }
    const required = canUseUnresolvedThreshold ? unresolvedMinimum : resolvedMinimum;
    if (count < required) continue;
    // A single weak structural signal on a hyphenated or merely long name is
    // not a DGA signal: legitimate/typo names such as "gogle-docs-example"
    // and "corp-example" must not be reported.
    if (count === 1 && (label.includes('-')
      || (indicators.indicators.length === 1 && indicators.indicators[0] === 'length'))) continue;
    dgaDomains.add(domain);
    const hosts = new Set([
      ...entry.observations.map(observation => observation.clientIp ?? observation.internalHost),
      ...entry.mappings.flatMap(mapping => mapping.internalHosts ?? [])
    ].filter(Boolean));
    if (!hosts.size) hosts.add('unknown');
    for (const host of hosts) {
      const contacted = entry.mappings.some(mapping =>
        contactedHostIp.has(`${host}|${mapping.ipAddress}`));
      // A resolved name is reported only when the capture also shows a
      // connection to the returned address; otherwise it stays in the
      // unresolved bucket only if it never resolved.
      if (resolved && contacted) addDga(dgaResolvedByHost, host, domain, entry);
      else if (resolved) addDga(dgaResolvedUncontactedByHost, host, domain, entry);
      else addDga(dgaUnresolvedByHost, host, domain, entry);
    }
  }
  const emitDgaFindings = (ruleId, label, severity, groups, descriptionFor, resolvedNames = false) => {
    for (const host of [...groups.keys()].sort()) {
      const group = groups.get(host);
      const domains = [...new Set(group.domains)].sort();
      const timestamps = [
        ...group.observations.flatMap(observation => [observation.responseTimestamp, observation.queryTimestamp]),
        ...group.mappings.map(mapping => mapping.firstSeen)
      ].filter(value => Number.isFinite(value));
      const contactedFlows = flows.filter(flow =>
        (host === 'unknown' || (flow.internalHost ?? flow.srcIp) === host)
        && group.mappings.some(mapping => mapping.ipAddress === flow.dstIp));
      findings.push(make(ruleId, label, severity, {
        key: host,
        domains: domains.map(domainObject),
        hosts: host === 'unknown' ? [] : [host],
        ips: [...new Set(group.mappings.map(mapping => mapping.ipAddress).filter(Boolean))],
        evidenceRefs: refs(group.observations.map(dnsEvidence),
          group.mappings.map(mapping => mapping.evidenceRefs),
          contactedFlows.map(flowEvidence)),
        timestamp: timestamps.length ? minOf(timestamps) : 0,
        domainCount: domains.length,
        domainsPreview: domains.slice(0, 10),
        occurrences: domains.length,
        description: descriptionFor(host, domains),
        significance: ruleId === 'dga-like-domain-resolved-contacted'
          ? 'A structurally unusual name that resolves and receives connections deserves review; benign software can still generate similar names.'
          : resolvedNames
            ? 'Resolved names with algorithm-like structure deserve review, but benign software can generate similar names.'
            : 'Unresolved names with algorithm-like structure deserve review, but benign software can generate similar names.',
        nextSteps: 'Compare the names against threat intelligence and inspect the host process telemetry before drawing a conclusion.'
      }));
    }
  };
  emitDgaFindings('dga-like-domain-resolved-contacted',
    'DGA-like domain resolved and contacted', Severity.HIGH, dgaResolvedByHost,
    (host, domains) => `Host ${host} queried ${domains.length} domains whose names match structural patterns; these names resolved and the host connected to the returned addresses. Names: ${domains.slice(0, 10).join(', ')}${domains.length > 10 ? `, +${domains.length - 10} more` : ''}.`);
  emitDgaFindings('dga-like-domain', 'DGA-like domain', Severity.MEDIUM, dgaUnresolvedByHost,
    (host, domains) => `Host ${host} queried ${domains.length} domains whose names match structural patterns; none resolved, so no connection to them was observed in this capture. Names: ${domains.slice(0, 10).join(', ')}${domains.length > 10 ? `, +${domains.length - 10} more` : ''}.`);
  emitDgaFindings('dga-like-domain', 'DGA-like domain', Severity.MEDIUM, dgaResolvedUncontactedByHost,
    (host, domains) => `Host ${host} queried ${domains.length} domains whose names match structural patterns; these names resolved, but no connection to the returned addresses was observed in this capture. Names: ${domains.slice(0, 10).join(', ')}${domains.length > 10 ? `, +${domains.length - 10} more` : ''}.`,
    true);

  // Word-list DGA: structurally ordinary names become meaningful only in
  // aggregate, when one host resolves and contacts several of them.
  const wordlistResolvedByHost = new Map();
  for (const [domain, entry] of dgaCandidates) {
    if (dgaDomains.has(domain) || isAllowlisted(domain, config) || isBaselineRelated(domain, config)
      || hasServiceLabel(domain)) continue;
    if (!wordlistDgaParts(registrableLabel(domain))) continue;
    const hosts = new Set([
      ...entry.observations.map(observation => observation.clientIp ?? observation.internalHost),
      ...entry.mappings.flatMap(mapping => mapping.internalHosts ?? [])
    ].filter(Boolean));
    if (!hosts.size) hosts.add('unknown');
    for (const host of hosts) {
      if (!entry.mappings.some(mapping => contactedHostIp.has(`${host}|${mapping.ipAddress}`))) continue;
      if (!wordlistResolvedByHost.has(host)) {
        wordlistResolvedByHost.set(host, { domains: [], observations: [], mappings: [] });
      }
      const group = wordlistResolvedByHost.get(host);
      group.domains.push(domain);
      group.observations.push(...entry.observations);
      group.mappings.push(...entry.mappings);
    }
  }
  for (const [host, group] of [...wordlistResolvedByHost.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    if (group.domains.length < 5) continue;
    const domains = [...new Set(group.domains)].sort();
    const timestamps = [
      ...group.observations.flatMap(observation => [observation.responseTimestamp, observation.queryTimestamp]),
      ...group.mappings.map(mapping => mapping.firstSeen)
    ].filter(value => Number.isFinite(value));
    const contactedFlows = flows.filter(flow =>
      (host === 'unknown' || (flow.internalHost ?? flow.srcIp) === host)
      && group.mappings.some(mapping => mapping.ipAddress === flow.dstIp));
    findings.push(make('dga-like-domain-resolved-contacted', 'word-list DGA domain resolved and contacted', Severity.HIGH, {
      key: `${host}|wordlist`,
      domains: domains.map(domainObject),
      hosts: host === 'unknown' ? [] : [host],
      ips: [...new Set(group.mappings.map(mapping => mapping.ipAddress).filter(Boolean))].sort(),
      evidenceRefs: refs(group.observations.map(dnsEvidence),
        group.mappings.map(mapping => mapping.evidenceRefs),
        contactedFlows.map(flowEvidence)),
      timestamp: timestamps.length ? minOf(timestamps) : 0,
      domainCount: domains.length,
      domainsPreview: domains.slice(0, 10),
      occurrences: domains.length,
      description: `Host ${host} resolved and contacted ${domains.length} readable word-combination domains: ${domains.slice(0, 10).join(', ')}${domains.length > 10 ? `, +${domains.length - 10} more` : ''}.`,
      significance: 'Word-list domains can evade entropy-based DGA detection; volume plus resolved-and-contacted evidence makes them worth review.',
      nextSteps: 'Compare these names against threat intelligence and host process telemetry before drawing a conclusion.'
    }));
  }

  /* R18.4: DNS tunneling / exfiltration indicators. */
  const tunnelGroups = new Map();
  for (const observation of dns) {
    const name = canonicalDomain(observation.queryName);
    if (!name || isBenignTunnelName(name)) continue;
    const base = baseDomain(name);
    if (!base || isAllowlisted(base, config)) continue;
    if (!tunnelGroups.has(base)) tunnelGroups.set(base, []);
    tunnelGroups.get(base).push(observation);
  }
  const tunnelBases = [...tunnelGroups.keys()].sort();
  const tunnelFindingBases = new Set();
  for (const base of tunnelBases) {
    const records = [...tunnelGroups.get(base)]
      .sort((a, b) => (a.responseTimestamp ?? a.queryTimestamp ?? 0) - (b.responseTimestamp ?? b.queryTimestamp ?? 0) || String(a.id).localeCompare(String(b.id)));
    if (records.length < config.tunnelMinimumQueries) continue;
    const timestamps = records.map(record => record.responseTimestamp ?? record.queryTimestamp ?? 0);
    const subdomains = records.map(record => subdomainOf(record.queryName, base));
    const longNames = records.map(record => canonicalDomain(record.queryName).length > config.tunnelNameLength);
    const encodedQueries = records.map(record => {
      const type = Number(record.queryType ?? record.questions?.[0]?.qtype);
      return type === 16 || type === 10;
    });
    // Without a long name or a TXT/NULL query, only the distinct-subdomain
    // signal can fire, which is never enough on its own.
    if (!longNames.some(Boolean) && !encodedQueries.some(Boolean)) continue;

    // Sliding window over sorted timestamps: each record is added and removed
    // once, avoiding a quadratic rescan of every candidate window.
    const subdomainCounts = new Map();
    let longCount = 0, encodedCount = 0, end = 0;
    const add = index => {
      if (longNames[index]) longCount++;
      if (encodedQueries[index]) encodedCount++;
      const subdomain = subdomains[index];
      if (subdomain) subdomainCounts.set(subdomain, (subdomainCounts.get(subdomain) ?? 0) + 1);
    };
    const remove = index => {
      if (longNames[index]) longCount--;
      if (encodedQueries[index]) encodedCount--;
      const subdomain = subdomains[index];
      if (!subdomain) return;
      const remaining = (subdomainCounts.get(subdomain) ?? 0) - 1;
      if (remaining > 0) subdomainCounts.set(subdomain, remaining);
      else subdomainCounts.delete(subdomain);
    };
    for (let start = 0; start < records.length; start++) {
      while (end < records.length && timestamps[end] - timestamps[start] <= config.tunnelWindowUs) {
        add(end);
        end++;
      }
      const inWindowSize = end - start;
      const hasLongName = longCount > 0;
      const hasEncodedRecordQuery = encodedCount > 0;
      const signals = [
        hasLongName,
        subdomainCounts.size > config.tunnelDistinctSubdomains,
        hasEncodedRecordQuery
      ].filter(Boolean).length;
      if (inWindowSize >= config.tunnelMinimumQueries && signals >= 2) {
        tunnelFindingBases.add(base);
        const inWindow = records.slice(start, end);
        const first = inWindow[0];
        findings.push(make('dns-tunneling-indicator', 'DNS tunneling indicator', Severity.HIGH, {
          key: base,
          domains: [domainObject(base)],
          hosts: [first.clientIp].filter(Boolean),
          evidenceRefs: refs(inWindow.map(dnsEvidence)),
          timestamp: timestamps[start],
          description: `DNS activity for ${base} matched ${signals} tunneling indicators across ${inWindow.length} queries (long names: ${hasLongName}, distinct subdomains: ${subdomainCounts.size}, TXT/NULL: ${hasEncodedRecordQuery}).`,
          significance: 'Encoded or high-volume subdomain queries can indicate DNS-based data exfiltration or tunneling.',
          nextSteps: 'Inspect the queried subdomain strings, query volume over time, and the associated endpoint process telemetry.'
        }));
        break;
      }
      remove(start);
    }
  }

  /* R18.5: rare / first-seen domains.
   * Do not repeat names that already have a stronger DGA or tunnel finding;
   * carry DNS evidence and timestamps so the remaining Info findings are
   * inspectable instead of "no packet-level evidence". */
  const occurrence = new Map();
  for (const observation of dns) {
    // NXDOMAIN/unanswered names are not established domains. Typo and WPAD
    // NXDOMAIN traffic is routine and must not become first-seen findings.
    if (observation.responseCode === 'NXDOMAIN' || observation.flags?.unanswered) continue;
    const name = canonicalDomain(observation.queryName);
    if (name && !hasServiceLabel(name) && !isInfrastructureName(name)) {
      occurrence.set(name, (occurrence.get(name) ?? 0) + 1);
    }
  }
  for (const mapping of mappings) {
    const name = canonicalDomain(mapping.domain);
    // PTR rdata names are reverse-DNS metadata, not first-seen web domains.
    if (!name || hasServiceLabel(name) || isInfrastructureName(name)
      || mapping.evidenceSourceType === 'PTR') continue;
    if (!occurrence.has(name)) occurrence.set(name, 0);
    // Direct evidence without a DNS observation counts once per mapping tuple.
    if (!dnsByName.has(name)) occurrence.set(name, occurrence.get(name) + 1);
  }
  const coveredByTunnelFinding = domain => [...tunnelFindingBases]
    .some(base => domain === base || domain.endsWith(`.${base}`));
  const mappingsByName = new Map();
  for (const mapping of mappings) {
    const name = canonicalDomain(mapping.domain);
    if (!name) continue;
    if (!mappingsByName.has(name)) mappingsByName.set(name, []);
    mappingsByName.get(name).push(mapping);
  }
  const baseline = config.baseline instanceof Set ? config.baseline : null;
  const baselineName = config.baselineName ?? 'baseline';
  // A base queried by several internal hosts is shared infrastructure
  // (normal third-party assets, CDNs), not a host-specific first-seen lead.
  // Keeping one Info finding per user for such a base buries the real ones.
  const RARE_COMMON_HOST_THRESHOLD = config.rareCommonHostThreshold ?? 4;
  const hostsByBase = new Map();
  const hostsForDomain = domain => {
    const hosts = new Set();
    for (const observation of dnsByName.get(domain) ?? []) {
      if (observation.clientIp) hosts.add(observation.clientIp);
    }
    for (const mapping of mappingsByName.get(domain) ?? []) {
      for (const host of mapping.internalHosts ?? []) hosts.add(host);
    }
    return hosts;
  };
  for (const domain of occurrence.keys()) {
    const base = baseDomain(domain);
    const hosts = hostsByBase.get(base) ?? new Set();
    for (const host of hostsForDomain(domain)) hosts.add(host);
    hostsByBase.set(base, hosts);
  }
  const blocklistEntries = (config.blocklist ?? [])
    .map(value => String(value).trim().toLowerCase()).filter(Boolean);
  const isBlockedDomain = domain => {
    const name = canonicalDomain(domain);
    return blocklistEntries.some(entry => {
      if (entry.startsWith('*.')) {
        const base = canonicalDomain(entry.slice(2));
        return Boolean(base) && (name === base || name.endsWith(`.${base}`));
      }
      return canonicalDomain(entry) === name;
    });
  };
  // Rare findings are emitted after every specific rule so a domain that is
  // already attributed by a stronger finding is not repeated as generic Info.
  // The occurrence/baseline/host data above is still required by that pass.

  /* R18.6: TLS SNI versus DNS-resolved IP mismatch. */
  for (const observation of tls) {
    if (observation.sni?.kind !== 'Present') continue;
    const name = canonicalDomain(observation.sni.name);
    if (!name) continue;
    const candidates = dnsByName.get(name) ?? [];
    if (!candidates.length) continue;
    const relevant = candidates.filter(candidate => observation.srcIp == null || candidate.clientIp == null || candidate.clientIp === observation.srcIp);
    if (!relevant.length) continue;
    const answered = relevant.flatMap(candidate => addressesOf(candidate).map(rr => ({ ip: rr.rdata, observation: candidate, ttl: rr.ttl })));
    if (!answered.length) continue;
    const matchesAddress = answered.some(entry => entry.ip === observation.dstIp);
    if (matchesAddress) continue;
    findings.push(make('sni-dns-ip-mismatch', 'SNI vs DNS-resolved IP mismatch', Severity.MEDIUM, {
      key: observation.id ?? `${name}:${observation.dstIp}`,
      domains: [domainObject(name)],
      ips: [observation.dstIp],
      hosts: [observation.srcIp].filter(Boolean),
      evidenceRefs: uniqueEvidence([observation.evidence, relevant.map(dnsEvidence)]),
      timestamp: observation.captureTimestamp ?? 0,
      description: `TLS SNI ${name} was used to connect to ${observation.dstIp}, but captured DNS answers for ${name} resolved to ${[...new Set(answered.map(x => x.ip))].join(', ')}.`,
      significance: 'A mismatch can indicate CDN routing, a stale cache, DNS manipulation, or domain fronting.',
      nextSteps: 'Verify the certificate and DNS history for the SNI and destination address before drawing a conclusion.'
    }));
  }

  /* R18.7: TLS SNI versus HTTP Host mismatch on the same connection. */
  for (const tlsObservation of tls) {
    if (tlsObservation.sni?.kind !== 'Present') continue;
    const sni = canonicalDomain(tlsObservation.sni.name);
    if (!sni) continue;
    const key = `${tlsObservation.srcIp}|${tlsObservation.srcPort}|${tlsObservation.dstIp}|${tlsObservation.dstPort}|${tlsObservation.connectionInstance ?? 0}`;
    for (const httpObservation of httpByFlow.get(key) ?? []) {
      const host = canonicalHost(httpObservation.hostValue);
      if (!host || host === sni) continue;
      findings.push(make('sni-http-host-mismatch', 'SNI vs HTTP Host mismatch', Severity.MEDIUM, {
        key: tlsObservation.id ?? `${key}:${host}`,
        domains: [domainObject(sni), domainObject(host)],
        ips: [tlsObservation.dstIp],
        hosts: [tlsObservation.srcIp].filter(Boolean),
        evidenceRefs: uniqueEvidence([tlsObservation.evidence, httpObservation.evidence]),
        timestamp: tlsObservation.captureTimestamp ?? httpObservation.captureTimestamp ?? 0,
        description: `TLS SNI ${sni} differs from the HTTP Host/:authority ${host} on the same connection instance.`,
        significance: 'Differing names on one connection can indicate domain fronting, a reverse proxy, or misconfiguration.',
        nextSteps: 'Inspect certificate names, HTTP routing, and whether the endpoint is a known shared proxy or CDN.'
      }));
      break;
    }
  }

  /* R18.8: Punycode / IDN and edit-distance lookalike domains. */
  const punycodeSeen = new Set();
  const lookalikeDomains = new Set([
    ...dnsByName.keys(),
    ...mappings.map(mapping => canonicalDomain(mapping.domain)).filter(Boolean)
  ]);
  for (const domain of [...lookalikeDomains].sort()) {
    if (!domain || punycodeSeen.has(domain) || isAllowlisted(domain, config)) continue;
    const isPunycode = punycodeLookalike(domain, config);
    const distanceMatch = isPunycode ? null : editDistanceLookalike(domain, config);
    const embeddedMatch = isPunycode || distanceMatch ? null : embeddedTargetLookalike(domain, config);
    if (!isPunycode && !distanceMatch && !embeddedMatch) continue;
    punycodeSeen.add(domain);
    const observations = dnsByName.get(domain) ?? [];
    const domainMappings = mappings.filter(mapping => canonicalDomain(mapping.domain) === domain);
    const tlsForDomain = tls.filter(observation =>
      observation.sni?.kind === 'Present' && canonicalDomain(observation.sni.name) === domain);
    const timestamps = [
      ...observations.flatMap(observation => [observation.responseTimestamp, observation.queryTimestamp]),
      ...domainMappings.map(mapping => mapping.firstSeen),
      ...tlsForDomain.map(observation => observation.captureTimestamp)
    ].filter(value => Number.isFinite(value));
    findings.push(make('punycode-idn-lookalike', 'Punycode/IDN lookalike domain', Severity.HIGH, {
      key: domain,
      domains: [domainObject(domain)],
      hosts: [...new Set(observations.map(observation => observation.clientIp)
        .concat(domainMappings.flatMap(mapping => mapping.internalHosts ?? []))
        .filter(Boolean))].sort(),
      ips: [...new Set(domainMappings.map(mapping => mapping.ipAddress).filter(Boolean))],
      evidenceRefs: refs(observations.map(dnsEvidence),
        domainMappings.map(mapping => mapping.evidenceRefs),
        tlsForDomain.map(observation => observation.evidence)),
      timestamp: timestamps.length ? minOf(timestamps) : 0,
      description: isPunycode
        ? `Domain ${domain} uses a Punycode/IDN label that visually resembles a well-known ASCII domain.`
        : embeddedMatch
          ? `Domain ${domain} embeds the configured target ${embeddedMatch.target} in a subdomain label.`
          : `Domain ${domain} is within edit distance ${distanceMatch.distance} of the configured target ${distanceMatch.target}.`,
      significance: 'Lookalike names can be used for impersonation, but benign lookalikes also exist.',
      nextSteps: 'Render the name for the analyst, compare it with the configured target, and inspect the DNS and TLS evidence before drawing a conclusion.'
    }));
  }

  /* R18.9: excessive NXDOMAIN rate per Internal_Host. */
  const nxdomainByHost = new Map();
  for (const observation of dns) {
    if (observation.responseCode !== 'NXDOMAIN' || !observation.clientIp) continue;
    if (observation.responseTimestamp == null) continue;
    if (!nxdomainByHost.has(observation.clientIp)) nxdomainByHost.set(observation.clientIp, []);
    nxdomainByHost.get(observation.clientIp).push(observation);
  }
  for (const host of [...nxdomainByHost.keys()].sort()) {
    const observations = nxdomainByHost.get(host)
      .sort((a, b) => a.responseTimestamp - b.responseTimestamp || String(a.id).localeCompare(String(b.id)));
    const times = observations.map(o => o.responseTimestamp);
    const window = config.nxdomainWindowUs;
    const threshold = config.nxdomainThreshold;
    let fired = false;
    for (let start = 0; start < times.length && !fired; start++) {
      const end = times[start] + window;
      const inWindow = observations.filter(o => o.responseTimestamp >= times[start] && o.responseTimestamp <= end);
      // The threshold is a rate within the window. Requiring the observed
      // burst to span the entire window suppressed valid short NXDOMAIN runs.
      if (inWindow.length < threshold) continue;
      fired = true;
      const affectedDomains = [...new Set(inWindow.map(o => canonicalDomain(o.queryName)).filter(Boolean))].sort();
      findings.push(make('excessive-nxdomain-rate', 'excessive NXDOMAIN rate', Severity.MEDIUM, {
        key: host,
        hosts: [host],
        domains: affectedDomains.map(domainObject),
        domainCount: affectedDomains.length,
        domainsPreview: affectedDomains.slice(0, 10),
        evidenceRefs: refs(inWindow.map(dnsEvidence)),
        timestamp: times[start],
        description: `${inWindow.length} NXDOMAIN responses from ${host} were observed within a ${Math.round(window / 1e6)} second window across ${affectedDomains.length} distinct domains.`,
        significance: 'A high NXDOMAIN rate can indicate DGA activity, misconfiguration, or domain discovery attempts.',
        nextSteps: 'Review the queried names, compare them with the baseline, and inspect the endpoint for malicious software.'
      }));
    }
  }

  /* Encrypted Client Hello and DoH-looking names are low-confidence stealth
   * indicators. They are grouped so repeated flows produce one finding. */
  const dohLikelyFlowIds = new Set(findings
    .filter(item => item.ruleId === 'doh-likely')
    .map(item => String(item.id).slice('doh-likely:'.length)));
  const stealthGroups = new Map();
  const addStealth = (ruleId, label, host, ip, port, name, observation) => {
    const key = `${ruleId}|${host}|${ip}|${port}|${name}`;
    if (!stealthGroups.has(key)) {
      stealthGroups.set(key, {
        ruleId, label, host, ip, port, name, observations: [], evidence: []
      });
    }
    const group = stealthGroups.get(key);
    group.observations.push(observation);
    group.evidence.push(...(observation.evidence ?? []));
  };
  for (const observation of tls) {
    const host = observation.srcIp ?? 'unknown';
    if (observation.sni?.kind === 'Encrypted') {
      addStealth('encrypted-client-hello-used', 'Encrypted Client Hello used',
        host, observation.dstIp ?? '', observation.dstPort ?? '',
        observation.sni.outerName ?? 'unknown outer name', observation);
    }
    const name = observation.sni?.kind === 'Present' ? observation.sni.name : null;
    if (name && /(?:^|[.-])(?:doh|dns)(?:[.-]|$)/iu.test(name)
      && !(observation.flowId != null && dohLikelyFlowIds.has(String(observation.flowId)))) {
      addStealth('possible-doh-sni', 'possible DoH (SNI contains doh/dns)',
        host, observation.dstIp ?? '', observation.dstPort ?? '', name, observation);
    }
  }
  for (const observation of http) {
    const name = canonicalHost(observation.hostValue);
    if (name && /(?:^|[.-])(?:doh|dns)(?:[.-]|$)/iu.test(name)) {
      addStealth('possible-doh-sni', 'possible DoH (SNI contains doh/dns)',
        observation.srcIp ?? 'unknown', observation.dstIp ?? '', observation.dstPort ?? '',
        name, observation);
    }
  }
  for (const group of stealthGroups.values()) {
    const times = group.observations
      .map(observation => observation.captureTimestamp)
      .filter(value => Number.isFinite(value)).sort((a, b) => a - b);
    const resolvedRule = ruleStatuses(config).some(rule => rule.id === group.ruleId && rule.status === 'evaluated');
    if (!resolvedRule) continue;
    findings.push(make(group.ruleId, group.label, Severity.INFO, {
      key: `${group.host}|${group.ip}|${group.port}|${group.name}`,
      hosts: group.host === 'unknown' ? [] : [group.host],
      ips: [group.ip].filter(Boolean),
      domains: group.ruleId === 'possible-doh-sni' ? [domainObject(group.name)] : [],
      evidenceRefs: refs(group.evidence),
      timestamp: times[0] ?? 0,
      occurrences: group.observations.length,
      times,
      description: group.ruleId === 'encrypted-client-hello-used'
        ? `Encrypted Client Hello was used in ${group.observations.length} connections from ${group.host} to ${group.ip}:${group.port} (outer name ${group.name}).`
        : `${group.observations.length} connections used the name ${group.name}, which looks like DNS-over-HTTPS (SNI/Host contains doh/dns).`,
      significance: group.ruleId === 'encrypted-client-hello-used'
        ? 'ECH hides the requested hostname from passive observers; mainstream browsers also use it.'
        : 'A DoH-looking name is an indicator for review, not proof that DNS-over-HTTPS was used.',
      nextSteps: group.ruleId === 'encrypted-client-hello-used'
        ? 'Confirm the outer name with local policy and inspect any available endpoint telemetry.'
        : 'Inspect the TLS SNI and the resolver configuration before concluding that DoH was used.'
    }));
  }

  const mappingsByIp = new Map();
  for (const mapping of mappings) {
    const ip = mapping.ipAddress;
    if (!ip) continue;
    if (!mappingsByIp.has(ip)) mappingsByIp.set(ip, []);
    mappingsByIp.get(ip).push(mapping);
  }

  /* A protocol-aware layer decides which chatty flows deserve an interactive-
   * session indicator. Known service ports (SMB, RPC, LDAP, RDP, NTP, mDNS,
   * DNS, HTTP, TLS, ...) are never described as "unusual" simply because they
   * are not in a short hard-coded list. Only TCP-like flows are considered:
   * UDP discovery/time traffic cannot be an interactive TCP session. */
  const TCP_LIKE_PROTOCOLS = new Set(['TCP', 'TLS', 'HTTP', 'DoT']);
  const KNOWN_SERVICE_PORTS = new Set([
    20, 21, 22, 23, 25, 53, 67, 68, 80, 88, 110, 123, 135, 137, 138, 139,
    143, 161, 162, 389, 443, 445, 465, 514, 587, 631, 636, 853, 873, 993,
    995, 1433, 1521, 2049, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 8080, 11211
  ]);
  // High ephemeral ports are commonly used as FTP/passive-data channels and
  // client source ports; they are not probed here.
  const EPHEMERAL_PORT_START = 49152;
  const SUSPICIOUS_PORT_CONTEXT = new Map([
    [4444, 'a port commonly used for remote shells'],
    [3333, 'a port commonly used by mining/Stratum tooling'],
    [6667, 'an IRC port sometimes used for botnet command channels'],
    [2222, 'an alternate SSH/service port that warrants review'],
    [8443, 'an alternate HTTPS/application port that warrants review']
  ]);
  const interactiveGroups = new Map();
  for (const flow of flows) {
    if (!flow.dstIp || flow.dstPort == null) continue;
    if (!TCP_LIKE_PROTOCOLS.has(flow.protocol)) continue;
    if (KNOWN_SERVICE_PORTS.has(flow.dstPort) || flow.dstPort >= EPHEMERAL_PORT_START) continue;
    if (!SUSPICIOUS_PORT_CONTEXT.has(flow.dstPort)) continue;
    const host = flow.internalHost ?? flow.srcIp;
    if (!host) continue;
    const key = `${host}|${flow.dstIp}|${flow.dstPort}`;
    if (!interactiveGroups.has(key)) {
      interactiveGroups.set(key, {
        host, ip: flow.dstIp, port: flow.dstPort,
        context: SUSPICIOUS_PORT_CONTEXT.get(flow.dstPort), flows: []
      });
    }
    interactiveGroups.get(key).flows.push(flow);
  }
  for (const key of [...interactiveGroups.keys()].sort()) {
    const group = interactiveGroups.get(key);
    const timestamps = group.flows.flatMap(flow => [flow.firstTimestamp, flow.lastTimestamp])
      .filter(value => Number.isFinite(value)).sort((a, b) => a - b);
    const packets = group.flows.reduce((sum, flow) => sum + (flow.packetCount ?? 0), 0);
    if (packets < 20) continue;
    const domain = mappingsByIp.get(group.ip)?.[0]?.domain?.canonical;
    findings.push(make('interactive-remote-session', 'interactive remote session on non-standard port', Severity.MEDIUM, {
      key,
      hosts: [group.host],
      ips: [group.ip],
      domains: domain ? [domainObject(domain)] : [],
      evidenceRefs: refs(group.flows.map(flowEvidence)),
      timestamp: timestamps[0] ?? 0,
      occurrences: group.flows.length,
      description: `Chatty TCP-like sessions from ${group.host} to ${group.ip}:${group.port} carried ${packets} packets over ${group.flows.length} connection(s) on ${group.context}.`,
      significance: 'Long-lived chatty sessions on such ports can indicate remote control or covert tooling, though legitimate applications also use them.',
      nextSteps: 'Confirm the application and user on the endpoint, and correlate with process and authentication telemetry.'
    }));
  }

  /* Known service ports are not inherently benign. Internal fan-out on
   * remote-administration ports is reported separately from the interactive
   * session rule, which only inspects unusual ports. */
  const LATERAL_PORTS = new Map([
    [445, 'SMB'], [3389, 'RDP'], [135, 'RPC'], [389, 'LDAP']
  ]);
  const lateralGroups = new Map();
  for (const flow of flows) {
    const label = LATERAL_PORTS.get(flow.dstPort);
    if (!label || !flow.dstIp) continue;
    const host = flow.internalHost ?? flow.srcIp;
    if (!host || !isInternalHost(host, config) || !isInternalHost(flow.dstIp, config)) continue;
    if ((flow.packetCount ?? 0) < 10) continue; // skip one-packet scan probes
    const key = `${host}|${flow.dstPort}`;
    if (!lateralGroups.has(key)) {
      lateralGroups.set(key, { host, port: flow.dstPort, label, flows: [], destinations: new Set() });
    }
    const group = lateralGroups.get(key);
    group.flows.push(flow);
    group.destinations.add(flow.dstIp);
  }
  for (const key of [...lateralGroups.keys()].sort()) {
    const group = lateralGroups.get(key);
    if (group.destinations.size < 5) continue;
    const timestamps = group.flows.map(flow => flow.timestamp).filter(value => Number.isFinite(value));
    findings.push(make('lateral-movement-indicator', 'lateral movement indicator', Severity.MEDIUM, {
      key,
      hosts: [group.host],
      ips: [...group.destinations].sort(),
      evidenceRefs: refs(group.flows.map(flowEvidence)),
      timestamp: timestamps.length ? minOf(timestamps) : 0,
      occurrences: group.flows.length,
      description: `Internal host ${group.host} opened ${group.flows.length} ${group.label} sessions to ${group.destinations.size} distinct internal hosts on port ${group.port}; review for lateral movement.`,
      significance: 'Administrative protocols used across many internal hosts can indicate legitimate management or lateral movement.',
      nextSteps: 'Compare the destination hosts with the analyst’s management inventory and review authentication telemetry.'
    }));
  }

  /* R18.10: beaconing indicator. */
  // Group by the full destination context, not only the address: two sessions
  // to the same host on different ports or with different names are distinct.
  const flowContext = new Map();
  for (const observation of [...tls, ...http]) {
    const key = `${observation.srcIp}|${observation.srcPort}|${observation.dstIp}|${observation.dstPort}|${observation.connectionInstance ?? 0}`;
    const name = observation.sni?.kind === 'Present'
      ? canonicalDomain(observation.sni.name)
      : canonicalHost(observation.hostValue);
    if (name) flowContext.set(key, name);
  }
  const beaconGroups = new Map();
  for (const flow of flows) {
    if (!flow.dstIp || flow.timestamp == null) continue;
    const host = flow.internalHost ?? flow.srcIp;
    if (!host) continue;
    const flowKey = `${flow.srcIp}|${flow.srcPort}|${flow.dstIp}|${flow.dstPort}|${flow.connectionInstance ?? 0}`;
    const mappedDomain = mappingsByIp.get(flow.dstIp)?.[0]?.domain?.canonical ?? '';
    const name = flowContext.get(flowKey) ?? mappedDomain;
    const key = `${host}|${flow.dstIp}|${flow.dstPort}|${name}`;
    if (!beaconGroups.has(key)) {
      beaconGroups.set(key, {
        host, dstIp: flow.dstIp, dstPort: flow.dstPort, name, flows: []
      });
    }
    beaconGroups.get(key).flows.push(flow);
  }
  for (const key of [...beaconGroups.keys()].sort()) {
    const group = beaconGroups.get(key);
    const times = [...new Set(group.flows.map(f => f.timestamp).filter(value => Number.isFinite(value)))].sort((a, b) => a - b);
    const gaps = times.slice(1).map((time, index) => time - times[index]).filter(gap => gap > 0);
    const sortedGaps = [...gaps].sort((a, b) => a - b);
    const middle = sortedGaps.length ? Math.floor(sortedGaps.length / 2) : -1;
    const medianInterval = sortedGaps.length
      ? (sortedGaps.length % 2 ? sortedGaps[middle]
        : (sortedGaps[middle - 1] + sortedGaps[middle]) / 2)
      : 0;
    const tolerance = medianInterval * (config.beaconTolerance ?? 0.1);
    const regularity = gaps.length
      ? gaps.filter(gap => Math.abs(gap - medianInterval) <= tolerance).length / gaps.length
      : 0;
    if (times.length < config.beaconMinimum || gaps.length < 2) continue;
    const span = times.at(-1) - times[0];
    if (span < config.beaconSpanUs || medianInterval <= 0) continue;
    if (regularity < (config.beaconRegularity ?? 0.8)) continue;
    // Known maintenance endpoints and configured DNS resolvers are expected
    // periodic services; their regularity is not a beacon indicator.
    if (group.name && (isAllowlisted(group.name, config) || isBaselineRelated(group.name, config))) continue;
    if ((config.knownDohResolvers ?? []).map(String).includes(group.dstIp)) continue;
    const mean = gaps.reduce((sum, gap) => sum + gap, 0) / gaps.length;
    const variance = gaps.reduce((sum, gap) => sum + (gap - mean) ** 2, 0) / gaps.length;
    const cv = Math.sqrt(variance) / mean;
    // CV is retained as a guard against a few long outliers that the robust
    // median/share test would otherwise tolerate.
    if (!(cv <= (config.beaconCv ?? 0.3))) continue;
    const domainMappings = mappingsByIp.get(group.dstIp) ?? [];
    const domain = group.name ? domainObject(group.name) : domainMappings.length ? domainObject(domainMappings[0].domain) : null;
    findings.push(make('beaconing-indicator', 'beaconing indicator', Severity.MEDIUM, {
      key: `${group.host}:${group.name || group.dstIp}${group.dstPort == null ? '' : `:${group.dstPort}`}`,
      domains: domain ? [domain] : [],
      ips: [group.dstIp],
      hosts: [group.host],
      evidenceRefs: refs(group.flows.map(flowEvidence)),
      timestamp: times[0],
      occurrences: times.length,
      times,
      medianIntervalUs: medianInterval,
      regularity,
      cv,
      description: `${times.length} connections from ${group.host} to ${group.dstIp}:${group.dstPort}${group.name ? ` (${group.name})` : ''} had regular intervals (median ${(medianInterval / 1e6).toFixed(1)} s, ${(regularity * 100).toFixed(0)}% of gaps within tolerance, coefficient of variation ${cv.toFixed(3)}) over ${(span / 1e6).toFixed(1)} seconds.`,
      significance: 'Regular periodic callbacks can indicate automated beaconing, though benign software also polls on schedules.',
      nextSteps: 'Compare the interval with known software update/polling schedules and inspect the endpoint process and payload.'
    }));
  }

  /* Cross-context beaconing: a host can hop ports or resolved addresses while
   * keeping the same destination domain. Per (host, IP, port) grouping splits
   * that campaign into several short series; this rule keeps the domain as the
   * stable identity. Both findings can coexist because they describe different
   * evidence: the exact channel and the campaign-level pattern. */
  const domainBeaconGroups = new Map();
  for (const flow of flows) {
    if (!flow.dstIp || flow.timestamp == null) continue;
    const host = flow.internalHost ?? flow.srcIp;
    if (!host) continue;
    const flowKey = `${flow.srcIp}|${flow.srcPort}|${flow.dstIp}|${flow.dstPort}|${flow.connectionInstance ?? 0}`;
    const name = flowContext.get(flowKey) ?? mappingsByIp.get(flow.dstIp)?.[0]?.domain?.canonical ?? '';
    if (!name || isIpLiteral(name)) continue;
    const key = `${host}|${name}`;
    if (!domainBeaconGroups.has(key)) {
      domainBeaconGroups.set(key, { host, name, flows: [], ports: new Set(), ips: new Set() });
    }
    const group = domainBeaconGroups.get(key);
    group.flows.push(flow);
    group.ports.add(flow.dstPort);
    group.ips.add(flow.dstIp);
  }
  for (const key of [...domainBeaconGroups.keys()].sort()) {
    const group = domainBeaconGroups.get(key);
    if (group.ports.size < 2 && group.ips.size < 2) continue;
    if (isAllowlisted(group.name, config) || isBaselineRelated(group.name, config)) continue;
    if ((config.knownDohResolvers ?? []).map(String).includes(group.dstIp)) continue;
    const times = [...new Set(group.flows.map(flow => flow.timestamp).filter(Number.isFinite))].sort((a, b) => a - b);
    const gaps = times.slice(1).map((time, index) => time - times[index]).filter(gap => gap > 0);
    if (times.length < config.beaconMinimum || gaps.length < 2) continue;
    const span = times.at(-1) - times[0];
    if (span < config.beaconSpanUs) continue;
    const sortedGaps = [...gaps].sort((a, b) => a - b);
    const middle = Math.floor(sortedGaps.length / 2);
    const median = sortedGaps.length % 2 ? sortedGaps[middle]
      : (sortedGaps[middle - 1] + sortedGaps[middle]) / 2;
    if (median <= 0) continue;
    const tolerance = median * (config.beaconTolerance ?? 0.1);
    const regularity = gaps.filter(gap => Math.abs(gap - median) <= tolerance).length / gaps.length;
    if (regularity < (config.beaconRegularity ?? 0.8)) continue;
    const mean = gaps.reduce((sum, gap) => sum + gap, 0) / gaps.length;
    const cv = Math.sqrt(gaps.reduce((sum, gap) => sum + (gap - mean) ** 2, 0) / gaps.length) / mean;
    if (cv > (config.beaconCv ?? 0.3)) continue;
    findings.push(make('beacon-domain', 'domain-level beaconing', Severity.MEDIUM, {
      key,
      domains: [domainObject(group.name)],
      ips: [...group.ips].sort(),
      hosts: [group.host],
      evidenceRefs: refs(group.flows.map(flowEvidence)),
      timestamp: times[0],
      occurrences: times.length,
      times,
      medianIntervalUs: median,
      regularity,
      cv,
      description: `${times.length} connections from ${group.host} to ${group.name} across ${group.ports.size} port(s) and ${group.ips.size} address(es) had regular intervals (median ${(median / 1e6).toFixed(1)} s, ${(regularity * 100).toFixed(0)}% within tolerance) over ${(span / 1e6).toFixed(1)} seconds.`,
      significance: 'A stable destination name with regular contact across changing ports or addresses can indicate beaconing even when each individual channel looks harmless.',
      nextSteps: 'Compare the domain against known services and baseline data, then inspect the endpoint and the cited packet evidence.'
    }));
  }

  /* Additional high-value rules for web attacks, scanning, covert channels,
   * and exfiltration. Each rule is evidence-backed and grouped to avoid a
   * finding per packet. */
  const groupBy = (items, keyOf) => {
    const result = new Map();
    for (const item of items) {
      const key = keyOf(item);
      if (key == null) continue;
      if (!result.has(key)) result.set(key, []);
      result.get(key).push(item);
    }
    return result;
  };

  // Repeated POSTs to a login/admin path from one source. HTTP status lines
  // from the reverse stream refine the finding when they are available.
  const failedLogins = httpResponses.filter(response =>
    response.statusCode === 401 || response.statusCode === 403);
  for (const [key, attempts] of groupBy(http, observation => {
    if (String(observation.method ?? '').toUpperCase() !== 'POST') return null;
    const path = String(observation.path ?? '').toLowerCase();
    return /(?:^|\/)(?:login|admin|signin)(?:\/|$)/u.test(path)
      ? `${observation.srcIp}|${observation.dstIp}|${observation.hostValue ?? ''}|${path}`
      : null;
  })) {
    if (attempts.length < 50) continue;
    const times = attempts.map(observation => observation.captureTimestamp).filter(Number.isFinite);
    const matchingFailures = failedLogins.filter(response =>
      response.dstIp === attempts[0].srcIp && response.srcIp === attempts[0].dstIp);
    findings.push(make('brute-force-login-indicator', 'brute-force login attempts', Severity.HIGH, {
      key,
      hosts: [attempts[0].srcIp].filter(Boolean),
      ips: [attempts[0].dstIp].filter(Boolean),
      domains: [hostDomainObject(attempts[0].hostValue)].filter(Boolean),
      evidenceRefs: refs(attempts.map(observation => observation.evidence),
        matchingFailures.map(response => response.evidence)),
      timestamp: times.length ? minOf(times) : 0,
      occurrences: attempts.length,
      times,
      failedStatuses: matchingFailures.length,
      description: `${attempts.length} POST requests to the login path ${attempts[0].path} from ${attempts[0].srcIp} to ${attempts[0].dstIp}:${attempts[0].dstPort}${matchingFailures.length ? `, with ${matchingFailures.length} 401/403 responses` : ''}.`,
      significance: 'Repeated login attempts can indicate credential guessing, though automated clients can also retry.',
      nextSteps: 'Inspect authentication logs and the source host before treating the attempts as confirmed abuse.'
    }));
  }

  // Distributed password spray: no single source reaches the per-source
  // threshold, but several sources target the same login endpoint. Group by
  // target only and require multiple distinct sources before reporting.
  const authAttempts = http.filter(observation => {
    if (observation.hasBasicAuthorization) return true;
    if (String(observation.method ?? '').toUpperCase() !== 'POST') return false;
    return /(?:^|\/)(?:login|admin|signin)(?:\/|$)/iu.test(String(observation.path ?? '').toLowerCase());
  });
  const distributedTargets = new Map();
  for (const observation of authAttempts) {
    if (!observation.dstIp) continue;
    const key = `${observation.dstIp}|${observation.dstPort ?? ''}|${canonicalHost(observation.hostValue) ?? ''}`;
    if (!distributedTargets.has(key)) distributedTargets.set(key, []);
    distributedTargets.get(key).push(observation);
  }
  for (const [key, attempts] of [...distributedTargets.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const sources = new Set(attempts.map(item => item.srcIp).filter(Boolean));
    if (sources.size < 2 || attempts.length < 100) continue;
    const existing = findings.some(item => item.ruleId === 'brute-force-login-indicator'
      && (item.affectedIps ?? []).includes(attempts[0].dstIp));
    if (existing) continue;
    const times = attempts.map(item => item.captureTimestamp).filter(Number.isFinite);
    const failures = failedLogins.filter(response =>
      response.srcIp === attempts[0].dstIp && response.dstIp !== attempts[0].dstIp
      && (response.statusCode === 401 || response.statusCode === 403));
    findings.push(make('brute-force-login-indicator', 'distributed brute-force login attempts', Severity.HIGH, {
      key: `distributed:${key}`,
      hosts: [...sources].sort(),
      ips: [attempts[0].dstIp].filter(Boolean),
      domains: [hostDomainObject(attempts[0].hostValue)].filter(Boolean),
      evidenceRefs: refs(attempts.map(item => item.evidence), failures.map(item => item.evidence)),
      timestamp: times.length ? minOf(times) : 0,
      occurrences: attempts.length,
      times,
      failedStatuses: failures.length,
      description: `${attempts.length} login attempts to ${canonicalHost(attempts[0].hostValue) ?? attempts[0].dstIp}:${attempts[0].dstPort ?? '?'} came from ${sources.size} distinct sources. Per-source counts stay below the single-source threshold; review the target as a whole.`,
      significance: 'Distributed credential guessing can evade per-source thresholds and still indicate a coordinated attack.',
      nextSteps: 'Correlate authentication logs for the target across all listed sources before treating the attempts as confirmed abuse.'
    }));
  }

  // Web attack probes visible in request paths.
  const WEB_ATTACK_PATTERNS = [
    ['path traversal', /(?:\.\.\/|%2e%2e[\\/])/iu],
    ['sensitive path', /\/(?:\.git\/|wp-admin(?:[/]|$)|admin(?:[/]|$))/iu],
    ['SQL injection', /(?:'|%27)\s*(?:or|and)\s+(?:'1'|[0-9]+)/iu],
    ['script injection', /(?:<script|%3cscript)/iu]
  ];
  const webProbes = new Map();
  for (const observation of http) {
    const path = String(observation.path ?? '');
    const reasons = WEB_ATTACK_PATTERNS.filter(([, pattern]) => pattern.test(path)).map(([name]) => name);
    if (!reasons.length) continue;
    const key = `${observation.srcIp}|${observation.dstIp}|${observation.hostValue ?? ''}`;
    if (!webProbes.has(key)) webProbes.set(key, { reasons: new Set(), observations: [], paths: new Set() });
    const group = webProbes.get(key);
    reasons.forEach(reason => group.reasons.add(reason));
    group.observations.push(observation);
    group.paths.add(path);
  }
  for (const [key, group] of webProbes) {
    // Repeated login POSTs are already reported by the brute-force rule.
    const loginOnly = group.reasons.size === 1 && group.reasons.has('sensitive path')
      && [...group.paths].every(path => /(?:^|\/)(?:login|signin)(?:\/|$)/iu.test(path));
    if (loginOnly) continue;
    if (group.reasons.size < 2 && group.observations.length < 5) continue;
    const times = group.observations.map(observation => observation.captureTimestamp).filter(Number.isFinite);
    findings.push(make('web-attack-probe-indicator', 'web attack probe indicator', Severity.MEDIUM, {
      key,
      hosts: group.observations[0].srcIp ? [group.observations[0].srcIp] : [],
      ips: [group.observations[0].dstIp].filter(Boolean),
      domains: [hostDomainObject(group.observations[0].hostValue)].filter(Boolean),
      evidenceRefs: refs(group.observations.map(observation => observation.evidence)),
      timestamp: times.length ? minOf(times) : 0,
      occurrences: group.observations.length,
      times,
      description: `${group.observations.length} request(s) from ${group.observations[0].srcIp} to ${group.observations[0].hostValue ?? group.observations[0].dstIp} matched ${[...group.reasons].join(', ')}.`,
      significance: 'Attack-style paths are indicators of probing; benign security scanners can produce the same requests.',
      nextSteps: 'Confirm whether the source is an authorized scanner and inspect the full request paths.'
    }));
  }

  // Network reconnaissance: many small internal-to-internal flows to distinct hosts/ports.
  const scanGroups = new Map();
  for (const flow of flows) {
    const host = flow.internalHost ?? flow.srcIp;
    if (!host || !flow.dstIp || !isInternalHost(flow.dstIp, config)) continue;
    if ((flow.packetCount ?? 0) > 4) continue;
    if (!scanGroups.has(host)) scanGroups.set(host, { host, ips: new Set(), ports: new Set(), flows: [] });
    const group = scanGroups.get(host);
    group.ips.add(flow.dstIp);
    if (flow.dstPort != null) group.ports.add(flow.dstPort);
    group.flows.push(flow);
  }
  for (const [host, group] of scanGroups) {
    if (group.ips.size < 50 || group.ports.size < 3) continue;
    const times = group.flows.map(flow => flow.timestamp).filter(Number.isFinite);
    findings.push(make('network-scan-indicator', 'network scan indicator', Severity.MEDIUM, {
      key: host,
      hosts: [host],
      ips: [...group.ips].sort(),
      evidenceRefs: refs(group.flows.map(flowEvidence)),
      timestamp: times.length ? minOf(times) : 0,
      occurrences: group.flows.length,
      times,
      description: `${host} sent ${group.flows.length} small flows to ${group.ips.size} internal hosts across ${group.ports.size} ports.`,
      significance: 'Broad small-flow fan-out is consistent with host discovery or port scanning.',
      nextSteps: 'Compare the destination list with authorized monitoring tools and inspect the source host.'
    }));
  }

  // LLMNR poisoning: more than one responder supplies an address for one name.
  const llmnrAnswers = new Map();
  for (const observation of dns) {
    if (observation.sourceType !== 'LLMNR') continue;
    const name = canonicalDomain(observation.queryName);
    if (!name) continue;
    if (!llmnrAnswers.has(name)) llmnrAnswers.set(name, new Map());
    const byIp = llmnrAnswers.get(name);
    for (const record of addressesOf(observation)) {
      if (!byIp.has(record.rdata)) byIp.set(record.rdata, []);
      byIp.get(record.rdata).push(observation);
    }
  }
  for (const [name, byIp] of llmnrAnswers) {
    if (byIp.size < 2) continue;
    const observations = [...byIp.values()].flat();
    const times = observations.map(observation => observation.responseTimestamp ?? observation.queryTimestamp).filter(Number.isFinite);
    findings.push(make('llmnr-poisoning-indicator', 'multiple LLMNR answers', Severity.MEDIUM, {
      key: name,
      domains: [domainObject(name)],
      ips: [...byIp.keys()].sort(),
      evidenceRefs: refs(observations.map(dnsEvidence)),
      timestamp: times.length ? minOf(times) : 0,
      occurrences: observations.length,
      description: `LLMNR name ${name} received answers for ${byIp.size} different addresses: ${[...byIp.keys()].join(', ')}.`,
      significance: 'Multiple answers for one LLMNR name can indicate name-resolution poisoning, but multiple legitimate responders can also occur.',
      nextSteps: 'Identify the responding hosts and confirm which one owns the name.'
    }));
  }

  // Fast-flux-style DNS: one name, many short-lived A/AAAA answers.
  const fluxGroups = new Map();
  for (const observation of dns) {
    const name = canonicalDomain(observation.queryName);
    const records = addressesOf(observation);
    if (!name || !records.length || isAllowlisted(name, config)) continue;
    if (!fluxGroups.has(name)) fluxGroups.set(name, { ips: new Set(), ttls: [], observations: [] });
    const group = fluxGroups.get(name);
    for (const record of records) {
      if (record.rdata) group.ips.add(record.rdata);
      if (Number.isFinite(record.ttl)) group.ttls.push(record.ttl);
    }
    group.observations.push(observation);
  }
  for (const [name, group] of fluxGroups) {
    const minimumTtl = group.ttls.length ? minOf(group.ttls) : Infinity;
    if (group.ips.size < 5 || minimumTtl > 60 || group.observations.length < 5) continue;
    const times = group.observations.map(observation => observation.responseTimestamp ?? observation.queryTimestamp).filter(Number.isFinite);
    findings.push(make('fast-flux-indicator', 'fast-flux DNS indicator', Severity.MEDIUM, {
      key: name,
      domains: [domainObject(name)],
      ips: [...group.ips].sort(),
      evidenceRefs: refs(group.observations.map(dnsEvidence)),
      timestamp: times.length ? minOf(times) : 0,
      occurrences: group.observations.length,
      description: `${name} resolved to ${group.ips.size} addresses with a minimum TTL of ${minimumTtl} s across ${group.observations.length} observations.`,
      significance: 'Rapidly rotating short-TTL addresses can indicate fast-flux infrastructure or legitimate load balancing.',
      nextSteps: 'Compare the address set with the service owner and check whether the rotations are expected.'
    }));
  }

  // Cleartext credentials visible in HTTP request metadata (values are never stored).
  const credentialGroups = new Map();
  for (const observation of http) {
    const basic = observation.hasBasicAuthorization === true;
    const loginPost = String(observation.method ?? '').toUpperCase() === 'POST'
      && /(?:^|\/)(?:login|signin)(?:\/|$)/iu.test(String(observation.path ?? ''));
    if (!basic && !loginPost) continue;
    const key = `${observation.srcIp}|${observation.dstIp}|${observation.hostValue ?? ''}`;
    if (!credentialGroups.has(key)) credentialGroups.set(key, []);
    credentialGroups.get(key).push(observation);
  }
  for (const [key, observations] of credentialGroups) {
    const times = observations.map(observation => observation.captureTimestamp).filter(Number.isFinite);
    findings.push(make('cleartext-credentials-indicator', 'cleartext credentials on HTTP', Severity.MEDIUM, {
      key,
      hosts: observations[0].srcIp ? [observations[0].srcIp] : [],
      ips: [observations[0].dstIp].filter(Boolean),
      domains: [hostDomainObject(observations[0].hostValue)].filter(Boolean),
      evidenceRefs: refs(observations.map(observation => observation.evidence)),
      timestamp: times.length ? minOf(times) : 0,
      occurrences: observations.length,
      description: `${observations.length} HTTP request(s) to ${observations[0].hostValue ?? observations[0].dstIp} carried Basic authorization or a login POST in cleartext. Credential values are not stored.`,
      significance: 'Cleartext authentication can expose credentials to passive observers on this segment.',
      nextSteps: 'Confirm the service supports TLS and rotate any credentials that may have been exposed.'
    }));
  }

  // Large outbound HTTP/TLS uploads to a domain that is not an expected site.
  const flowName = new Map();
  for (const observation of [...tls, ...http]) {
    const key = `${observation.srcIp}|${observation.srcPort}|${observation.dstIp}|${observation.dstPort}|${observation.connectionInstance ?? 0}`;
    const name = observation.sni?.kind === 'Present'
      ? canonicalDomain(observation.sni.name)
      : canonicalHost(observation.hostValue);
    if (name) flowName.set(key, name);
  }
  const uploadGroups = new Map();
  for (const flow of flows) {
    const host = flow.internalHost ?? flow.srcIp;
    if (!host || (flow.bytesSent ?? 0) < 1_048_576) continue;
    const key = `${flow.srcIp}|${flow.srcPort}|${flow.dstIp}|${flow.dstPort}|${flow.connectionInstance ?? 0}`;
    const domain = flowName.get(key) ?? mappingsByIp.get(flow.dstIp)?.[0]?.domain?.canonical;
    if (!domain || isAllowlisted(domain, config) || isBaselineRelated(domain, config)) continue;
    const groupKey = `${host}|${domain}`;
    if (!uploadGroups.has(groupKey)) uploadGroups.set(groupKey, { host, domain, flows: [], bytes: 0 });
    const group = uploadGroups.get(groupKey);
    group.flows.push(flow);
    group.bytes += flow.bytesSent;
  }
  for (const [key, group] of uploadGroups) {
    const times = group.flows.map(flow => flow.timestamp).filter(Number.isFinite);
    findings.push(make('large-upload-indicator', 'large outbound upload', Severity.MEDIUM, {
      key,
      hosts: [group.host],
      ips: [...new Set(group.flows.map(flow => flow.dstIp))].sort(),
      domains: [domainObject(group.domain)],
      evidenceRefs: refs(group.flows.map(flowEvidence)),
      timestamp: times.length ? minOf(times) : 0,
      occurrences: group.flows.length,
      description: `${group.host} sent ${(group.bytes / 1_048_576).toFixed(1)} MB over ${group.flows.length} flow(s) to ${group.domain}, which is not in the expected-site list.`,
      significance: 'Large uploads to unestablished domains can indicate data exfiltration, but legitimate large transfers also occur.',
      nextSteps: 'Confirm the transfer with the data owner and inspect the destination’s reputation.'
    }));
  }

  // ICMP tunnelling: many oversized echo requests to one external address.
  const icmpGroups = new Map();
  for (const row of packetRows) {
    if (row.transport !== 'ICMP' || !(row.length >= 512) || !row.dstIp) continue;
    const key = `${row.srcIp}|${row.dstIp}`;
    if (!icmpGroups.has(key)) icmpGroups.set(key, { src: row.srcIp, dst: row.dstIp, rows: [] });
    icmpGroups.get(key).rows.push(row);
  }
  for (const [key, group] of icmpGroups) {
    if (group.rows.length < 20) continue;
    const times = group.rows.map(row => row.timestamp).filter(Number.isFinite);
    findings.push(make('icmp-tunnel-indicator', 'ICMP tunnel indicator', Severity.MEDIUM, {
      key,
      ips: [group.dst],
      hosts: [group.src].filter(Boolean),
      evidenceRefs: refs(group.rows.map(row => row.evidence)),
      timestamp: times.length ? minOf(times) : 0,
      occurrences: group.rows.length,
      description: `${group.src} sent ${group.rows.length} oversized ICMP packet(s) to ${group.dst}, with lengths up to ${maxOf(group.rows.map(row => row.length))} bytes.`,
      significance: 'Large or high-volume ICMP payloads can be used as a covert channel, though diagnostic tools can also produce them.',
      nextSteps: 'Inspect the ICMP payload structure and confirm whether the destination is authorized for diagnostics.'
    }));
  }

  /* R18.11: blocklist / IOC match. Check observed names as well as mappings:
   * TXT/SNI/Host-only activity still produces an IOC hit. */
  const blocklist = (config.blocklist ?? []).map(value => String(value).toLowerCase()).filter(Boolean);
  if (blocklist.length) {
    const listed = new Set(blocklist);
    const candidates = [];
    for (const mapping of mappings) {
      candidates.push({
        domain: canonicalDomain(mapping.domain), ip: String(mapping.ipAddress ?? ''),
        source: 'mapping', refs: mapping.evidenceRefs ?? [], timestamp: mapping.firstSeen ?? 0
      });
    }
    for (const observation of dns) {
      const domain = canonicalDomain(observation.queryName);
      if (domain) candidates.push({
        domain, ip: String(observation.serverIp ?? ''), source: 'dns',
        refs: dnsEvidence(observation), timestamp: observation.responseTimestamp ?? observation.queryTimestamp ?? 0
      });
      for (const record of observation.answerRecords ?? []) {
        if (!['A', 'AAAA'].includes(record.rrType) || !record.rdata) continue;
        candidates.push({ domain: '', ip: String(record.rdata), source: 'dns', refs: dnsEvidence(observation), timestamp: observation.responseTimestamp ?? 0 });
      }
    }
    for (const observation of tls) {
      if (observation.sni?.kind !== 'Present') continue;
      candidates.push({
        domain: canonicalDomain(observation.sni.name), ip: String(observation.dstIp ?? ''),
        source: 'tls', refs: observation.evidence ?? [], timestamp: observation.captureTimestamp ?? 0
      });
    }
    for (const observation of http) {
      if (!observation.hostValue) continue;
      candidates.push({
        domain: canonicalHost(observation.hostValue), ip: String(observation.dstIp ?? ''),
        source: 'http', refs: observation.evidence ?? [], timestamp: observation.captureTimestamp ?? 0
      });
    }
    const mappingKeysByDomain = new Map();
    for (const candidate of candidates) {
      if (candidate.source === 'mapping' && candidate.domain && listed.has(candidate.domain)) {
        mappingKeysByDomain.set(candidate.domain, `${candidate.domain}|${candidate.ip}`);
      }
    }
    // An IP-only IOC still has domain context when exactly one observed name
    // maps to that address (DNS A/AAAA + SNI). Attach answer-only sightings to
    // that context instead of opening a second, nameless finding for the IP.
    const mappingKeysByIp = new Map();
    for (const candidate of candidates) {
      if (candidate.source !== 'mapping' || !candidate.domain || !candidate.ip) continue;
      const keys = mappingKeysByIp.get(candidate.ip) ?? new Set();
      keys.add(`${candidate.domain}|${candidate.ip}`);
      mappingKeysByIp.set(candidate.ip, keys);
    }
    const domainKeysByIp = new Map();
    for (const candidate of candidates) {
      if (candidate.source === 'mapping' && candidate.domain && listed.has(candidate.domain)) {
        domainKeysByIp.set(candidate.ip, `${candidate.domain}|${candidate.ip}`);
      }
    }
    const wildcardEntryFor = domain => {
      if (!domain) return null;
      for (const entry of listed) {
        if (!entry.startsWith('*.')) continue;
        const base = canonicalDomain(entry.slice(2));
        if (base && (domain === base || domain.endsWith(`.${base}`))) return entry;
      }
      return null;
    };
    const grouped = new Map();
    for (const candidate of candidates) {
      const ip = candidate.ip ? candidate.ip.toLowerCase() : '';
      const wildcard = wildcardEntryFor(candidate.domain);
      const exactDomain = candidate.domain && listed.has(candidate.domain);
      const exactIp = ip && listed.has(ip);
      if (!exactDomain && !wildcard && !exactIp) continue;
      // Preserve stable identifiers for mapping-based hits; group DNS/SNI/Host
      // wildcard hits by the matched pattern and base domain.
      const wildcardSubdomain = wildcard && candidate.domain
        && baseDomain(candidate.domain) !== candidate.domain;
      const soleMappingKey = mappingKeysByIp.get(ip)?.size === 1
        ? [...mappingKeysByIp.get(ip)][0]
        : null;
      // Wildcard IOCs describe a family of names. Group all observed
      // subdomains under the matched pattern regardless of the evidence
      // source, otherwise one IOC produces one Critical finding per label.
      const key = wildcardSubdomain
        ? `${wildcard}|${baseDomain(candidate.domain)}`
        : candidate.source === 'mapping'
          ? (candidate.domain ? `${candidate.domain}|${ip}` : `|${ip}`)
          : exactDomain
            ? (mappingKeysByDomain.get(candidate.domain) ?? `${candidate.domain}|`)
            : candidate.domain
              ? `${candidate.domain}|${ip}`
              : (domainKeysByIp.get(ip) ?? soleMappingKey ?? `|${ip}`);
      if (!grouped.has(key)) {
        grouped.set(key, {
          key, domains: new Set(), ips: new Set(), refs: [], timestamps: [], occurrences: 0,
          matched: wildcard || candidate.domain || ip
        });
      }
      const group = grouped.get(key);
      if (candidate.domain) group.domains.add(candidate.domain);
      if (candidate.ip) group.ips.add(candidate.ip);
      group.refs.push(...(candidate.refs ?? []));
      if (Number.isFinite(candidate.timestamp)) group.timestamps.push(candidate.timestamp);
      group.occurrences += 1;
    }
    for (const group of grouped.values()) {
      // A wildcard IOC legitimately covers many observed names. Keep every
      // matched name as evidence, but state how many distinct names the
      // occurrence count represents so the summary is not ambiguous.
      const distinctNames = group.domains.size;
      const occurrenceDetail = group.occurrences > 1
        ? ` (${group.occurrences} observations${distinctNames > 1 ? ` across ${distinctNames} distinct names` : ''})`
        : '';
      findings.push(make('blocklist-match', 'blocklist match', Severity.CRITICAL, {
        key: group.key,
        domains: [...group.domains].sort().map(domainObject),
        ips: [...group.ips].sort(),
        hosts: [],
        evidenceRefs: refs(group.refs),
        timestamp: group.timestamps.length ? minOf(group.timestamps) : 0,
        occurrences: group.occurrences,
        description: `Observed ${group.matched} matches the analyst-supplied blocklist/IOC list${occurrenceDetail}.`,
        significance: 'A blocklist/IOC hit is high-priority contextual intelligence, but it remains an indicator rather than proof of compromise.',
        nextSteps: 'Confirm the IOC provenance, inspect all related flows and endpoints, and preserve the packet evidence.'
      }));
    }
  }

  /* R18.5b: first-seen domains, after all specific rules.
   * A name already named by DGA, tunnel, blocklist, lookalike, DoH/DoT,
   * fast-flux, beaconing, upload, or mismatch findings is not repeated as a
   * generic Info lead. The remaining groups are genuinely unexplained names. */
  const specificallyAttributed = new Set();
  for (const item of findings) {
    if (item.ruleId === 'rare-first-seen-domain') continue;
    for (const itemDomain of item.affectedDomains ?? []) {
      const name = canonicalDomain(itemDomain);
      if (name) specificallyAttributed.add(name);
    }
  }
  const rareGroups = new Map();
  for (const domain of [...occurrence.keys()].sort()) {
    const count = occurrence.get(domain);
    const absentFromBaseline = baseline ? !baseline.has(domain) : count === 1;
    if (!absentFromBaseline) continue;
    if (dgaDomains.has(domain) || coveredByTunnelFinding(domain)) continue;
    // Do not duplicate a critical IOC or an already-attributed specific finding.
    if (isBlockedDomain(domain) || specificallyAttributed.has(domain)) continue;
    const base = baseDomain(domain);
    if ((hostsByBase.get(base)?.size ?? 0) >= RARE_COMMON_HOST_THRESHOLD) continue;
    const observations = dnsByName.get(domain) ?? [];
    const domainMappings = mappingsByName.get(domain) ?? [];
    const timestamps = [
      ...observations.flatMap(observation => [observation.responseTimestamp, observation.queryTimestamp]),
      ...domainMappings.map(mapping => mapping.firstSeen)
    ].filter(value => Number.isFinite(value));
    const hosts = hostsForDomain(domain);
    if (!hosts.size) hosts.add('unknown');
    for (const host of hosts) {
      const key = `${host}|${base}`;
      if (!rareGroups.has(key)) {
        rareGroups.set(key, { host, base, domains: [], observations: [], mappings: [], timestamps: [], ips: [] });
      }
      const group = rareGroups.get(key);
      group.domains.push(domain);
      group.observations.push(...observations);
      group.mappings.push(...domainMappings);
      group.timestamps.push(...timestamps);
      group.ips.push(...domainMappings.map(mapping => mapping.ipAddress).filter(Boolean));
    }
  }
  for (const key of [...rareGroups.keys()].sort()) {
    const group = rareGroups.get(key);
    const domains = [...new Set(group.domains)].sort();
    const preview = domains.slice(0, 10).join(', ');
    findings.push(make('rare-first-seen-domain', 'rare or first-seen domain', Severity.INFO, {
      key,
      domains: domains.map(domainObject),
      hosts: group.host === 'unknown' ? [] : [group.host],
      domainCount: domains.length,
      domainsPreview: domains.slice(0, 10),
      ips: [...new Set(group.ips)],
      evidenceRefs: refs(group.observations.map(dnsEvidence), group.mappings.map(mapping => mapping.evidenceRefs)),
      timestamp: group.timestamps.length ? minOf(group.timestamps) : 0,
      description: `${group.host} first saw ${domains.length} domain(s) under ${group.base} absent from loaded baseline (file: ${baselineName}): ${preview}${domains.length > 10 ? `, +${domains.length - 10} more` : ''}.`,
      significance: 'A first-seen or rare domain may warrant review, but many benign domains are new to a capture.',
      nextSteps: 'Check whether the domains are expected for this environment and inspect their resolves and connections.'
    }));
  }

  /* Repeated observations of the same rule/host/destination/domain are one
   * finding with an occurrence count and the individual times. */
  const GROUPED_RULES = new Set([
    'sni-dns-ip-mismatch', 'sni-http-host-mismatch', 'dot-likely',
    'doh-likely', 'no-preceding-dns'
  ]);
  const groupedFindings = [];
  const repeatedGroups = new Map();
  for (const findingItem of findings) {
    if (!GROUPED_RULES.has(findingItem.ruleId)) {
      groupedFindings.push(findingItem);
      continue;
    }
    const key = [
      findingItem.ruleId,
      (findingItem.affectedHosts ?? []).join(','),
      (findingItem.affectedIps ?? []).join(','),
      (findingItem.affectedDomains ?? []).map(domain => domain.canonical).join(',')
    ].join('|');
    if (!repeatedGroups.has(key)) repeatedGroups.set(key, []);
    repeatedGroups.get(key).push(findingItem);
  }
  for (const [key, items] of repeatedGroups) {
    if (items.length === 1) {
      groupedFindings.push(items[0]);
      continue;
    }
    const first = items[0];
    const times = items.map(item => item.timestamp).filter(value => Number.isFinite(value)).sort((a, b) => a - b);
    groupedFindings.push({
      ...first,
      id: `${first.ruleId}:group:${key.slice(first.ruleId.length + 1)}`,
      occurrences: items.length,
      times,
      evidenceRefs: evidenceList(items.flatMap(item => item.evidenceRefs)),
      timestamp: times[0] ?? first.timestamp,
      description: `${first.description} Observed ${items.length} times at ${times.map(time => `${(time / 1e6).toFixed(1)} s`).join(', ')}.`
    });
  }

  /* Beaconing alone is Medium. It becomes High only when the same host has
   * another Medium-or-higher indicator or a blocklist/IOC match. Informational
   * context such as a first-seen domain must not escalate it. */
  const listedValues = new Set(blocklist.map(value => String(value).toLowerCase()));
  const mediumRank = SEVERITY_ORDER.indexOf(Severity.MEDIUM);
  for (const findingItem of groupedFindings) {
    if (findingItem.ruleId !== 'beaconing-indicator') continue;
    const host = (findingItem.affectedHosts ?? [])[0];
    const anotherIndicator = groupedFindings.some(other =>
      other !== findingItem && other.ruleId !== 'beaconing-indicator'
      && SEVERITY_ORDER.indexOf(other.severity) >= mediumRank
      && (host && (other.affectedHosts ?? []).includes(host)));
    const blocklistHit = (findingItem.affectedIps ?? []).some(ip => listedValues.has(String(ip).toLowerCase()));
    findingItem.severity = anotherIndicator || blocklistHit ? Severity.HIGH : Severity.MEDIUM;
  }

  /* A baseline entry can lower the severity of a domain-reputation finding,
   * but it must never downgrade an attack against a known victim domain.
   * Victim names appear in brute-force, web-attack, and cleartext-credential
   * findings; those reflect behaviour, not domain reputation. */
  const DOMAIN_REPUTATION_RULES = new Set([
    'rare-first-seen-domain', 'dga-like-domain', 'dga-like-domain-resolved-contacted'
  ]);
  const baselineSet = config.baseline instanceof Set ? config.baseline : null;
  for (const findingItem of groupedFindings) {
    if (!DOMAIN_REPUTATION_RULES.has(findingItem.ruleId)) continue;
    const domains = findingItem.affectedDomains ?? [];
    if (!domains.length) continue;
    const expected = domains.every(domain =>
      isAllowlisted(domain, config) || (baselineSet && baselineSet.has(domain.canonical)));
    if (!expected) continue;
    const index = SEVERITY_ORDER.indexOf(findingItem.severity);
    if (index > 0) findingItem.severity = SEVERITY_ORDER[index - 1];
  }

  const suppressions = (config.suppressions ?? []).map(String).map(entry =>
    entry.split('|').map(value => value.trim().toLowerCase()));
  const suppressed = finding => suppressions.some(([rule, host, domain, ip]) => {
    const match = (expected, values) => !expected || expected === '*'
      || (values ?? []).some(value => String(value).toLowerCase() === expected);
    return match(rule, [finding.ruleId])
      && match(host, finding.affectedHosts)
      && match(domain, (finding.affectedDomains ?? []).map(item => item.canonical))
      && match(ip, finding.affectedIps);
  });

  const unique = new Map();
  for (const item of groupedFindings) {
    if (suppressed(item)) continue;
    if (!unique.has(item.id)) unique.set(item.id, item);
  }
  return [...unique.values()].sort((a, b) => a.id.localeCompare(b.id));
}

export {
  dgaIndicators, registrableLabel, englishDeviation, punycodeLookalike,
  editDistanceLookalike, embeddedTargetLookalike
};
