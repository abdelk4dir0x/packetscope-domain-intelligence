import { HostClassification, OverlapPolicy } from './models.js';
import { cidrContains, isIpLiteral } from './ip.js';
import { DEFAULT_MAX_CAPTURE_BYTES } from './limits.js';

/**
 * Private / special-use ranges are internal by default. A capture that only
 * contains RFC 1918 and unique-local addresses must not silently classify every
 * host as external just because no CIDR was configured.
 */
export const DEFAULT_INTERNAL_CIDR = Object.freeze([
  '10.0.0.0/8',
  '172.16.0.0/12',
  '192.168.0.0/16',
  'fc00::/7'
]);

/**
 * Well-known DoH resolver addresses. These are editable defaults: without any
 * resolver addresses, destination-IP based DoH detection cannot work at all.
 */
export const DEFAULT_DOH_RESOLVERS = Object.freeze([
  '1.1.1.1',
  '8.8.8.8',
  '9.9.9.9'
]);

export const defaults = Object.freeze({
  // Capture / parsing
  internalCIDR: DEFAULT_INTERNAL_CIDR,
  // Safety ceiling, not the 500 MB product budget: evidence retention makes
  // resident memory scale with capture size (roughly 13x measured).
  maxCaptureBytes: DEFAULT_MAX_CAPTURE_BYTES,
  streamTimeoutMs: 60_000,
  maxPacketAlloc: 1_048_576,
  maxConcurrentStreams: 4096,
  maxStreamBuffer: 1_048_576,
  maxFragmentBuffer: 1_048_576,
  maxDnsObservationsPerSession: 100_000,
  maxDomainRecordsPerSession: 100_000,
  maxParsingSteps: 100_000,
  maxStackDepth: 128,
  maxRecursionDepth: 128,
  overlapPolicy: OverlapPolicy.FIRST,
  captureStartedMidSession: false,
  keyLogFilePath: null,

  // Activity storyline (deterministic, evidence-linked, DNS-name destinations)
  storylineEnabled: true,
  storylineIdleGapMs: 300_000,
  storylineAggregateWindowMs: 30_000,
  storylineMaxEventsPerHost: 400,
  storylineMessageExcerpts: false,
  storylineMediaBytesThreshold: 1_048_576,

  // Phase B: metadata-only protocol extraction and file hashes
  maxFileHashBytes: 64 * 1024 * 1024,
  maxFileHashStreams: 512,
  fileHashBlocklist: [],

  // Hosts / network context
  knownDohResolvers: DEFAULT_DOH_RESOLVERS,
  knownDohEndpoints: [],
  allowlist: [],
  popularDomains: [],
  hashAddressDomains: [],
  baseline: null,
  baselineName: null,
  blocklist: [],
  suppressions: [],
  historicalDomains: null,

  // Detection thresholds
  dgaLength: 15,
  dgaNgramThreshold: 0.85,
  dgaConsonantVowelRatio: 3.5,
  dgaDistinctRatio: 0.7,
  dgaNumericRatio: 0.2,
  dgaMinimumIndicators: 3,
  dgaUnresolvedMinimumIndicators: 1,
  dgaUnresolvedMinimumLength: 10,
  tunnelNameLength: 50,
  tunnelDistinctSubdomains: 50,
  tunnelMinimumQueries: 10,
  tunnelWindowUs: 3_600_000_000,
  nxdomainThreshold: 20,
  nxdomainWindowUs: 300_000_000,
  beaconMinimum: 10,
  beaconCv: 0.3,
  // Robust regularity: the median interval and the share of gaps within
  // +/- beaconTolerance of it. CV remains reported for continuity with older
  // reports but no longer decides whether a beacon fires.
  beaconRegularity: 0.8,
  beaconTolerance: 0.1,
  // A 10-observation beacon at one-minute intervals spans nine minutes. The
  // old one-hour default suppressed short but still regular callback loops.
  beaconSpanUs: 300_000_000,
  rareThreshold: 2,
  lookalikeTargets: ['apple', 'google', 'microsoft', 'paypal', 'amazon', 'facebook', 'instagram', 'netflix', 'cloudflare', 'github', 'whatsapp', 'telegram', 'binance', 'coinbase', 'outlook', 'office', 'adobe', 'dropbox', 'example.com'],
  lookalikeMaxDistance: 1
});

/** Merge configuration without mutating the frozen defaults. Arrays/sets are copied. */
export function makeConfig(overrides = {}) {
  const config = { ...defaults, ...overrides };
  config.internalCIDR = [...(overrides.internalCIDR ?? defaults.internalCIDR)];
  config.knownDohResolvers = [...(overrides.knownDohResolvers ?? defaults.knownDohResolvers)];
  config.suppressions = [...(overrides.suppressions ?? defaults.suppressions)];
  config.fileHashBlocklist = [...(overrides.fileHashBlocklist ?? defaults.fileHashBlocklist)];
  if (config.baseline instanceof Set) config.baseline = new Set(config.baseline);
  else if (Array.isArray(config.baseline)) config.baseline = new Set(config.baseline.map(String));
  else if (config.baseline && typeof config.baseline === 'object') config.baseline = new Set(Object.keys(config.baseline));
  if (config.historicalDomains instanceof Set) config.historicalDomains = new Set(config.historicalDomains);
  else if (Array.isArray(config.historicalDomains)) config.historicalDomains = new Set(config.historicalDomains.map(String));
  return config;
}

/** Plain, serializable view of the analysis configuration for JSON exports. */
export function publicAnalysisConfig(config = {}) {
  const countOf = value => value instanceof Set ? value.size
    : Array.isArray(value) ? value.length
      : value == null ? 0 : 1;
  const thresholds = {};
  for (const [key, value] of Object.entries(defaults)) {
    if (typeof value === 'number') thresholds[key] = config[key] ?? value;
  }
  return {
    internalCIDR: [...(config.internalCIDR ?? defaults.internalCIDR)],
    thresholds,
    baseline: { name: config.baselineName ?? null, count: countOf(config.baseline) },
    historicalDomains: { count: countOf(config.historicalDomains) },
    blocklistCount: countOf(config.blocklist),
    fileHashBlocklistCount: countOf(config.fileHashBlocklist),
    allowlistCount: countOf(config.allowlist),
    knownDohResolvers: [...(config.knownDohResolvers ?? defaults.knownDohResolvers)],
    knownDohEndpoints: [...(config.knownDohEndpoints ?? defaults.knownDohEndpoints)],
    captureStartedMidSession: Boolean(config.captureStartedMidSession),
    keyLogAvailable: Boolean(config.keyLogFilePath),
    overlapPolicy: config.overlapPolicy ?? defaults.overlapPolicy,
    storyline: {
      enabled: config.storylineEnabled ?? defaults.storylineEnabled,
      messageExcerpts: config.storylineMessageExcerpts ?? defaults.storylineMessageExcerpts,
      idleGapMs: config.storylineIdleGapMs ?? defaults.storylineIdleGapMs
    }
  };
}

export function isValidCidr(cidr) {
  const [net, bitsText] = String(cidr ?? '').split('/');
  if (!isIpLiteral(net)) return false;
  const bits = Number(bitsText);
  if (!Number.isInteger(bits)) return false;
  return net.includes('.') ? bits >= 0 && bits <= 32 : bits >= 0 && bits <= 128;
}

export function isInternalHost(ip, config = defaults) {
  for (const cidr of config.internalCIDR ?? []) if (cidrContains(ip, cidr)) return true;
  return false;
}

export function classifyHost(ip, config = defaults) {
  if (!(config.internalCIDR?.length)) return HostClassification.UNKNOWN;
  return isInternalHost(ip, config) ? HostClassification.INTERNAL : HostClassification.EXTERNAL;
}

export function dashboardNotice(config = defaults) {
  return config.internalCIDR?.length
    ? null
    : 'Internal host classification is unknown: no internal CIDR is configured.';
}

/** Choose the internal endpoint of a flow for host attribution. */
export function internalEndpoint(srcIp, dstIp, config = defaults) {
  const s = classifyHost(srcIp, config), d = classifyHost(dstIp, config);
  if (s === HostClassification.INTERNAL && d !== HostClassification.INTERNAL) return srcIp;
  if (d === HostClassification.INTERNAL && s !== HostClassification.INTERNAL) return dstIp;
  if (s === HostClassification.INTERNAL) return srcIp;
  if (d === HostClassification.INTERNAL) return dstIp;
  return srcIp;
}
