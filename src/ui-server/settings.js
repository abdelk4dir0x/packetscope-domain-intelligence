import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { defaults, isValidCidr, makeConfig } from '../config.js';
import { isIpLiteral } from '../ip.js';
import { normalizeDomain } from '../normalize.js';

/**
 * Settings are defaults for *future* analyses. They are never applied to an
 * already-completed capture, so the UI cannot change analysis results.
 */

const ARRAY_FIELDS = Object.freeze([
  'internalCIDR', 'knownDohResolvers', 'knownDohEndpoints', 'allowlist',
  'popularDomains', 'hashAddressDomains', 'lookalikeTargets', 'blocklist',
  'suppressions', 'fileHashBlocklist'
]);

const NUMERIC_FIELDS = Object.freeze({
  dgaLength: { min: 4, max: 100, integer: true },
  dgaNgramThreshold: { min: 0, max: 1 },
  dgaConsonantVowelRatio: { min: 0.5, max: 20 },
  dgaDistinctRatio: { min: 0, max: 1 },
  dgaNumericRatio: { min: 0, max: 1 },
  dgaMinimumIndicators: { min: 1, max: 6, integer: true },
  dgaUnresolvedMinimumIndicators: { min: 1, max: 6, integer: true },
  dgaUnresolvedMinimumLength: { min: 4, max: 100, integer: true },
  tunnelNameLength: { min: 8, max: 253, integer: true },
  tunnelDistinctSubdomains: { min: 2, max: 100_000, integer: true },
  tunnelMinimumQueries: { min: 2, max: 100_000, integer: true },
  tunnelWindowUs: { min: 1_000_000, max: 1e15 },
  nxdomainThreshold: { min: 2, max: 100_000, integer: true },
  nxdomainWindowUs: { min: 1_000_000, max: 1e15 },
  beaconMinimum: { min: 2, max: 100_000, integer: true },
  beaconCv: { min: 0, max: 10 },
  beaconRegularity: { min: 0, max: 1 },
  beaconTolerance: { min: 0, max: 1 },
  beaconSpanUs: { min: 1_000_000, max: 1e15 },
  rareThreshold: { min: 1, max: 10_000, integer: true },
  lookalikeMaxDistance: { min: 0, max: 3, integer: true },
  maxFileHashBytes: { min: 1024, max: 1e9, integer: true },
  maxFileHashStreams: { min: 1, max: 100_000, integer: true }
});

const STORYLINE_BOOLEANS = Object.freeze(['enabled', 'messageExcerpts']);
const STORYLINE_NUMERIC = Object.freeze({
  idleGapMs: { min: 1000, max: 86_400_000, integer: true },
  aggregateWindowMs: { min: 1000, max: 3_600_000, integer: true },
  maxEventsPerHost: { min: 10, max: 10_000, integer: true },
  mediaBytesThreshold: { min: 1, max: 1e12, integer: true }
});

const STRING_FIELDS = Object.freeze(['keyLogFilePath']);

const ARRAY_LIMIT = 100_000;
const ITEM_LIMIT = 512;
const DOMAIN_FIELDS = new Set(['allowlist', 'popularDomains', 'hashAddressDomains', 'lookalikeTargets', 'baseline']);

function settingError(message) {
  const error = new Error(message);
  error.code = 'INVALID_SETTINGS';
  return error;
}

function cleanString(value, field) {
  if (typeof value !== 'string') throw settingError(`${field} entries must be strings`);
  const item = value.trim();
  if (!item) throw settingError(`${field} entries must not be empty`);
  if (item.length > ITEM_LIMIT) throw settingError(`${field} entry exceeds ${ITEM_LIMIT} characters`);
  if (/[\u0000-\u001f\u007f]/u.test(item)) throw settingError(`${field} entry contains a control character`);
  return item;
}

function normalizeDomainEntry(value, field) {
  const item = cleanString(value, field);
  const result = normalizeDomain(item);
  if (result.error) throw settingError(`${field} contains an invalid domain: ${result.error.reason}`);
  return result.value.canonical;
}

function normalizeBlocklistEntry(value) {
  let item = cleanString(value, 'blocklist');
  let wildcard = false;
  if (item.startsWith('*.')) { wildcard = true; item = item.slice(2); }
  if (isIpLiteral(item)) return `${wildcard ? '*.' : ''}${item}`;
  const result = normalizeDomain(item);
  if (result.error) throw settingError(`blocklist contains an invalid domain or IP: ${result.error.reason}`);
  return `${wildcard ? '*.' : ''}${result.value.canonical}`;
}

function normalizeArray(field, value) {
  if (!Array.isArray(value)) throw settingError(`${field} must be an array`);
  if (value.length > ARRAY_LIMIT) throw settingError(`${field} exceeds ${ARRAY_LIMIT} entries`);
  if (field === 'internalCIDR') {
    return value.map(item => {
      const cidr = cleanString(item, field);
      if (!isValidCidr(cidr)) throw settingError(`internalCIDR contains an invalid CIDR: ${cidr}`);
      return cidr;
    });
  }
  if (field === 'knownDohResolvers') {
    return value.map(item => {
      const ip = cleanString(item, field);
      if (!isIpLiteral(ip)) throw settingError(`knownDohResolvers contains an invalid IP address: ${ip}`);
      return ip;
    });
  }
  if (field === 'knownDohEndpoints') {
    return value.map(item => normalizeDomainEntry(item, field));
  }
  if (field === 'blocklist') return value.map(normalizeBlocklistEntry);
  if (field === 'fileHashBlocklist') return value.map(item => {
    const hash = cleanString(item, field).toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(hash)) throw settingError('fileHashBlocklist entries must be 64-character SHA-256 hex digests');
    return hash;
  });
  if (DOMAIN_FIELDS.has(field)) return value.map(item => normalizeDomainEntry(item, field));
  return value.map(item => cleanString(item, field));
}

function normalizeBaseline(value) {
  if (value == null) return null;
  if (!Array.isArray(value)) throw settingError('baseline must be an array of domains');
  if (value.length > ARRAY_LIMIT) throw settingError(`baseline exceeds ${ARRAY_LIMIT} entries`);
  return [...new Set(value.map(item => normalizeDomainEntry(item, 'baseline')))].sort();
}

function normalizeThreshold(field, value) {
  const range = NUMERIC_FIELDS[field];
  if (typeof value !== 'number' || !Number.isFinite(value)) throw settingError(`${field} must be a finite number`);
  if (range.integer && !Number.isInteger(value)) throw settingError(`${field} must be an integer`);
  if (value < range.min || value > range.max) throw settingError(`${field} must be between ${range.min} and ${range.max}`);
  return value;
}

function normalizeStoryline(input, current) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw settingError('storyline must be an object');
  const next = { ...current };
  for (const key of STORYLINE_BOOLEANS) {
    if (!(key in input)) continue;
    if (typeof input[key] !== 'boolean') throw settingError(`storyline.${key} must be a boolean`);
    next[key] = input[key];
  }
  for (const [key, range] of Object.entries(STORYLINE_NUMERIC)) {
    if (!(key in input)) continue;
    const value = input[key];
    if (!Number.isInteger(value) || value < range.min || value > range.max) {
      throw settingError(`storyline.${key} must be an integer between ${range.min} and ${range.max}`);
    }
    next[key] = value;
  }
  return next;
}

export function defaultSettings() {
  return {
    internalCIDR: [...defaults.internalCIDR],
    knownDohResolvers: [...defaults.knownDohResolvers],
    knownDohEndpoints: [...defaults.knownDohEndpoints],
    allowlist: [],
    popularDomains: [],
    hashAddressDomains: [],
    lookalikeTargets: [...defaults.lookalikeTargets],
    blocklist: [],
    suppressions: [],
    fileHashBlocklist: [],
    keyLogFilePath: null,
    baseline: null,
    baselineName: null,
    storyline: {
      enabled: defaults.storylineEnabled,
      messageExcerpts: defaults.storylineMessageExcerpts,
      idleGapMs: defaults.storylineIdleGapMs,
      aggregateWindowMs: defaults.storylineAggregateWindowMs,
      maxEventsPerHost: defaults.storylineMaxEventsPerHost,
      mediaBytesThreshold: defaults.storylineMediaBytesThreshold
    },
    thresholds: {
      dgaLength: defaults.dgaLength,
      dgaNgramThreshold: defaults.dgaNgramThreshold,
      dgaConsonantVowelRatio: defaults.dgaConsonantVowelRatio,
      dgaDistinctRatio: defaults.dgaDistinctRatio,
      dgaNumericRatio: defaults.dgaNumericRatio,
      dgaMinimumIndicators: defaults.dgaMinimumIndicators,
      dgaUnresolvedMinimumIndicators: defaults.dgaUnresolvedMinimumIndicators,
      dgaUnresolvedMinimumLength: defaults.dgaUnresolvedMinimumLength,
      tunnelNameLength: defaults.tunnelNameLength,
      tunnelDistinctSubdomains: defaults.tunnelDistinctSubdomains,
      tunnelMinimumQueries: defaults.tunnelMinimumQueries,
      tunnelWindowUs: defaults.tunnelWindowUs,
      nxdomainThreshold: defaults.nxdomainThreshold,
      nxdomainWindowUs: defaults.nxdomainWindowUs,
      beaconMinimum: defaults.beaconMinimum,
      beaconCv: defaults.beaconCv,
      beaconRegularity: defaults.beaconRegularity,
      beaconTolerance: defaults.beaconTolerance,
      beaconSpanUs: defaults.beaconSpanUs,
      rareThreshold: defaults.rareThreshold,
      lookalikeMaxDistance: defaults.lookalikeMaxDistance,
      maxFileHashBytes: defaults.maxFileHashBytes,
      maxFileHashStreams: defaults.maxFileHashStreams
    }
  };
}

export function validateSettings(input, current = defaultSettings()) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw settingError('settings must be an object');
  const known = new Set([...ARRAY_FIELDS, ...STRING_FIELDS, 'baseline', 'baselineName', 'thresholds', 'storyline']);
  for (const key of Object.keys(input)) if (!known.has(key)) throw settingError(`unknown setting: ${key}`);
  const next = structuredClone(current);
  for (const field of ARRAY_FIELDS) if (field in input) next[field] = normalizeArray(field, input[field]);
  for (const field of STRING_FIELDS) {
    if (!(field in input)) continue;
    if (input[field] == null || input[field] === '') next[field] = null;
    else if (typeof input[field] !== 'string' || input[field].length > 1024 || /[\u0000-\u001f\u007f]/u.test(input[field])) {
      throw settingError(`${field} must be a local path of at most 1024 characters`);
    } else next[field] = input[field];
  }
  if ('baseline' in input) next.baseline = normalizeBaseline(input.baseline);
  if ('baselineName' in input) {
    if (input.baselineName == null) next.baselineName = null;
    else if (typeof input.baselineName !== 'string' || input.baselineName.length > 200) throw settingError('baselineName must be a string of at most 200 characters');
    else next.baselineName = input.baselineName.trim() || null;
  }
  if ('storyline' in input) next.storyline = normalizeStoryline(input.storyline, current.storyline ?? defaultSettings().storyline);
  if ('thresholds' in input) {
    if (!input.thresholds || typeof input.thresholds !== 'object' || Array.isArray(input.thresholds)) throw settingError('thresholds must be an object');
    for (const [field, value] of Object.entries(input.thresholds)) {
      if (!(field in NUMERIC_FIELDS)) throw settingError(`unknown threshold: ${field}`);
      next.thresholds[field] = normalizeThreshold(field, value);
    }
  }
  return next;
}

export function configFromSettings(settings = defaultSettings()) {
  return makeConfig({
    ...settings.thresholds,
    internalCIDR: settings.internalCIDR,
    knownDohResolvers: settings.knownDohResolvers,
    knownDohEndpoints: settings.knownDohEndpoints,
    allowlist: settings.allowlist,
    popularDomains: settings.popularDomains,
    hashAddressDomains: settings.hashAddressDomains,
    lookalikeTargets: settings.lookalikeTargets,
    blocklist: settings.blocklist,
    suppressions: settings.suppressions,
    fileHashBlocklist: settings.fileHashBlocklist,
    keyLogFilePath: settings.keyLogFilePath ?? null,
    baseline: settings.baseline ? new Set(settings.baseline) : null,
    baselineName: settings.baselineName,
    storylineEnabled: settings.storyline?.enabled ?? defaults.storylineEnabled,
    storylineMessageExcerpts: settings.storyline?.messageExcerpts ?? defaults.storylineMessageExcerpts,
    storylineIdleGapMs: settings.storyline?.idleGapMs ?? defaults.storylineIdleGapMs,
    storylineAggregateWindowMs: settings.storyline?.aggregateWindowMs ?? defaults.storylineAggregateWindowMs,
    storylineMaxEventsPerHost: settings.storyline?.maxEventsPerHost ?? defaults.storylineMaxEventsPerHost,
    storylineMediaBytesThreshold: settings.storyline?.mediaBytesThreshold ?? defaults.storylineMediaBytesThreshold
  });
}

export function publicSettings(settings = defaultSettings()) {
  return JSON.parse(JSON.stringify(settings));
}

/**
 * Settings store whose updates only affect future analyses. When filePath is
 * supplied, settings survive server restarts; otherwise they remain in memory.
 */
export function createSettingsStore(initial = null, options = {}) {
  const filePath = options.filePath ?? null;
  const load = () => {
    if (!filePath) return null;
    try {
      return JSON.parse(readFileSync(filePath, 'utf8'));
    } catch (error) {
      if (error?.code === 'ENOENT') return null;
      throw settingError(`could not read settings file ${filePath}: ${error.message}`);
    }
  };
  const stored = load();
  let current = stored
    ? validateSettings(stored, defaultSettings())
    : (initial ? validateSettings(initial, defaultSettings()) : defaultSettings());
  const persist = () => {
    if (!filePath) return;
    mkdirSync(dirname(filePath), { recursive: true });
    const temporary = `${filePath}.${process.pid}.tmp`;
    writeFileSync(temporary, `${JSON.stringify(current, null, 2)}\n`, 'utf8');
    renameSync(temporary, filePath);
  };
  // Normalize a newly created persistent file once.
  if (stored) persist();
  return {
    get() { return current; },
    public() { return publicSettings(current); },
    config() { return configFromSettings(current); },
    update(input) {
      current = validateSettings(input, current);
      persist();
      return current;
    }
  };
}

export { settingError };
