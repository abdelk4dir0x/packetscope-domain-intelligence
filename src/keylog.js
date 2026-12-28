/**
 * NSS TLS key-log reader. Keys are used in memory for decryption only: they
 * are never copied into analysis results, exports, UI payloads or errors.
 */
import { readFileSync } from 'node:fs';

const TYPES = new Set([
  'CLIENT_RANDOM',
  'CLIENT_EARLY_TRAFFIC_SECRET',
  'CLIENT_HANDSHAKE_TRAFFIC_SECRET',
  'SERVER_HANDSHAKE_TRAFFIC_SECRET',
  'CLIENT_APPLICATION_TRAFFIC_SECRET',
  'SERVER_APPLICATION_TRAFFIC_SECRET',
  'EXPORTER_SECRET'
]);

const HEX_LENGTHS = Object.freeze({
  CLIENT_RANDOM: [32, 48],
  CLIENT_EARLY_TRAFFIC_SECRET: [32, 32],
  CLIENT_HANDSHAKE_TRAFFIC_SECRET: [32, 32],
  SERVER_HANDSHAKE_TRAFFIC_SECRET: [32, 32],
  CLIENT_APPLICATION_TRAFFIC_SECRET: [32, 32],
  SERVER_APPLICATION_TRAFFIC_SECRET: [32, 32],
  EXPORTER_SECRET: [32, 32]
});

/** Parse key-log text into a client-random index. Secrets stay in this object. */
export function parseKeyLog(text) {
  const secrets = new Map();
  const errors = [];
  const lines = String(text ?? '').split(/\r?\n/u);
  for (let index = 0; index < lines.length; index++) {
    const line = lines[index].trim();
    if (!line || line.startsWith('#')) continue;
    const parts = line.split(/\s+/u);
    const type = parts[0];
    if (!TYPES.has(type) || parts.length !== 3) {
      errors.push({ line: index + 1, reason: 'unsupported or malformed key-log entry' });
      continue;
    }
    const [identifier, secret] = parts.slice(1);
    const lengths = HEX_LENGTHS[type];
    if (!/^[0-9a-f]+$/iu.test(identifier) || identifier.length !== lengths[0] * 2
      || !/^[0-9a-f]+$/iu.test(secret) || secret.length !== lengths[1] * 2) {
      errors.push({ line: index + 1, reason: 'invalid key-log identifier or secret length' });
      continue;
    }
    const key = identifier.toLowerCase();
    if (!secrets.has(key)) secrets.set(key, { clientRandom: key });
    secrets.get(key)[type] = secret.toLowerCase();
  }
  return { secrets, errors };
}

/** Read a key-log file; a missing file yields an empty, explicit result. */
export function readKeyLog(filePath, config = {}) {
  if (!filePath) return { secrets: new Map(), errors: [], available: false };
  try {
    const parsed = parseKeyLog(readFileSync(filePath, 'utf8'));
    return { ...parsed, available: true, source: 'local key log' };
  } catch (error) {
    return {
      secrets: new Map(),
      errors: [{ line: 0, reason: `key log unavailable: ${error.code ?? error.message}` }],
      available: false
    };
  }
}

/** Counts only; no secret material is ever returned. */
export function keyLogSummary(keyLog) {
  return {
    available: Boolean(keyLog?.available),
    entries: keyLog?.secrets?.size ?? 0,
    errors: (keyLog?.errors ?? []).length,
    tls13ApplicationSecrets: [...(keyLog?.secrets?.values() ?? [])]
      .filter(value => value.CLIENT_APPLICATION_TRAFFIC_SECRET || value.SERVER_APPLICATION_TRAFFIC_SECRET).length
  };
}
