/**
 * Minimal offline TLS record decryption from an NSS key log.
 *
 * Supports TLS 1.3 application traffic (AES-128-GCM) and common TLS 1.2
 * AES-GCM / AES-CBC cipher suites with CLIENT_RANDOM master secrets. Keys are
 * supplied in memory; this module never writes them to results or errors.
 */
import { createDecipheriv, createHmac, hkdfSync } from 'node:crypto';

const GCM_CIPHERS = new Set([
  0xc02b, 0xc02f, 0xc02c, 0xc030, 0x009c, 0x009d, 0x009e, 0x009f, 0xcca8, 0xcca9, 0x1301, 0x1302, 0x1303
]);
// TLS 1.2 PRF hash selected by cipher suite name suffix. Older suites use the
// MD5+SHA1 PRF; SHA256/SHA384 suites use the corresponding single hash PRF.
const SHA384_SUITES = new Set([
  0xc024, 0xc026, 0xc028, 0xc02a, 0xc02c, 0xc030, 0x009d, 0x009f,
  0x0067, 0x006b, 0xc00d, 0xc00f
]);
const SHA256_SUITES = new Set([
  0xc023, 0xc027, 0xc02b, 0xc02f, 0x009c, 0x009e, 0x003c, 0x003e,
  0xcca8, 0xcca9, 0xc02d, 0xc031, 0x0093, 0x0095
]);

export function prfDigestForSuite(suite) {
  if (SHA384_SUITES.has(Number(suite))) return 'sha384';
  if (SHA256_SUITES.has(Number(suite))) return 'sha256';
  return 'md5-sha1';
}

/** TLS 1.2 PRF with the hash algorithm selected by the negotiated suite. */
export function tls12PrfForSuite(secret, label, seed, length, suite) {
  const digest = prfDigestForSuite(suite);
  if (digest === 'md5-sha1') return tls12Prf(secret, label, seed, length);
  return pHash(digest, secret, Buffer.concat([Buffer.from(label, 'ascii'), seed]), length);
}

// key bytes and MAC bytes for the CBC suites we can decrypt offline.
const CBC_CIPHERS = new Map([
  [0x002f, [16, 20]], [0x0035, [16, 20]], [0x0039, [32, 20]], [0x0038, [32, 20]],
  [0xc009, [16, 20]], [0xc00a, [32, 20]], [0xc013, [16, 20]], [0xc014, [32, 20]],
  [0x003c, [16, 32]], [0x003d, [32, 32]], [0x003e, [16, 32]], [0x003f, [32, 32]],
  [0xc023, [16, 32]], [0xc024, [32, 32]], [0xc027, [16, 32]], [0xc028, [32, 32]],
  [0xc025, [16, 48]], [0xc026, [32, 48]], [0xc029, [16, 48]], [0xc02a, [32, 48]]
]);

function hkdfLabel(label, length, context = Buffer.alloc(0)) {
  const labelBytes = Buffer.from(`tls13 ${label}`, 'ascii');
  return Buffer.concat([
    Buffer.from([(length >> 8) & 0xff, length & 0xff, labelBytes.length]),
    labelBytes,
    Buffer.from([context.length]),
    context
  ]);
}

function expandSecret(secretHex, label, length) {
  const secret = Buffer.from(secretHex, 'hex');
  return Buffer.from(hkdfSync('sha256', secret, Buffer.alloc(0), hkdfLabel(label, length), length));
}

function xorNonce(iv, sequence) {
  const nonce = Buffer.from(iv);
  for (let index = 0; index < 8; index++) {
    nonce[nonce.length - 1 - index] ^= Number((BigInt(sequence) >> BigInt(index * 8)) & 0xffn);
  }
  return nonce;
}

function updateSecret(secretHex) {
  return expandSecret(secretHex, 'traffic upd', 32).toString('hex');
}

/** Decrypt TLS 1.3 application_data records into their inner plaintext. */
export function decryptTls13(bytes, secretHex, options = {}) {
  const data = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes ?? []);
  let secret = String(secretHex ?? '');
  let sequence = 0;
  const chunks = [];
  let status = 'Decrypted';
  let reason = null;
  let offset = 0;
  while (offset + 5 <= data.length) {
    const recordType = data[offset];
    const length = data.readUInt16BE(offset + 3);
    if (offset + 5 + length > data.length) { status = 'Partial'; reason = 'truncated TLS record'; break; }
    const header = data.subarray(offset, offset + 5);
    const payload = data.subarray(offset + 5, offset + 5 + length);
    offset += 5 + length;
    if (recordType === 0x14) continue; // ChangeCipherSpec
    if (recordType !== 0x17) continue; // plaintext handshake/alert before application data
    if (payload.length < 17) { status = 'Partial'; reason = 'short TLS 1.3 record'; break; }
    let key, iv;
    try {
      key = expandSecret(secret, 'key', 16);
      iv = expandSecret(secret, 'iv', 12);
    } catch { status = 'Unavailable'; reason = 'invalid traffic secret'; break; }
    try {
      const tag = payload.subarray(payload.length - 16);
      const encrypted = payload.subarray(0, payload.length - 16);
      const decipher = createDecipheriv('aes-128-gcm', key, xorNonce(iv, sequence));
      decipher.setAAD(header);
      decipher.setAuthTag(tag);
      const plaintext = Buffer.concat([decipher.update(encrypted), decipher.final()]);
      sequence += 1;
      let end = plaintext.length;
      while (end > 0 && plaintext[end - 1] === 0) end -= 1;
      const innerType = end > 0 ? plaintext[end - 1] : 0x17;
      if (innerType === 0x18) { secret = updateSecret(secret); sequence = 0; continue; }
      if (innerType === 0x15) { status = 'Decrypted'; reason = 'TLS alert record'; break; }
      if (end > 0) chunks.push(plaintext.subarray(0, end - 1));
    } catch {
      status = status === 'Decrypted' ? 'Partial' : status;
      reason = options.silent ? 'record authentication failed' : 'record authentication failed';
      break;
    }
  }
  return {
    plaintext: Buffer.concat(chunks),
    status,
    reason: reason ?? (chunks.length ? null : 'no application records decryptable'),
    records: sequence
  };
}

function pHash(digest, secret, seed, length) {
  let output = Buffer.alloc(0);
  let a = seed;
  while (output.length < length) {
    a = createHmac(digest, secret).update(a).digest();
    output = Buffer.concat([output, createHmac(digest, secret).update(Buffer.concat([a, seed])).digest()]);
  }
  return output.subarray(0, length);
}

/** TLS 1.2 PRF (MD5 + SHA-1), used with CLIENT_RANDOM master secrets. */
export function tls12Prf(secret, label, seed, length) {
  const half = Math.ceil(secret.length / 2);
  const labelSeed = Buffer.concat([Buffer.from(label, 'ascii'), seed]);
  const md5 = pHash('md5', secret.subarray(0, half), labelSeed, length);
  const sha1 = pHash('sha1', secret.subarray(half), labelSeed, length);
  const out = Buffer.alloc(length);
  for (let index = 0; index < length; index++) out[index] = md5[index] ^ sha1[index];
  return out;
}

function keyBlock(masterHex, clientRandom, serverRandom, keyLength, macLength, ivLength, suite) {
  const needed = 2 * (macLength + keyLength + ivLength);
  const seed = Buffer.concat([Buffer.from(serverRandom, 'hex'), Buffer.from(clientRandom, 'hex')]);
  const block = tls12PrfForSuite(Buffer.from(masterHex, 'hex'), 'key expansion', seed, needed, suite);
  let offset = 0;
  const take = size => { const value = block.subarray(offset, offset + size); offset += size; return value; };
  return {
    clientMac: take(macLength), serverMac: take(macLength),
    clientKey: take(keyLength), serverKey: take(keyLength),
    clientIv: take(ivLength), serverIv: take(ivLength)
  };
}

function stripCbcPadding(plaintext, macLength) {
  if (plaintext.length <= macLength) return null;
  const withoutMac = plaintext.subarray(0, plaintext.length - macLength);
  const pad = withoutMac[withoutMac.length - 1];
  if (pad < 1 || pad > 16 || pad > withoutMac.length) return null;
  for (let index = 0; index < pad; index++) {
    if (withoutMac[withoutMac.length - 1 - index] !== pad) return null;
  }
  return withoutMac.subarray(0, withoutMac.length - pad);
}

/** Decrypt common TLS 1.2 record cipher suites from a master secret. */
export function decryptTls12(bytes, values = {}) {
  const data = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes ?? []);
  const direction = values.direction === 'server' ? 'server' : 'client';
  const suite = Number(values.cipherSuite) || 0;
  const gcm = GCM_CIPHERS.has(suite);
  const cbcSuite = CBC_CIPHERS.get(suite);
  if (!gcm && !cbcSuite) return { plaintext: Buffer.alloc(0), status: 'Unsupported', reason: `unsupported TLS 1.2 cipher suite 0x${suite.toString(16)}`, records: 0 };
  const keyLength = gcm ? (suite === 0xc030 || suite === 0x009d || suite === 0x009f || suite === 0x1302 ? 32 : 16) : cbcSuite[0];
  const macLength = gcm ? 0 : cbcSuite[1];
  const ivLength = gcm ? 4 : 16;
  let keys;
  try {
    keys = keyBlock(values.masterSecret, values.clientRandom, values.serverRandom, keyLength, macLength, ivLength, suite);
  } catch { return { plaintext: Buffer.alloc(0), status: 'Unavailable', reason: 'invalid key material', records: 0 }; }
  const key = direction === 'client' ? keys.clientKey : keys.serverKey;
  const implicitIv = direction === 'client' ? keys.clientIv : keys.serverIv;
  const cipherName = gcm ? `aes-${keyLength * 8}-gcm` : `aes-${keyLength * 8}-cbc`;
  const chunks = [];
  let sequence = 0;
  let offset = 0;
  let status = 'Decrypted';
  let reason = null;
  while (offset + 5 <= data.length) {
    const header = data.subarray(offset, offset + 5);
    const length = header.readUInt16BE(3);
    if (offset + 5 + length > data.length) { status = 'Partial'; reason = 'truncated TLS record'; break; }
    const payload = data.subarray(offset + 5, offset + 5 + length);
    offset += 5 + length;
    if (header[0] !== 0x17) continue;
    try {
      let plaintext;
      if (gcm) {
        if (payload.length < 24) { status = 'Partial'; reason = 'short AES-GCM record'; break; }
        const explicitIv = payload.subarray(0, 8);
        const encrypted = payload.subarray(8, payload.length - 16);
        const tag = payload.subarray(payload.length - 16);
        const nonce = Buffer.concat([implicitIv, explicitIv]);
        const aad = Buffer.concat([Buffer.from(sequence.toString(16).padStart(16, '0'), 'hex'), header]);
        const decipher = createDecipheriv(cipherName, key, nonce);
        decipher.setAAD(aad);
        decipher.setAuthTag(tag);
        plaintext = Buffer.concat([decipher.update(encrypted), decipher.final()]);
      } else {
        if (payload.length < ivLength + macLength + 16) { status = 'Partial'; reason = 'short AES-CBC record'; break; }
        const iv = payload.subarray(0, ivLength);
        // The trailing MAC is not ciphertext; feeding it to AES-CBC makes the
        // input length a non-multiple of the block size and fails decryption.
        const encrypted = payload.subarray(ivLength, payload.length - macLength);
        const decipher = createDecipheriv(cipherName, key, iv);
        decipher.setAutoPadding(false);
        plaintext = Buffer.concat([decipher.update(encrypted), decipher.final()]);
        // The MAC was removed before decryption, so only PKCS#7 padding remains.
        plaintext = stripCbcPadding(plaintext, 0);
        if (!plaintext) { status = 'Partial'; reason = 'invalid CBC padding'; break; }
      }
      chunks.push(plaintext);
      sequence += 1;
    } catch {
      status = 'Partial';
      reason = 'record authentication failed';
      break;
    }
  }
  return {
    plaintext: Buffer.concat(chunks),
    status,
    reason: reason ?? (chunks.length ? null : 'no application records decryptable'),
    records: sequence
  };
}

/** Locate ServerHello values needed for TLS 1.2 key derivation. */
export function extractServerHello(bytes) {
  const data = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes ?? []);
  let offset = 0;
  while (offset + 5 <= data.length) {
    const type = data[offset];
    const length = data.readUInt16BE(offset + 3);
    if (offset + 5 + length > data.length) break;
    const record = data.subarray(offset + 5, offset + 5 + length);
    offset += 5 + length;
    if (type !== 0x16 || record.length < 4 || record[0] !== 0x02) continue;
    let p = 4; // handshake type + 3-byte length
    if (p + 34 > record.length) break;
    const version = record.readUInt16BE(p);
    const serverRandom = record.subarray(p + 2, p + 34).toString('hex');
    p += 34;
    const sessionIdLength = record[p++];
    if (p + sessionIdLength + 3 > record.length) break;
    p += sessionIdLength;
    const cipherSuite = record.readUInt16BE(p);
    return { version, serverRandom, cipherSuite };
  }
  return null;
}

/** Select a key-log secret for a ClientHello random and decrypt both directions. */
export function decryptFlow({ clientBytes, serverBytes, secrets = new Map(), clientRandom = null }) {
  const entry = clientRandom ? secrets.get(String(clientRandom).toLowerCase()) : null;
  if (!entry) return { status: 'Unavailable', reason: 'no key-log entry for this ClientHello', clientPlaintext: Buffer.alloc(0), serverPlaintext: Buffer.alloc(0) };
  if (entry.CLIENT_APPLICATION_TRAFFIC_SECRET || entry.SERVER_APPLICATION_TRAFFIC_SECRET) {
    const client = decryptTls13(clientBytes ?? Buffer.alloc(0), entry.CLIENT_APPLICATION_TRAFFIC_SECRET ?? '');
    const server = decryptTls13(serverBytes ?? Buffer.alloc(0), entry.SERVER_APPLICATION_TRAFFIC_SECRET ?? '');
    const status = client.status === 'Decrypted' || server.status === 'Decrypted' ? 'Decrypted'
      : (client.status === 'Partial' || server.status === 'Partial' ? 'Partial' : 'Unavailable');
    return {
      status, tlsVersion: 'TLS 1.3', method: 'key-log application traffic secret',
      clientPlaintext: client.plaintext, serverPlaintext: server.plaintext,
      clientStatus: client.status, serverStatus: server.status,
      reason: client.reason ?? server.reason ?? null
    };
  }
  if (entry.CLIENT_RANDOM) {
    const hello = extractServerHello(serverBytes ?? Buffer.alloc(0));
    if (!hello) return { status: 'Unavailable', reason: 'ServerHello not available for TLS 1.2 key derivation' };
    const values = {
      masterSecret: entry.CLIENT_RANDOM,
      clientRandom, serverRandom: hello.serverRandom,
      cipherSuite: hello.cipherSuite
    };
    const client = decryptTls12(clientBytes ?? Buffer.alloc(0), { ...values, direction: 'client' });
    const server = decryptTls12(serverBytes ?? Buffer.alloc(0), { ...values, direction: 'server' });
    const status = client.status === 'Decrypted' || server.status === 'Decrypted' ? 'Decrypted'
      : (client.status === 'Unsupported' || server.status === 'Unsupported' ? 'Unsupported' : 'Partial');
    return {
      status, tlsVersion: 'TLS 1.2', method: 'key-log CLIENT_RANDOM master secret',
      clientPlaintext: client.plaintext, serverPlaintext: server.plaintext,
      clientStatus: client.status, serverStatus: server.status,
      cipherSuite: hello.cipherSuite,
      reason: client.reason ?? server.reason ?? null
    };
  }
  return { status: 'Unavailable', reason: 'key-log entry has no usable traffic secret' };
}
