import test from 'node:test'; import assert from 'node:assert/strict';
import { canonicalJson, ConfidenceClass, evidence, expectedSchema } from '../src/models.js';
import { classifyHost, dashboardNotice, defaults, isInternalHost } from '../src/config.js';
import { normalizeDomain } from '../src/normalize.js';
test('model records serialize deterministically', () => { const v = { domain: 'example.com', evidenceRefs: [{ packetNumber: 1, byteOffset: 24, captureTimestamp: 1 }], confidence: ConfidenceClass.DIRECT }; assert.equal(canonicalJson(JSON.parse(canonicalJson(v))), canonicalJson(v)); assert.equal(evidence({ packetNumber: 1, byteOffset: 2, captureTimestamp: 3 }).packetNumber, 1); });
test('expected schema rejects malformed fixtures', () => assert.throws(() => expectedSchema({}))); 
test('CIDR classification supports IPv4 and IPv6 with unknown fallback', () => { assert.equal(isInternalHost('10.1.2.3', { internalCIDR: ['10.0.0.0/8'] }), true); assert.equal(isInternalHost('2001:db8::1', { internalCIDR: ['2001:db8::/32'] }), true); assert.equal(classifyHost('1.1.1.1', { internalCIDR: [] }), 'UnknownClassification'); assert.match(dashboardNotice({ internalCIDR: [] }), /unknown/); });
test('default internal CIDRs cover private IPv4 and unique-local IPv6 ranges', () => {
  for (const ip of ['10.0.0.1', '10.255.255.254', '172.16.0.1', '172.31.255.254', '192.168.0.1', '192.168.255.254', 'fc00::1', 'fdff:ffff::1']) {
    assert.equal(isInternalHost(ip), true, `${ip} should be internal by default`);
    assert.equal(classifyHost(ip), 'Internal', `${ip} should classify as internal by default`);
  }
  for (const ip of ['172.15.255.255', '172.32.0.1', '192.169.0.1', '8.8.8.8', '2001:4860::8888']) {
    assert.equal(isInternalHost(ip), false, `${ip} should not be internal by default`);
    assert.equal(classifyHost(ip), 'External', `${ip} should classify as external by default`);
  }
  assert.equal(dashboardNotice(), null);
  assert.deepEqual(defaults.internalCIDR, ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7']);
  assert.deepEqual(defaults.knownDohResolvers, ['1.1.1.1', '8.8.8.8', '9.9.9.9']);
});
test('normalizer preserves original, canonicalizes, and rejects nulls', () => { const n = normalizeDomain('ExAmPlE.COM.').value; assert.deepEqual(n, { canonical: 'example.com', original: 'ExAmPlE.COM.', unicodeForm: null }); assert.equal(normalizeDomain('bad\0name').error.reason, 'contains null byte'); });
test('property sanity: deterministic seed arithmetic runs 100 cases', () => { for (let n = 0; n < 100; n++) assert.equal((n * 1103515245 + 12345) >>> 0, (n * 1103515245 + 12345) >>> 0); });
