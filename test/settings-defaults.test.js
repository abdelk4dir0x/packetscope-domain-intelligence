import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DEFAULT_DOH_RESOLVERS, DEFAULT_INTERNAL_CIDR, defaults } from '../src/config.js';
import {
  configFromSettings, createSettingsStore, defaultSettings, publicSettings, validateSettings
} from '../src/ui-server/settings.js';

test('settings defaults mirror engine defaults and are editable copies', () => {
  const settings = defaultSettings();
  assert.deepEqual(settings.internalCIDR, [...DEFAULT_INTERNAL_CIDR]);
  assert.deepEqual(settings.knownDohResolvers, [...DEFAULT_DOH_RESOLVERS]);
  assert.deepEqual(settings.internalCIDR, ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7']);
  assert.deepEqual(settings.knownDohResolvers, ['1.1.1.1', '8.8.8.8', '9.9.9.9']);

  settings.internalCIDR.push('203.0.113.0/24');
  settings.knownDohResolvers.length = 0;
  assert.deepEqual(defaults.internalCIDR, ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7']);
  assert.deepEqual(defaults.knownDohResolvers, ['1.1.1.1', '8.8.8.8', '9.9.9.9']);
  assert.deepEqual(defaultSettings().internalCIDR.length, 4, 'each settings snapshot gets fresh arrays');
});

test('configFromSettings carries the default CIDRs and DoH resolvers into analysis config', () => {
  const config = configFromSettings(defaultSettings());
  assert.deepEqual(config.internalCIDR, ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7']);
  assert.deepEqual(config.knownDohResolvers, ['1.1.1.1', '8.8.8.8', '9.9.9.9']);
  assert.notEqual(config.internalCIDR, defaults.internalCIDR, 'analysis config must own its CIDR array');
  assert.equal(config.beaconSpanUs, 300_000_000, 'short regular callback loops must not be suppressed');
  assert.equal(config.beaconRegularity, 0.8);
  assert.equal(config.beaconTolerance, 0.1);
  assert.equal(config.dgaMinimumIndicators, 3);
  assert.equal(config.dgaUnresolvedMinimumIndicators, 1);
  assert.equal(config.dgaUnresolvedMinimumLength, 10);
  assert.equal(defaultSettings().thresholds.beaconSpanUs, config.beaconSpanUs);
});

test('validated settings accept custom CIDRs and resolver IPs and reject malformed values', () => {
  const updated = validateSettings({
    internalCIDR: ['10.0.0.0/8', '2001:db8::/32'],
    knownDohResolvers: ['1.1.1.1', '2606:4700:4700::1111']
  }, defaultSettings());
  assert.deepEqual(updated.internalCIDR, ['10.0.0.0/8', '2001:db8::/32']);
  assert.deepEqual(updated.knownDohResolvers, ['1.1.1.1', '2606:4700:4700::1111']);

  assert.throws(() => validateSettings({ internalCIDR: ['10.0.0.0/33'] }, defaultSettings()), /invalid CIDR/);
  assert.throws(() => validateSettings({ internalCIDR: ['not-a-network'] }, defaultSettings()), /invalid CIDR/);
  assert.throws(() => validateSettings({ knownDohResolvers: ['not-an-ip'] }, defaultSettings()), /invalid IP address/);
  assert.throws(() => validateSettings({ internalCIDR: '10.0.0.0/8' }, defaultSettings()), /must be an array/);
  assert.throws(() => validateSettings({ thresholds: { dgaMinimumIndicators: 7 } }, defaultSettings()), /between 1 and 6/);
  assert.throws(() => validateSettings({ thresholds: { beaconSpanUs: 0 } }, defaultSettings()), /between 1000000/);
  assert.throws(() => validateSettings({ thresholds: { beaconRegularity: 2 } }, defaultSettings()), /between 0 and 1/);
});

test('settings persist across store restarts when a settings file is configured', () => {
  const directory = mkdtempSync(join(tmpdir(), 'packetscope-settings-'));
  const filePath = join(directory, 'settings.json');
  try {
    const first = createSettingsStore(null, { filePath });
    first.update({ thresholds: { beaconMinimum: 17 }, internalCIDR: ['10.99.0.0/16'] });
    const second = createSettingsStore(null, { filePath });
    assert.equal(second.public().thresholds.beaconMinimum, 17);
    assert.deepEqual(second.public().internalCIDR, ['10.99.0.0/16']);
    assert.equal(second.config().beaconMinimum, 17);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('settings store updates future analysis config without mutating a prior config snapshot', () => {
  const store = createSettingsStore();
  const before = store.config();
  assert.deepEqual(before.internalCIDR, [...DEFAULT_INTERNAL_CIDR]);
  assert.deepEqual(before.knownDohResolvers, [...DEFAULT_DOH_RESOLVERS]);

  store.update({ internalCIDR: ['192.168.0.0/16'], knownDohResolvers: ['1.1.1.1'] });
  const after = store.config();
  assert.deepEqual(after.internalCIDR, ['192.168.0.0/16']);
  assert.deepEqual(after.knownDohResolvers, ['1.1.1.1']);
  assert.deepEqual(before.internalCIDR, [...DEFAULT_INTERNAL_CIDR], 'a completed analysis config stays immutable');
  assert.deepEqual(before.knownDohResolvers, [...DEFAULT_DOH_RESOLVERS]);
  assert.deepEqual(publicSettings(store.get()).internalCIDR, ['192.168.0.0/16']);
});
