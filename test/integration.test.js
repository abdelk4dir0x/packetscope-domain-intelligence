import test from 'node:test';
import assert from 'node:assert/strict';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyze } from '../src/pipeline.js';
import { investigateDomain, packetScopeModels, resolveEvidence, searchModels } from '../src/integration.js';
import { investigationPage } from '../src/ui.js';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const result = analyze(join(root, 'fixtures', 'app-dashboard.pcap'));

test('central models overlay domain intelligence without duplicating stores', () => {
  const models = packetScopeModels(result);

  assert.equal(models.packets.length, result.db.packetRows.length);
  assert.deepEqual(models.packets.map(packet => packet.packetNumber), [1, 2, 3]);
  assert.equal(models.packets[2].domainIntelligence.flowId, 'flow-2');
  assert.equal(models.packets[2].domainIntelligence.confidenceClass, 'Direct_Observation');
  assert.equal(models.packets[0].domainIntelligence.domain, null);
  assert.equal(models.packets[0].domainIntelligence.unknownReason, 'resolver traffic');

  const host = models.hosts.find(item => item.ipAddress === '10.0.0.5');
  assert.ok(host, 'internal host model is present');
  assert.deepEqual(host.domains, ['dashboard.example']);
  assert.deepEqual(host.protocols, ['TCP', 'UDP']);
  assert.deepEqual(host.flows, ['flow-1', 'flow-2']);
  assert.equal(host.packetCount, 3);
  assert.deepEqual(host.navigation, { view: 'packets', filters: { internalHost: '10.0.0.5' } });

  const flow = models.flows.find(item => item.id === 'flow-2');
  assert.equal(flow.domainIntelligence.domains.length, 2);
  assert.deepEqual(
    new Set(flow.domainIntelligence.domains.map(entry => entry.confidenceClass)),
    new Set(['Direct_Observation', 'Strong_Correlation'])
  );
  assert.deepEqual(flow.domainIntelligence.navigation, { view: 'packets', filters: { flowId: 'flow-2' } });

  assert.equal(models.domains.length, 2);
  for (const domain of models.domains) {
    assert.equal(domain.navigation.view, 'investigation');
    assert.equal(domain.navigation.domain, 'dashboard.example');
    assert.deepEqual(domain.related.ip, { view: 'packets', filters: { dstIp: '1.2.8.1' } });
  }

  assert.equal(models.findings.length, 1);
  assert.equal(models.findings[0].indicatorOnly, true);
  assert.deepEqual(models.findings[0].navigation, {
    view: 'finding', findingId: models.findings[0].id
  });
});

test('navigation pivots canonicalize their targets', () => {
  const { navigation } = packetScopeModels(result);
  assert.deepEqual(navigation.dashboard, { view: 'dashboard' });
  assert.deepEqual(navigation.domain('Dashboard.Example.'), { view: 'investigation', domain: 'dashboard.example' });
  assert.deepEqual(navigation.host('10.0.0.5'), { view: 'packets', filters: { internalHost: '10.0.0.5' } });
  assert.deepEqual(navigation.ip('1.2.8.1'), { view: 'packets', filters: { dstIp: '1.2.8.1' } });
  assert.deepEqual(navigation.flow('flow-2'), { view: 'packets', filters: { flowId: 'flow-2' } });
  assert.deepEqual(navigation.packet(3), { view: 'packet', packetNumber: 3 });
  assert.deepEqual(navigation.finding('finding-1'), { view: 'finding', findingId: 'finding-1' });
});

test('search matches nested flow, host, packet, and finding domains', () => {
  const matches = searchModels(result, 'dashboard');
  const types = new Set(matches.map(match => match.type));
  assert.deepEqual([...types].sort(), ['domain', 'finding', 'flow', 'host', 'packet']);
  assert.ok(matches.some(match => match.type === 'flow' && match.item.id === 'flow-2'));
  assert.ok(matches.some(match => match.type === 'packet' && match.item.packetNumber === 3));
  assert.ok(matches.some(match => match.type === 'host' && match.item.ipAddress === '10.0.0.5'));
  assert.ok(matches.some(match =>
    match.type === 'finding' &&
    match.item.affectedDomains.some(domain => domain.canonical === 'dashboard.example')));

  const findingMatches = searchModels(result, 'rare-first-seen');
  assert.ok(findingMatches.some(match => match.type === 'finding'));

  const domainOnly = searchModels(result, '', { type: 'domain' });
  assert.equal(domainOnly.length, 2);
  assert.ok(domainOnly.every(match => match.type === 'domain'));

  const strongDomain = searchModels(result, '', { type: 'domain', confidenceClass: 'Strong_Correlation' });
  assert.equal(strongDomain.length, 1);
  assert.equal(strongDomain[0].item.evidenceSourceType, 'DNS_A');
  assert.deepEqual(strongDomain[0].item.confidenceClasses, ['Strong_Correlation']);

  const strongFlow = searchModels(result, '', { type: 'flow', confidenceClass: 'Strong_Correlation' });
  assert.deepEqual(strongFlow.map(match => match.item.id), ['flow-2']);

  const byHost = searchModels(result, '', { type: 'host', internalHost: '10.0.0.5' });
  assert.deepEqual(byHost.map(match => match.item.ipAddress), ['10.0.0.5']);

  const byIp = searchModels(result, '', { ip: '1.2.8.1' });
  assert.ok(byIp.length >= 4);
  for (const match of byIp) {
    assert.ok(
      [match.item.ipAddress, match.item.dstIp, match.item.srcIp].includes('1.2.8.1'),
      `${match.type} must expose the searched IP`
    );
  }

  const byDomain = searchModels(result, '', { domain: 'DASHBOARD.example' });
  assert.deepEqual([...new Set(byDomain.map(match => match.type))].sort(), ['domain', 'finding', 'flow', 'host', 'packet']);
});

test('evidence references resolve against the central packet store', () => {
  const mapping = [...result.db.mappings.values()][0];
  const reference = mapping.evidenceRefs[0];

  const valid = resolveEvidence(result, reference);
  assert.equal(valid.valid, true);
  assert.equal(valid.reason, null);
  assert.equal(valid.packet.packetNumber, reference.packetNumber);

  const wrongOffset = resolveEvidence(result, { ...reference, byteOffset: reference.byteOffset + 1 });
  assert.equal(wrongOffset.valid, false);
  assert.equal(wrongOffset.reason, 'byte offset mismatch');

  const wrongTimestamp = resolveEvidence(result, { ...reference, captureTimestamp: reference.captureTimestamp + 1 });
  assert.equal(wrongTimestamp.valid, false);
  assert.equal(wrongTimestamp.reason, 'timestamp mismatch');

  const missingPacket = resolveEvidence(result, { ...reference, packetNumber: 999 });
  assert.equal(missingPacket.valid, false);
  assert.equal(missingPacket.reason, 'packet not found');
  assert.equal(missingPacket.packet, null);

  assert.equal(resolveEvidence({}, reference).reason, 'packet not found');
});

test('domain investigation is exposed through the integration adapter', () => {
  assert.equal(investigateDomain, investigationPage);

  const page = investigateDomain(result.db, 'Dashboard.Example.');
  assert.equal(page.domain.canonical, 'dashboard.example');
  assert.equal(page.mappings.length, 2);
  assert.equal(page.perFlowConfidence.length, 2);
  assert.deepEqual(
    page.perFlowConfidence.map(entry => entry.confidenceClass).sort(),
    ['Direct_Observation', 'Strong_Correlation']
  );
  assert.deepEqual(page.internalHosts.map(host => host.ipAddress), ['10.0.0.5']);
  assert.ok(page.timeline.length >= 2);
  assert.deepEqual(page.navigation.addUserMapping, {
    action: 'createUserMapping', domain: 'dashboard.example'
  });
  assert.equal(page.journey.totalClicks, 2);
});
