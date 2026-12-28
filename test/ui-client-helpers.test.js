import test from 'node:test';
import assert from 'node:assert/strict';
import {
  basename, compareText, formatBytes, formatCount, formatDuration, formatIsoTime, formatNumber,
  formatPercent, formatTime, queryString, shortTime, toNumber, truncate
} from '../src/ui-client/js/format.js';
import { analysisHash, hashWithQuery, parseRoute, queryKey } from '../src/ui-client/js/router.js';
import { domainHash, evidenceHash, navigationHash } from '../src/ui-client/js/navigation.js';
import { COLUMN, layoutGraph } from '../src/ui-client/js/graph-layout.js';
import { collapseEvidenceRefs, dedupePacketRefs, EVIDENCE_PREVIEW_LIMIT } from '../src/ui-client/js/components.js';

test('client format helpers handle values, units, and missing data', () => {
  assert.equal(formatNumber(1234), '1,234');
  assert.equal(formatNumber(null), '—');
  assert.equal(formatNumber(Infinity), '—');

  assert.equal(formatBytes(0), '0 B');
  assert.equal(formatBytes(1023), '1,023 B');
  assert.equal(formatBytes(1024), '1.00 KiB');
  assert.equal(formatBytes(1536), '1.50 KiB');
  assert.equal(formatBytes(10 * 1024), '10.0 KiB');
  assert.equal(formatBytes(1024 ** 3), '1.00 GiB');
  assert.equal(formatBytes(-1), '—');

  assert.equal(formatTime(1_000_000), '1,000,000 µs');
  assert.equal(formatTime(1_700_000_000_000_000), '2023-11-14 22:13:20 UTC');
  assert.equal(formatIsoTime(1_700_000_000_000_000), '2023-11-14T22:13:20.000Z');
  assert.equal(formatIsoTime(5), null);
  assert.equal(shortTime(1_700_000_000_000_000), '22:13:20');

  assert.equal(formatDuration(999), '999 µs');
  assert.equal(formatDuration(1_000), '1.00 ms');
  assert.equal(formatDuration(1_000_000), '1.00 s');
  assert.equal(formatDuration(60_000_000), '1.00 min');
  assert.equal(formatPercent(0.1234, 1), '12.3%');
  assert.equal(formatPercent('nope'), '—');

  assert.equal(formatCount(1, 'packet'), '1 packet');
  assert.equal(formatCount(2, 'packet'), '2 packets');
  assert.equal(formatCount(2, 'match', 'matches'), '2 matches');
  assert.equal(truncate('abcdef', 4), 'abc…');
  assert.equal(truncate('abc', 10), 'abc');
  assert.equal(toNumber('12.5'), 12.5);
  assert.equal(toNumber(''), null);
  assert.equal(toNumber('x'), null);
  assert.ok(compareText('a', 'b') < 0);
  assert.equal(basename('C:\\captures\\one.pcap'), 'one.pcap');
  assert.equal(basename('/tmp/two.pcap'), 'two.pcap');

  assert.equal(queryString({ a: 1, empty: '', missing: null, off: false, list: ['x', 'y'], none: [] }),
    '?a=1&list=x%2Cy');
  assert.equal(queryString({}), '');
});

test('hash router parses screens, deep links, and rejects traversal', () => {
  assert.deepEqual(parseRoute(''), {
    name: 'import', screen: null, analysisId: null, query: new URLSearchParams()
  });
  assert.equal(parseRoute('#/settings').name, 'settings');
  assert.equal(parseRoute('#/help').name, 'help');
  assert.equal(parseRoute('#/nonsense').name, 'not-found');

  const dashboard = parseRoute('#/analysis/a1/dashboard?start=10&end=20');
  assert.equal(dashboard.name, 'dashboard');
  assert.equal(dashboard.screen, 'dashboard');
  assert.equal(dashboard.analysisId, 'a1');
  assert.equal(dashboard.query.get('start'), '10');

  const inventory = parseRoute('#/analysis/a1/domains');
  assert.equal(inventory.name, 'domains-index');
  const investigation = parseRoute('#/analysis/a1/domains/Example.COM');
  assert.equal(investigation.name, 'investigation');
  assert.equal(investigation.domain, 'Example.COM');
  assert.equal(parseRoute('#/analysis/a1/domains/%2e%2e%2fsecret').name, 'not-found');
  assert.equal(parseRoute('#/analysis/a1/domains/%00bad').name, 'not-found');
  assert.equal(parseRoute('#/analysis/not%2Fsafe/dashboard').name, 'not-found');

  assert.equal(parseRoute('#/analysis/a1/packets/42').packetNumber, 42);
  assert.equal(parseRoute('#/analysis/a1/packets/not-a-number').name, 'not-found');
  assert.equal(parseRoute('#/analysis/a1/unknown').name, 'not-found');
});

test('analysis hashes round-trip domains, packet numbers, and filters', () => {
  const packetHash = analysisHash('a1', 'packets', { packetNumber: 7, query: { domain: 'example.com' } });
  assert.equal(packetHash, '#/analysis/a1/packets/7?domain=example.com');
  const packet = parseRoute(packetHash);
  assert.equal(packet.name, 'packets');
  assert.equal(packet.packetNumber, 7);
  assert.equal(packet.query.get('domain'), 'example.com');

  const domainHashValue = analysisHash('a1', 'domains', { domain: 'space example.com', query: { confidenceClass: 'Strong_Correlation' } });
  assert.match(domainHashValue, /^#\/analysis\/a1\/domains\/space%20example\.com\?/);
  const domainRoute = parseRoute(domainHashValue);
  assert.equal(domainRoute.name, 'investigation');
  assert.equal(domainRoute.domain, 'space example.com');
  assert.equal(domainRoute.query.get('confidenceClass'), 'Strong_Correlation');

  assert.equal(analysisHash('a1', 'nonsense'), '#/analysis/a1/dashboard');
  assert.equal(analysisHash('a1', 'packets', { packetNumber: -5 }), '#/analysis/a1/packets/0');
  assert.throws(() => analysisHash('../bad', 'dashboard'), /analysis id is invalid/);
  assert.equal(hashWithQuery('#/analysis/a1/packets?domain=a.com&page=2', { page: 3, domain: null }),
    '#/analysis/a1/packets?page=3');
  assert.equal(queryKey('size=250&protocol=DNS'), queryKey('protocol=DNS&size=250'),
    'filter keys are order-independent');
  assert.notEqual(queryKey('size=100'), queryKey('size=250'),
    'page-size changes produce a different content key');
  assert.notEqual(queryKey('page=1'), queryKey('page=2'),
    'pagination changes produce a different content key');
  assert.equal(queryKey(new URLSearchParams('severity=High')), 'severity=High');
});

test('navigation maps engine vocabulary onto application hashes', () => {
  assert.equal(navigationHash({ view: 'dashboard' }, 'a1'), '#/analysis/a1/dashboard');
  assert.equal(navigationHash({ view: 'packets', filters: { packetNumber: 9, viewMode: 'domain', timeStart: 5, skip: null } }, 'a1'),
    '#/analysis/a1/packets/9?view=domain&timeStart=5');
  assert.equal(navigationHash({ view: 'packetExplorer', filters: { confidenceClass: 'Unverified' } }, 'a1'),
    '#/analysis/a1/packets?confidenceClass=Unverified');
  assert.equal(navigationHash({ view: 'investigation', domain: 'a b.com' }, 'a1'),
    '#/analysis/a1/domains/a%20b.com');
  assert.equal(navigationHash({ view: 'investigation' }, 'a1'), '#/analysis/a1/domains');
  assert.equal(navigationHash({ view: 'finding', findingId: 'f1' }, 'a1'), '#/analysis/a1/findings?finding=f1');
  assert.equal(navigationHash({ view: 'hosts' }, 'a1'), '#/analysis/a1/hosts');
  assert.equal(navigationHash({ view: 'graph', filters: { confidence: 'Strong_Correlation' } }, 'a1'),
    '#/analysis/a1/graph?confidence=Strong_Correlation');
  assert.equal(navigationHash({ view: 'unknown' }, 'a1'), null);
  assert.equal(navigationHash({ view: 'dashboard' }, null), null);
  assert.equal(evidenceHash('a1', 12), '#/analysis/a1/packets/12');
  assert.equal(evidenceHash('a1', null), null);
  assert.equal(domainHash('a1', 'example.com'), '#/analysis/a1/domains/example.com');
  assert.equal(domainHash('a1', ''), null);
});

test('evidence lists deduplicate packets and preview the first ten', () => {
  const refs = Array.from({ length: 15 }, (_, index) => ({ packetNumber: (index % 12) + 1 }));
  assert.equal(dedupePacketRefs(refs).length, 12);
  assert.equal(EVIDENCE_PREVIEW_LIMIT, 10);
  const { visible, hidden } = collapseEvidenceRefs(refs);
  assert.deepEqual(visible.map(ref => ref.packetNumber), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
  assert.deepEqual(hidden.map(ref => ref.packetNumber), [11, 12]);
});

test('graph layout is deterministic, column-based, and hides unsupported floating nodes', () => {
  const nodes = [
    { id: 'host:10.0.0.5', type: 'internal', label: '10.0.0.5' },
    { id: 'domain:example.com', type: 'domain', label: 'example.com' },
    { id: 'ip:203.0.113.9', type: 'ip', label: '203.0.113.9' },
    { id: 'domain:floating.example', type: 'domain', label: 'floating.example' }
  ];
  const edges = [
    { id: 'e1', from: 'host:10.0.0.5', to: 'domain:example.com' },
    { id: 'e2', from: 'domain:example.com', to: 'ip:203.0.113.9' },
    { id: 'e3', from: 'missing:a', to: 'missing:b' }
  ];
  const layout = layoutGraph(nodes, edges);
  assert.deepEqual(layout.nodes.map(node => node.id),
    ['host:10.0.0.5', 'domain:example.com', 'ip:203.0.113.9']);
  assert.equal(layout.nodes.find(node => node.id === 'host:10.0.0.5').x, COLUMN.internal);
  assert.equal(layout.nodes.find(node => node.id === 'domain:example.com').x, COLUMN.domain);
  assert.equal(layout.nodes.find(node => node.id === 'ip:203.0.113.9').x, COLUMN.ip);
  assert.equal(layout.hiddenNodeCount, 1);
  assert.equal(layout.hiddenEdgeCount, 1);
  assert.equal(layout.edges.length, 2);
  assert.ok(layout.edges.every(edge => edge.path.startsWith('M ') && Number.isFinite(edge.x1)));
  assert.ok(layout.width >= 1080);
  assert.ok(layout.height >= 460);
  assert.deepEqual(layoutGraph(nodes, edges), layout, 'layout must be deterministic');
  assert.deepEqual(layoutGraph([], []), {
    width: 1110, height: 460, nodes: [], edges: [], hiddenNodeCount: 0, hiddenEdgeCount: 0
  });
});
