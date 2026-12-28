import test from 'node:test';
import assert from 'node:assert/strict';
import {
  cidrContains, formatIPv4, formatIPv6, isIPv4, isIPv6, isIpLiteral,
  normalizeIp, parseIPv4, parseIPv6, sortableIp
} from '../src/ip.js';
import { FragmentReassembler, TcpReassembler } from '../src/reassembly.js';
import { OverlapPolicy } from '../src/models.js';

/* -------------------------------------------------------------------------- */
/* IP parsing and canonical formatting                                        */
/* -------------------------------------------------------------------------- */

test('IPv4 and IPv6 parsers reject malformed literals and canonicalize valid ones', () => {
  assert.equal(parseIPv4('192.0.2.1'), 3_221_225_985);
  assert.equal(formatIPv4(3_221_225_985), '192.0.2.1');
  assert.equal(formatIPv4(-1), '255.255.255.255');
  assert.equal(parseIPv4('256.0.0.1'), null);
  assert.equal(parseIPv4('1.2.3'), null);
  assert.equal(parseIPv4(undefined), null);
  assert.equal(isIPv4('10.0.0.1'), true);
  assert.equal(isIPv4('999.0.0.1'), false);

  assert.deepEqual(parseIPv6('::1'), [0, 0, 0, 0, 0, 0, 0, 1]);
  assert.deepEqual(parseIPv6('2001:DB8::1'), [0x2001, 0x0db8, 0, 0, 0, 0, 0, 1]);
  assert.deepEqual(parseIPv6('::ffff:192.0.2.1'), [0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0201]);
  assert.equal(parseIPv6(''), null);
  assert.equal(parseIPv6('fe80::1%eth0'), null);
  assert.equal(parseIPv6('1.2.3.4'), null, 'an embedded IPv4 tail needs a colon');
  assert.equal(parseIPv6('::ffff:999.0.2.1'), null);
  assert.equal(parseIPv6('1::2::3'), null);
  assert.equal(parseIPv6('1:2:3:4:5:6:7'), null);
  assert.equal(parseIPv6('1:2:3:4:5:6:7:8:9'), null);
  assert.equal(parseIPv6('1:2:3:4:5:6:7:zz'), null);
  assert.equal(parseIPv6(':::'), null);
  assert.equal(isIPv6('2001:db8::1'), true);
  assert.equal(isIPv6('1.2.3.4'), false);
  assert.equal(isIPv6('nope'), false);

  assert.equal(formatIPv6([0x2001, 0x0db8, 0, 0, 0, 0, 0, 1]), '2001:db8::1');
  assert.equal(formatIPv6([0, 0, 0, 0, 0, 0, 0, 0]), '::');
  assert.equal(formatIPv6([1, 0, 2, 0, 3, 0, 4, 0]), '1:0:2:0:3:0:4:0');
  assert.equal(formatIPv6([1, 0, 0, 2, 0, 0, 0, 3]), '1:0:0:2::3', 'compresses the longest zero run');

  assert.equal(normalizeIp('192.000.002.001'), '192.0.2.1');
  assert.equal(normalizeIp('2001:DB8:0:0:0:0:0:1'), '2001:db8::1');
  assert.equal(normalizeIp('not-an-ip'), 'not-an-ip');
  assert.equal(normalizeIp(null), '');
  assert.equal(isIpLiteral('2001:db8::1'), true);
  assert.equal(isIpLiteral('bad'), false);
  assert.equal(isIpLiteral('1.2.3.4'), true);
});

test('CIDR containment supports IPv4, IPv6, partial prefixes, and invalid input', () => {
  assert.equal(cidrContains('10.1.2.3', '10.0.0.0/8'), true);
  assert.equal(cidrContains('11.1.2.3', '10.0.0.0/8'), false);
  assert.equal(cidrContains('10.1.2.3', '0.0.0.0/0'), true);
  assert.equal(cidrContains('10.1.2.3', '10.0.0.0/33'), false);
  assert.equal(cidrContains('10.1.2.3', '10.0.0.0/x'), false);
  assert.equal(cidrContains('10.1.2.3', '10.0.0.0'), false);
  assert.equal(cidrContains('10.1.2.3', 'not-an-ip/8'), false);

  assert.equal(cidrContains('2001:db8::1', '2001:db8::/32'), true);
  assert.equal(cidrContains('2001:db9::1', '2001:db8::/32'), false);
  assert.equal(cidrContains('2001:db8:4000::1', '2001:db8::/33'), true);
  assert.equal(cidrContains('2001:db8:8000::1', '2001:db8::/33'), false);
  assert.equal(cidrContains('2001:db8::1', '2001:db8::/129'), false);
  assert.equal(cidrContains('2001:db8::1', 'not-an-ip/32'), false);
  assert.equal(cidrContains('2001:db8::1', '2001:db8::'), false);
  assert.equal(cidrContains('bad', '10.0.0.0/8'), false);
  assert.equal(cidrContains(undefined, undefined), false);
});

test('IP sort keys rank families and fall back to raw text', () => {
  assert.equal(sortableIp('192.0.2.1'), '4:3221225985');
  assert.equal(sortableIp('2001:db8::1'), '6:20010db8000000000000000000000001');
  assert.equal(sortableIp('not-an-ip'), '9:not-an-ip');
});

/* -------------------------------------------------------------------------- */
/* Fragment and TCP reassembly                                                */
/* -------------------------------------------------------------------------- */

const fragment = (overrides = {}) => ({
  version: 4, src: '10.0.0.1', dst: '10.0.0.2', protocol: 17, id: 7,
  fragmentOffset: 0, mf: true, payload: Buffer.alloc(0), ...overrides
});

test('fragment reassembly handles gaps, overlap policy, trimming, and limits', () => {
  const passThrough = new FragmentReassembler();
  assert.deepEqual(
    passThrough.add(fragment({ mf: false, payload: Buffer.from('whole') })),
    { payload: Buffer.from('whole'), complete: true }
  );

  const ordered = new FragmentReassembler();
  assert.equal(ordered.add(fragment({ payload: Buffer.from('ab') })), null);
  assert.equal(ordered.add(fragment({ fragmentOffset: 4, mf: false, payload: Buffer.from('ef') })), null);
  const filled = ordered.add(fragment({ fragmentOffset: 2, payload: Buffer.from('cd') }));
  assert.equal(filled.payload.toString(), 'abcdef');
  assert.deepEqual(ordered.flush(), []);

  const overlapping = new FragmentReassembler();
  overlapping.add(fragment({ id: 8, payload: Buffer.from('AAAA') }), 10);
  const overlapResult = overlapping.add(fragment({ id: 8, fragmentOffset: 2, mf: false, payload: Buffer.from('BB') }), 20);
  assert.equal(overlapResult.payload.toString(), 'AAAA');
  assert.equal(overlapping.events[0].type, 'OverlapDetected');
  assert.deepEqual(overlapping.events[0].seqRange, [2, 4]);

  const trimmed = new FragmentReassembler();
  assert.equal(trimmed.add(fragment({ id: 9, fragmentOffset: 4, mf: false, payload: Buffer.from('EF') })), null);
  const trimmedResult = trimmed.add(fragment({ id: 9, payload: Buffer.from('ABCDEFGH') }));
  assert.equal(trimmedResult.payload.toString(), 'ABCDEF');

  const offsetLimit = new FragmentReassembler({ maxFragmentBuffer: 4 });
  assert.equal(offsetLimit.add(fragment({ id: 10, fragmentOffset: 4, payload: Buffer.from('wxyz') })), null);
  assert.equal(offsetLimit.events[0].reason, 'memory limit exceeded');

  const totalLimit = new FragmentReassembler({ maxFragmentBuffer: 8 });
  assert.equal(totalLimit.add(fragment({ id: 11, payload: Buffer.from('AAAAA') })), null);
  assert.equal(totalLimit.add(fragment({ id: 11, payload: Buffer.from('BBBBB') })), null);
  assert.equal(totalLimit.events.at(-1).reason, 'memory limit exceeded');

  const expiring = new FragmentReassembler({ streamTimeoutMs: 0 });
  expiring.add(fragment({ id: 12, payload: Buffer.from('a') }), 0);
  expiring.expire(1);
  assert.equal(expiring.events.at(-1).reason, 'timeout');

  const flushed = new FragmentReassembler();
  flushed.add(fragment({ id: 13, payload: Buffer.from('a') }));
  assert.equal(flushed.flush('custom reason')[0].reason, 'custom reason');
});

const segment = (overrides = {}) => ({
  srcIp: '10.0.0.1', srcPort: 40_000, dstIp: '203.0.113.9', dstPort: 80,
  seq: 1_000, flags: 0x10, payload: Buffer.alloc(0), packetNumber: 1,
  timestamp: 1, evidence: { packetNumber: 1, layerOffset: 0 }, ...overrides
});

test('TCP reassembly rotates instances, dedupes evidence, and retransmits safely', () => {
  const reassembler = new TcpReassembler();
  const first = reassembler.add(segment({
    flags: 0x02, seq: 100, payload: Buffer.from('A'), flowId: 'flow-1', internalHost: '10.0.0.1'
  }));
  assert.equal(first.instance, 0);
  const retransmission = reassembler.add(segment({ flags: 0x02, seq: 100, payload: Buffer.from('A'), timestamp: 2 }));
  assert.equal(retransmission.instance, 0);
  const evidence = reassembler.pendingStreams()[0].evidence;
  assert.equal(evidence.length, 1, 'duplicate packet/layer evidence is stored once');
  assert.equal(reassembler.pendingStreams()[0].meta.flowId, 'flow-1');
  assert.equal(reassembler.pendingStreams()[0].meta.internalHost, '10.0.0.1');

  const second = reassembler.add(segment({
    flags: 0x02, seq: 500, payload: Buffer.alloc(0), packetNumber: 2, timestamp: 3
  }));
  assert.equal(second.instance, 1, 'a new SYN on an open stream starts a new instance');

  reassembler.add(segment({ flags: 0x11, seq: 501, packetNumber: 3, timestamp: 4 }));
  const third = reassembler.add(segment({ flags: 0x02, seq: 900, packetNumber: 4, timestamp: 5 }));
  assert.equal(third.instance, 2, 'a new SYN after FIN starts a new instance');

  const lateSyn = new TcpReassembler();
  lateSyn.add(segment({ seq: 10, payload: Buffer.from('x') }));
  const synAfterData = lateSyn.add(segment({ flags: 0x02, seq: 20 }));
  assert.equal(synAfterData.instance, 0);
  assert.equal(lateSyn.add(segment({ flags: 0x04, seq: 21 })).complete, true, 'RST closes the stream');
});

test('TCP overlap policies, buffering limits, eviction, and expiry are explicit', () => {
  const firstWins = new TcpReassembler();
  firstWins.add(segment({ seq: 100, payload: Buffer.from('ABCD') }));
  const firstResult = firstWins.add(segment({ seq: 102, payload: Buffer.from('XY') }));
  assert.equal(firstResult.data.toString(), 'ABCD');
  assert.equal(firstWins.events[0].type, 'OverlapDetected');
  assert.equal(firstWins.events[0].droppedBytes, 2);

  const lastWins = new TcpReassembler({ overlapPolicy: OverlapPolicy.LAST });
  lastWins.add(segment({ seq: 100, payload: Buffer.from('ABCD') }));
  assert.equal(lastWins.add(segment({ seq: 102, payload: Buffer.from('XY') })).data.toString(), 'ABXY');

  const identical = new TcpReassembler();
  identical.add(segment({ seq: 100, payload: Buffer.from('ABCD') }));
  identical.add(segment({ seq: 102, payload: Buffer.from('CD') }));
  assert.equal(identical.events.length, 0);

  const capped = new TcpReassembler({ maxStreamBuffer: 5 });
  capped.add(segment({ seq: 100, payload: Buffer.from('AAAA') }));
  const overLimit = capped.add(segment({ seq: 104, payload: Buffer.from('BB') }));
  assert.equal(overLimit.complete, false);
  assert.equal(overLimit.reason, 'memory limit exceeded');
  assert.equal(capped.completed[0].data.toString(), 'AAAA');

  const gapped = new TcpReassembler({ maxStreamBuffer: 4 });
  gapped.add(segment({ seq: 100, payload: Buffer.from('AA') }));
  assert.equal(gapped.add(segment({ seq: 200, payload: Buffer.from('BB') })).data.length, 0);

  const singleSlot = new TcpReassembler({ maxConcurrentStreams: 1 });
  singleSlot.add(segment({ seq: 1, payload: Buffer.from('a'), timestamp: 1 }));
  singleSlot.add(segment({
    srcPort: 40_001, seq: 1, payload: Buffer.from('b'), timestamp: 2, packetNumber: 2
  }));
  assert.equal(singleSlot.completed[0].reason, 'evicted: concurrent stream limit');
  assert.ok(singleSlot.events.some(event => event.type === 'Incomplete' && /evicted/.test(event.reason)));

  const noSlots = new TcpReassembler({ maxConcurrentStreams: 0 });
  const rejected = noSlots.add(segment({ seq: 1, payload: Buffer.from('a') }));
  assert.match(rejected.reason, /concurrent stream limit/);

  const expiring = new TcpReassembler({ streamTimeoutMs: 0 });
  expiring.add(segment({ seq: 1, payload: Buffer.from('a'), timestamp: 0 }));
  expiring.expire(1);
  assert.equal(expiring.completed[0].reason, 'timeout');

  const unfinished = new TcpReassembler();
  unfinished.add(segment({ seq: 1, payload: Buffer.from('a'), timestamp: 0 }));
  const all = unfinished.finalize();
  assert.equal(all.length, 1);
  assert.equal(all[0].complete, false);
  assert.ok(unfinished.events.some(event => event.reason === 'end of capture'));

  const closed = new TcpReassembler();
  closed.add(segment({ flags: 0x11, seq: 5 }));
  assert.equal(closed.pendingStreams()[0].reason, null);

  const wrapped = new TcpReassembler();
  wrapped.add(segment({ seq: 0xfffffffc, payload: Buffer.from('ABCD') }));
  const wrappedResult = wrapped.add(segment({ seq: 0, payload: Buffer.from('EFGH') }));
  assert.equal(wrappedResult.data.toString(), 'ABCDEFGH', 'sequence numbers wrap through zero');
});
