import test from 'node:test';
import assert from 'node:assert/strict';
import { makeConfig } from '../src/config.js';
import { TcpReassembler } from '../src/reassembly.js';
import { unknownReason } from '../src/pipeline.js';

function database(mappings = [], dns = []) {
  const db = { mappings: new Map(), dns, findings: [] };
  mappings.forEach((mapping, index) => {
    db.mappings.set(`map-${index}`, {
      domain: { canonical: mapping.domain },
      ipAddress: mapping.ip
    });
  });
  return db;
}

/** Mirrors the pipeline's one-time index so both code paths can be compared. */
function indexesOf(db) {
  const mappingsByIp = new Map();
  for (const mapping of db.mappings.values()) {
    const names = mappingsByIp.get(mapping.ipAddress);
    if (names) names.add(mapping.domain.canonical);
    else mappingsByIp.set(mapping.ipAddress, new Set([mapping.domain.canonical]));
  }
  const answered = new Set();
  for (const observation of db.dns) {
    for (const record of observation.answerRecords ?? []) {
      if (record.rrType === 'A' || record.rrType === 'AAAA' || (!record.rrType && record.rdata)) {
        answered.add(record.rdata);
      }
    }
  }
  return { mappingsByIp, answered };
}

test('unknownReason keeps identical results with prebuilt indexes', () => {
  const config = makeConfig({ knownDohResolvers: ['8.8.8.8'] });
  const answer = (ip, rrType = 'A') => [{ answerRecords: [{ rrType, rdata: ip }] }];
  const flow = overrides => ({
    id: 'flow-1', srcPort: 50_000, dstPort: 443, dstIp: '203.0.113.1', ...overrides
  });

  const cases = [
    {
      name: 'shared destination IP',
      db: database([{ domain: 'a.test', ip: '203.0.113.10' }, { domain: 'b.test', ip: '203.0.113.10' }], answer('203.0.113.10')),
      flow: flow({ dstIp: '203.0.113.10' }),
      expected: 'shared IP'
    },
    {
      name: 'single answered name on a non-TLS port',
      db: database([{ domain: 'a.test', ip: '203.0.113.20' }], answer('203.0.113.20')),
      flow: flow({ dstIp: '203.0.113.20', dstPort: 80 }),
      expected: 'insufficient evidence'
    },
    {
      name: 'legacy answer record without rrType still counts',
      db: database([{ domain: 'a.test', ip: '203.0.113.21' }], answer('203.0.113.21', undefined)),
      flow: flow({ dstIp: '203.0.113.21', dstPort: 80 }),
      expected: 'insufficient evidence'
    },
    {
      name: 'unanswered non-TLS destination',
      db: database(),
      flow: flow({ dstIp: '203.0.113.22', dstPort: 80 }),
      expected: 'no DNS observed'
    },
    {
      name: 'unanswered TLS destination',
      db: database(),
      flow: flow({ dstIp: '203.0.113.23' }),
      expected: 'no SNI'
    },
    {
      name: 'answered TLS destination with a single name',
      db: database([{ domain: 'a.test', ip: '203.0.113.24' }], answer('203.0.113.24')),
      flow: flow({ dstIp: '203.0.113.24' }),
      expected: 'insufficient evidence'
    },
    {
      name: 'resolver flow',
      db: database(),
      flow: flow({ dstIp: '203.0.113.25', dstPort: 53 }),
      expected: 'resolver traffic'
    },
    {
      name: 'configured DoH resolver without an answer',
      db: database(),
      flow: flow({ dstIp: '8.8.8.8' }),
      expected: 'no SNI'
    }
  ];

  for (const item of cases) {
    assert.equal(unknownReason(item.flow, item.db, config, new Set()), item.expected, item.name);
    assert.equal(unknownReason(item.flow, item.db, config, new Set(), indexesOf(item.db)), item.expected, `${item.name} (indexed)`);
  }

  // Encrypted-DNS state is scoped to the specific flow id.
  const resolver = flow({ id: 'doh-flow', dstIp: '8.8.8.8' });
  assert.equal(unknownReason(resolver, database(), config, new Set(['doh-flow'])), 'encrypted DNS');
  assert.equal(unknownReason(resolver, database(), config, new Set(['doh-flow']), indexesOf(database())), 'encrypted DNS');
  assert.equal(unknownReason(flow({ id: 'other', dstIp: '8.8.8.8' }), database(), config, new Set(['doh-flow'])), 'no SNI');
});

test('stream snapshots derive coverage once per stream', () => {
  const reassembler = new TcpReassembler();
  let coverageCalls = 0;
  const original = reassembler.coverage.bind(reassembler);
  reassembler.coverage = stream => { coverageCalls += 1; return original(stream); };
  reassembler.add({
    srcIp: '10.0.0.1', dstIp: '10.0.0.2', srcPort: 1000, dstPort: 80,
    seq: 1, flags: 0x02, payload: Buffer.from('abc'), timestamp: 1, packetNumber: 1
  });
  const snapshots = reassembler.pendingStreams();
  assert.equal(snapshots.length, 1);
  assert.equal(snapshots[0].data.toString(), 'abc');
  assert.equal(coverageCalls, 1, 'snapshot must reuse its coverage result');
});

test('eviction selects the oldest stream and breaks ties deterministically', () => {
  const segment = (srcIp, timestamp, packetNumber) => ({
    srcIp, dstIp: '10.0.0.9', srcPort: 9000, dstPort: 80,
    seq: 1, flags: 0x02, payload: Buffer.from('x'), timestamp, packetNumber
  });

  const byAge = new TcpReassembler({ maxConcurrentStreams: 2 });
  byAge.add(segment('10.0.0.1', 1, 1));
  byAge.add(segment('10.0.0.2', 3, 2));
  byAge.add(segment('10.0.0.3', 4, 3));
  assert.equal(byAge.completed[0].key, '10.0.0.1:9000>10.0.0.9:80#0');

  const byKey = new TcpReassembler({ maxConcurrentStreams: 2 });
  byKey.add(segment('10.0.0.6', 5, 1));
  byKey.add(segment('10.0.0.5', 5, 2));
  byKey.add(segment('10.0.0.7', 6, 3));
  assert.equal(byKey.completed[0].key, '10.0.0.5:9000>10.0.0.9:80#0',
    'equal timestamps fall back to the lexicographically smaller key');
});

test('expiry removes every timed-out stream, not just the first', () => {
  const segment = (srcIp, packetNumber) => ({
    srcIp, dstIp: '10.0.0.9', srcPort: 9001, dstPort: 80,
    seq: 1, flags: 0x02, payload: Buffer.from('x'), timestamp: 0, packetNumber
  });
  const reassembler = new TcpReassembler({ streamTimeoutMs: 0 });
  reassembler.add(segment('10.0.0.1', 1));
  reassembler.add(segment('10.0.0.2', 2));
  reassembler.expire(1);
  assert.equal(reassembler.completed.length, 2);
  assert.ok(reassembler.completed.every(stream => stream.reason === 'timeout'));
});
