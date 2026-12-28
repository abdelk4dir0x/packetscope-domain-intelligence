import test from 'node:test';import assert from 'node:assert/strict';import { tlsClientHello,httpRequest,h2Headers } from '../src/generator.js';import { extractTls,extractHttp } from '../src/extractors.js';import { DomainDB } from '../src/db.js';
const meta={srcIp:'10.0.0.1',srcPort:111,dstIp:'1.2.3.4',dstPort:443,timestamp:1,packetNumber:1,evidence:{packetNumber:1,byteOffset:2,captureTimestamp:3}};
test('TLS and HTTP extract direct host evidence',()=>{assert.equal(extractTls(tlsClientHello({sni:'ExAmPle.com'}),meta).sni.name,'ExAmPle.com');assert.equal(extractHttp(httpRequest('example.com'),meta).hostValue,'example.com');assert.equal(extractHttp(h2Headers('h2.example'),meta).hostValue,'h2.example');});
test('DomainDB checks evidence integrity and indexes records',()=>{const db=new DomainDB([{packetNumber:1,byteOffset:2,captureTimestamp:3}]);const x=db.insertMapping({domain:{canonical:'example.com',original:'Example.com'},ipAddress:'1.2.3.4',evidenceSourceType:'DNS_A',firstSeen:1,lastSeen:1,evidenceRefs:[meta.evidence]});assert.equal(db.queryByIp('1.2.3.4')[0],x);assert.throws(()=>db.insertMapping({domain:x.domain,ipAddress:'1',evidenceSourceType:'DNS_A',firstSeen:1,lastSeen:1,evidenceRefs:[{packetNumber:9}]}));});

test('DomainDB merges repeated evidence incrementally and rebuilds after mutation', () => {
  const refs = Array.from({ length: 2000 }, (_, index) => ({
    packetNumber: index + 1, byteOffset: 0, captureTimestamp: index
  }));
  const db = new DomainDB(refs.map(ref => ({ ...ref })));
  const base = {
    domain: { canonical: 'many-refs.example', original: 'many-refs.example' },
    ipAddress: '203.0.113.77', evidenceSourceType: 'DNS_A', firstSeen: 1, lastSeen: 1,
    internalHosts: ['10.0.0.1'], observationsUsed: ['dns-1']
  };
  const record = db.insertMapping({ ...base, evidenceRefs: refs });
  assert.equal(record.evidenceRefs.length, 2000);
  for (let i = 0; i < 100; i += 1) {
    assert.equal(db.insertMapping({ ...base, evidenceRefs: [refs[0], refs[1999]] }), record);
  }
  assert.equal(record.evidenceRefs.length, 2000, 'existing refs are not duplicated');
  assert.deepEqual(record.internalHosts, ['10.0.0.1']);
  assert.deepEqual(record.observationsUsed, ['dns-1']);

  record.evidenceRefs.length = 0;
  db.insertMapping({ ...base, evidenceRefs: [refs[5]] });
  assert.deepEqual(record.evidenceRefs, [refs[5]]);
});
