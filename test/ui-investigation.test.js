import test from 'node:test';import assert from 'node:assert/strict';import { DomainDB } from '../src/db.js';import { communicationIntelligence,glossary,investigationPage } from '../src/ui.js';
test('investigation view preserves per-flow confidence rows and pivot route',()=>{const db=new DomainDB([]);db.mappings.set('x',{domain:{canonical:'a.com',original:'a.com'},ipAddress:'1.1.1.1'});db.flowAttributions=[{domain:{canonical:'a.com'},internalHost:'10.0.0.1',confidenceClass:'Strong_Correlation',evidenceSourceType:'DNS_A'},{domain:{canonical:'a.com'},internalHost:'10.0.0.2',confidenceClass:'Weak_Correlation',evidenceSourceType:'DNS_A'}];const p=investigationPage(db,'a.com');assert.equal(p.flowAttributions.length,2);assert.equal(p.navigation.showPackets.domain,'a.com');});
test('communication and glossary views are available',()=>{const db=new DomainDB([]);db.flowAttributions=[{internalHost:'10.0.0.1',domain:{canonical:'a.com'},evidenceSourceType:'TLS_SNI'}];assert.equal(communicationIntelligence(db,[])[0].domains[0].domain.canonical,'a.com');assert.match(glossary.SNI,/Server/);});
test('communication intelligence omits blank domains from unverified attributions',()=>{
  const db=new DomainDB([]);
  db.flowAttributions=[
    {internalHost:'10.0.0.1',domain:null,confidenceClass:'Unverified',evidenceSourceType:'None',unknownReason:'no domain evidence'},
    {internalHost:'10.0.0.1',domain:{canonical:'a.com',original:'a.com'},confidenceClass:'Strong_Correlation',evidenceSourceType:'DNS_A'},
    {internalHost:'10.0.0.2',domain:null,confidenceClass:'Unverified',evidenceSourceType:'None'}
  ];
  const hosts=communicationIntelligence(db,[]);
  assert.deepEqual(hosts.map(host=>host.ipAddress),['10.0.0.1'],'an attribution with no host or domain must not create an empty host');
  assert.deepEqual(hosts[0].domains.map(entry=>entry.domain.canonical),['a.com']);
  assert.equal(hosts[0].navigation.domains.length,1);
});

