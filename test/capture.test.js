import test from 'node:test'; import assert from 'node:assert/strict'; import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs'; import { join } from 'node:path'; import { tmpdir } from 'node:os'; import { ethernet, ipv4, sll, writePcap, writePcapng } from '../src/generator.js'; import { decodeIp, decodeLink, readCapture, readCaptureBytes } from '../src/capture.js';
test('reads PCAP and preserves packet evidence metadata',()=>{const d=mkdtempSync(join(tmpdir(),'ps-')), p=join(d,'a.pcap');writePcap(p,[ethernet(ipv4(Buffer.from('x')))]);const r=readCapture(p);assert.equal(r.packets.length,1);assert.equal(r.packets[0].packetNumber,1);assert.equal(r.errors.length,0);assert.equal(decodeIp(r.packets[0]).version,4);});
test('reads PCAPNG timestamp resolution and SPB null timestamp',()=>{const d=mkdtempSync(join(tmpdir(),'ps-')), p=join(d,'a.pcapng');writePcapng(p,[{bytes:ethernet(ipv4(Buffer.from('x'))),timestamp:7_000_000},{bytes:Buffer.from('x'),simple:true}],[{linkType:1,tsresol:6}]);const r=readCapture(p);assert.equal(r.packets.length,2);assert.equal(r.packets[0].captureTimestamp,7000000);assert.equal(r.packets[1].captureTimestamp,null);});
test('PCAPNG interfaces decode each packet with its own link type',()=>{
  const d=mkdtempSync(join(tmpdir(),'ps-')), p=join(d,'multi.pcapng');
  writePcapng(p,[
    {bytes:ethernet(ipv4(Buffer.from('e'))),interfaceIndex:0,timestamp:1_000_000},
    {bytes:sll(ipv4(Buffer.from('s'))),interfaceIndex:1,timestamp:2_000_000}
  ],[{linkType:1,tsresol:6},{linkType:113,tsresol:6}]);
  const r=readCapture(p);
  assert.deepEqual(r.packets.map(packet=>packet.linkType),['Ethernet','SLL']);
  assert.deepEqual(r.packets.map(packet=>decodeIp(packet).version),[4,4]);
});
test('VLAN tags are stripped before IP decoding and captures are not modified',()=>{
  const d=mkdtempSync(join(tmpdir(),'ps-')), p=join(d,'vlan.pcap');
  writePcap(p,[ethernet(ipv4(Buffer.from('v')),0x0800,100)]);
  const before=readFileSync(p);
  const r=readCapture(p);
  assert.equal(r.packets.length,1);
  assert.equal(decodeLink(r.packets[0]).etherType,0x0800);
  assert.equal(decodeIp(r.packets[0]).version,4);
  assert.deepEqual(readFileSync(p),before,'capture bytes are unchanged');
});
test('robustness property: 100 arbitrary byte inputs return structured result',()=>{for(let n=0;n<100;n++){const b=Buffer.alloc(n);if(n)b.fill(n);const r=readCaptureBytes(b,{maxPacketAlloc:32});assert.ok(Array.isArray(r.packets)&&Array.isArray(r.errors));}});
