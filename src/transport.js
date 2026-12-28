import { parseError } from './models.js';

export function decodeUdp(bytes) {
  if (bytes.length < 8) return { error: parseError('UDP', 0, 'short UDP header', 'Truncated') };
  const srcPort = bytes.readUInt16BE(0);
  const dstPort = bytes.readUInt16BE(2);
  const length = bytes.readUInt16BE(4);
  if (length < 8) return { error: parseError('UDP', 0, 'invalid UDP length', 'Malformed') };
  const end = Math.min(bytes.length, length);
  return { srcPort, dstPort, length, payload: bytes.subarray(8, end), payloadOffset: 8 };
}

export function decodeTcp(bytes) {
  if (bytes.length < 20) return { error: parseError('TCP', 0, 'short TCP header', 'Truncated') };
  const srcPort = bytes.readUInt16BE(0);
  const dstPort = bytes.readUInt16BE(2);
  const seq = bytes.readUInt32BE(4);
  const ack = bytes.readUInt32BE(8);
  const dataOffset = (bytes[12] >> 4) * 4;
  if (dataOffset < 20 || dataOffset > bytes.length) return { error: parseError('TCP', 0, 'invalid TCP data offset', 'Malformed') };
  const flags = bytes[13];
  return {
    srcPort, dstPort, seq, ack, flags,
    syn: Boolean(flags & 0x02), ackFlag: Boolean(flags & 0x10),
    fin: Boolean(flags & 0x01), rst: Boolean(flags & 0x04),
    payload: bytes.subarray(dataOffset),
    payloadOffset: dataOffset
  };
}

export function transportName(protocol) {
  return ({ 1: 'ICMP', 6: 'TCP', 17: 'UDP', 58: 'ICMPv6' }[protocol] ?? `IP(${protocol})`);
}

export function protocolForPorts(srcPort, dstPort, transport) {
  if ([53, 5353, 5355].includes(srcPort) || [53, 5353, 5355].includes(dstPort)) return 'DNS';
  if (srcPort === 853 || dstPort === 853) return 'DoT';
  if (transport === 'UDP' && (srcPort === 443 || dstPort === 443)) return 'QUIC';
  if (srcPort === 80 || dstPort === 80) return 'HTTP';
  if (srcPort === 443 || dstPort === 443) return transport === 'TCP' ? 'TLS' : 'QUIC';
  return transport;
}
