import { internalEndpoint } from './config.js';

const TCP_FIN = 0x01, TCP_SYN = 0x02, TCP_RST = 0x04, TCP_ACK = 0x10;

function pairKey(aIp, aPort, bIp, bPort) {
  const left = `${aIp}|${aPort}`;
  const right = `${bIp}|${bPort}`;
  return left <= right ? `${left}<>${right}` : `${right}<>${left}`;
}

function endpoint(value) {
  return `${value.ip}:${value.port}`;
}

function sortableFlowId(id) {
  const match = /^flow-(\d+)$/.exec(String(id ?? ''));
  return match ? Number(match[1]) : Number.MAX_SAFE_INTEGER;
}

/**
 * Tracks bidirectional connections while keeping one deterministic directional flow
 * (client -> server) for correlation. There is no wall-clock input; connection
 * instance changes are driven by observed SYN/FIN/RST flags and capture timestamps.
 */
export class FlowTracker {
  constructor(config = {}) {
    this.config = config;
    this.connections = new Map();
    this.flows = new Map();
    this.sequence = 0;
    this.timeoutUs = (config.streamTimeoutMs ?? 60_000) * 1000;
  }

  nextId() { return `flow-${++this.sequence}`; }

  createFlow(state, timestamp, evidenceRef) {
    const id = this.nextId();
    const flow = {
      id,
      srcIp: state.client.ip,
      srcPort: state.client.port,
      dstIp: state.server.ip,
      dstPort: state.server.port,
      protocol: state.protocol,
      internalHost: internalEndpoint(state.client.ip, state.server.ip, this.config),
      connectionInstance: state.instance,
      timestamp: timestamp ?? null,
      firstSeen: timestamp ?? null,
      lastSeen: timestamp ?? null,
      packetCount: 0,
      bytesSent: 0,
      bytesReceived: 0,
      sawSyn: Boolean(state.sawSyn),
      preexistingSynAck: Boolean(state.establishedBeforeCapture),
      establishedBeforeCapture: Boolean(state.establishedBeforeCapture),
      closed: false,
      packetNumbers: [],
      evidenceRefs: []
    };
    this.flows.set(id, flow);
    state.flowId = id;
    return flow;
  }

  touchFlow(flow, packet) {
    if (!flow) return;
    flow.packetCount++;
    if (packet.timestamp != null) {
      if (flow.firstSeen == null || packet.timestamp < flow.firstSeen) flow.firstSeen = packet.timestamp;
      if (flow.lastSeen == null || packet.timestamp > flow.lastSeen) flow.lastSeen = packet.timestamp;
    }
    if (packet.packetNumber != null && !flow.packetNumbers.includes(packet.packetNumber)) {
      flow.packetNumbers.push(packet.packetNumber);
    }
    if (packet.evidence && flow.evidenceRefs.length < 32) {
      const key = `${packet.evidence.packetNumber}|${packet.evidence.byteOffset}`;
      if (!flow.evidenceRefs.some(ref => `${ref.packetNumber}|${ref.byteOffset}` === key)) flow.evidenceRefs.push(packet.evidence);
    }
    const sentByClient = packet.srcIp === flow.srcIp && packet.srcPort === flow.srcPort;
    if (sentByClient) flow.bytesSent += packet.length ?? 0;
    else flow.bytesReceived += packet.length ?? 0;
  }

  observeTcp(packet) {
    const key = pairKey(packet.srcIp, packet.srcPort, packet.dstIp, packet.dstPort);
    let state = this.connections.get(key);
    const flags = packet.flags ?? 0;
    const syn = Boolean(flags & TCP_SYN);
    const ack = Boolean(flags & TCP_ACK);
    const synOnly = syn && !ack;
    const synAck = syn && ack;
    const retransmittedSyn = Boolean(state && synOnly && state.sawSyn
      && state.lastSynSeq === (packet.seq >>> 0)
      && state.client.ip === packet.srcIp && state.client.port === packet.srcPort);

    if (state && !retransmittedSyn && packet.timestamp != null && state.lastTimestamp != null
      && packet.timestamp - state.lastTimestamp > this.timeoutUs && !synOnly) {
      state = {
        ...state,
        instance: state.instance + 1,
        sawSyn: false,
        establishedBeforeCapture: true,
        closed: false,
        lastSynSeq: null,
        flowId: null
      };
      this.connections.set(key, state);
    }

    if (!state) {
      state = synAck
        ? {
            protocol: 'TCP', instance: 0, sawSyn: false, establishedBeforeCapture: true,
            closed: false, lastSynSeq: null, lastTimestamp: null, flowId: null,
            client: { ip: packet.dstIp, port: packet.dstPort },
            server: { ip: packet.srcIp, port: packet.srcPort }
          }
        : {
            protocol: 'TCP', instance: 0, sawSyn: Boolean(synOnly), establishedBeforeCapture: false,
            closed: false, lastSynSeq: synOnly ? packet.seq >>> 0 : null, lastTimestamp: null, flowId: null,
            client: { ip: packet.srcIp, port: packet.srcPort },
            server: { ip: packet.dstIp, port: packet.dstPort }
          };
      this.connections.set(key, state);
    } else if (synOnly && !retransmittedSyn && (state.sawSyn || state.closed)) {
      state = {
        ...state,
        instance: state.instance + 1,
        sawSyn: true,
        establishedBeforeCapture: false,
        closed: false,
        lastSynSeq: packet.seq >>> 0,
        flowId: null
      };
      this.connections.set(key, state);
    }

    if (synOnly && !retransmittedSyn) {
      state.sawSyn = true;
      state.lastSynSeq = packet.seq >>> 0;
      state.client = { ip: packet.srcIp, port: packet.srcPort };
      state.server = { ip: packet.dstIp, port: packet.dstPort };
    }
    if (flags & (TCP_FIN | TCP_RST)) state.closed = true;
    state.lastTimestamp = packet.timestamp ?? state.lastTimestamp;

    let flow = state.flowId ? this.flows.get(state.flowId) : null;
    if (!flow) flow = this.createFlow(state, packet.timestamp, packet.evidence);
    flow.closed = Boolean(state.closed);
    flow.sawSyn = Boolean(state.sawSyn);
    flow.preexistingSynAck = Boolean(state.establishedBeforeCapture);
    flow.establishedBeforeCapture = Boolean(state.establishedBeforeCapture);
    if (packet.timestamp != null) {
      if (flow.firstSeen == null || packet.timestamp < flow.firstSeen) flow.firstSeen = packet.timestamp;
      if (flow.lastSeen == null || packet.timestamp > flow.lastSeen) flow.lastSeen = packet.timestamp;
    }
    this.touchFlow(flow, packet);
    return { flow, clientToServer: packet.srcIp === flow.srcIp && packet.srcPort === flow.srcPort };
  }

  observeUdp(packet) {
    const key = pairKey(packet.srcIp, packet.srcPort, packet.dstIp, packet.dstPort);
    let state = this.connections.get(key);
    if (!state) {
      state = {
        protocol: 'UDP', instance: 0, sawSyn: false, establishedBeforeCapture: false,
        closed: false, lastTimestamp: packet.timestamp ?? null, flowId: null,
        client: { ip: packet.srcIp, port: packet.srcPort },
        server: { ip: packet.dstIp, port: packet.dstPort }
      };
      this.connections.set(key, state);
    }
    state.lastTimestamp = packet.timestamp ?? state.lastTimestamp;
    let flow = state.flowId ? this.flows.get(state.flowId) : null;
    if (!flow) flow = this.createFlow(state, packet.timestamp, packet.evidence);
    this.touchFlow(flow, packet);
    return { flow, clientToServer: packet.srcIp === flow.srcIp && packet.srcPort === flow.srcPort };
  }

  list() {
    return [...this.flows.values()].sort((a, b) => sortableFlowId(a.id) - sortableFlowId(b.id) || a.id.localeCompare(b.id));
  }

  get(id) { return this.flows.get(id) ?? null; }
}

export { endpoint, pairKey };
