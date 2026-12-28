import { closeSync, openSync, readSync, statSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { basename } from 'node:path';
import { decodeIp, readCapture, readCaptureBytes } from './capture.js';
import { isValidCidr, makeConfig, publicAnalysisConfig } from './config.js';
import { correlate } from './correlation.js';
import { DomainDB } from './db.js';
import { detect, ruleStatuses } from './detection.js';
import { assertCaptureSize } from './limits.js';
import { DnsExtractor } from './dns.js';
import { ConfidenceClass, evidence, finding, parseError, Severity } from './models.js';
import { parseFtp } from './ftp.js';
import { parseSmtp, summarizeSmtp } from './smtp.js';
import { parseIrc, summarizeIrc } from './irc.js';
import { FileHasher } from './files.js';
import { readKeyLog, keyLogSummary } from './keylog.js';
import { decryptFlow } from './tls-decrypt.js';
import { QuicExtractor } from './quic.js';
import { FragmentReassembler, TcpReassembler } from './reassembly.js';
import { extractHttpAll, extractHttpResponses, findHttpRequestStart } from './http.js';
import { extractTls } from './tls.js';
import { buildStoryline } from './storyline.js';
import { FlowTracker } from './flows.js';
import { decodeTcp, decodeUdp, transportName } from './transport.js';
import { TOOL_VERSION } from './version.js';

const HTTP_PORTS = new Set([80, 8080, 8000, 8001, 8081, 3128]);
const TLS_PORTS = new Set([443, 853, 8443]);
const QUIC_PORTS = new Set([443]);
const DNS_PORTS = new Set([53, 5353, 5355]);
const FTP_PORTS = new Set([20, 21]);
const SMTP_PORTS = new Set([25, 465, 587]);
const IRC_PORTS = new Set([6667, 6697, 7000]);
const H2_PREFACE = Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n', 'latin1');

const confidenceRank = {
  [ConfidenceClass.DIRECT]: 0,
  [ConfidenceClass.STRONG]: 1,
  [ConfidenceClass.WEAK]: 2,
  [ConfidenceClass.UNVERIFIED]: 3
};

function appProtocol(srcPort, dstPort, transport) {
  if (srcPort === 5353 || dstPort === 5353) return 'mDNS';
  if (srcPort === 5355 || dstPort === 5355) return 'LLMNR';
  if (DNS_PORTS.has(srcPort) || DNS_PORTS.has(dstPort)) return 'DNS';
  if (srcPort === 853 || dstPort === 853) return 'DoT';
  if (FTP_PORTS.has(srcPort) || FTP_PORTS.has(dstPort)) return 'FTP';
  if (SMTP_PORTS.has(srcPort) || SMTP_PORTS.has(dstPort)) return 'SMTP';
  if (IRC_PORTS.has(srcPort) || IRC_PORTS.has(dstPort)) return 'IRC';
  if (transport === 'UDP' && (QUIC_PORTS.has(srcPort) || QUIC_PORTS.has(dstPort))) return 'QUIC';
  if (HTTP_PORTS.has(srcPort) || HTTP_PORTS.has(dstPort)) return 'HTTP';
  if (transport === 'TCP' && (TLS_PORTS.has(srcPort) || TLS_PORTS.has(dstPort))) return 'TLS';
  return transport;
}

/** Stream a capture through SHA-256 without holding the whole file in memory. */
function sha256File(path) {
  const hash = createHash('sha256');
  let descriptor;
  try {
    descriptor = openSync(path, 'r');
    const buffer = Buffer.alloc(64 * 1024);
    for (;;) {
      const bytes = readSync(descriptor, buffer, 0, buffer.length, null);
      if (!bytes) break;
      hash.update(buffer.subarray(0, bytes));
    }
    return hash.digest('hex');
  } catch {
    return null;
  } finally {
    if (descriptor !== undefined) {
      try { closeSync(descriptor); } catch { /* ignore close races */ }
    }
  }
}

function looksLikeTls(data) {
  return data.length >= 3 && data[0] === 0x16 && data[1] === 0x03 && data[2] <= 0x04;
}
function looksLikeHttp(data) {
  if (data.length >= H2_PREFACE.length && data.subarray(0, H2_PREFACE.length).equals(H2_PREFACE)) return true;
  if (data.length < 5) return false;
  return findHttpRequestStart(data.subarray(0, Math.min(data.length, 65_536)).toString('latin1')) >= 0;
}

function safeDecode(packet) {
  try {
    return decodeIp(packet, { allowNonIp: true });
  } catch (error) {
    return { error: parseError('IP', 0, error.message, 'Malformed') };
  }
}

function baseRow(packet, values = {}) {
  return {
    packetNumber: packet.packetNumber,
    timestamp: packet.captureTimestamp,
    srcIp: null, srcPort: null, dstIp: null, dstPort: null,
    protocol: 'Unknown', transport: null,
    length: packet.originalLength ?? packet.capturedLength ?? 0,
    capturedLength: packet.capturedLength ?? 0,
    srcHostname: null, dstHostname: null,
    domain: null, domainConfidence: null, evidenceType: null, domainUnknownReason: null,
    internalHost: null, flowId: null, connectionInstance: 0,
    fragment: false, truncated: false, parseError: null,
    evidence: evidence(packet, 0, packet.capturedLength ?? 0),
    ...values
  };
}

function addError(errors, error, packet) {
  if (!error) return;
  errors.push({ ...error, packetNumber: packet?.packetNumber ?? error.packetNumber ?? null });
}

function unknownReason(flow, db, config, encryptedFlowIds = null, indexes = null) {
  if (!flow) return 'missing packets';
  if (flow.captureTruncated) return 'missing packets';
  // Encrypted-DNS status belongs to a specific flow. Looking at any global
  // dot-likely/doh-likely finding labelled every unknown packet, including
  // plain port-53 DNS, as "encrypted DNS".
  const encryptedFlows = encryptedFlowIds ?? new Set((db.findings ?? [])
    .filter(item => ['dot-likely', 'doh-likely'].includes(item.ruleId))
    .map(item => String(item.id).slice(String(item.ruleId).length + 1)));
  const encrypted = encryptedFlows.has(String(flow.id));
  if (flow.dstPort === 853 || flow.srcPort === 853) {
    return encrypted ? 'encrypted DNS' : 'insufficient evidence';
  }
  if ([flow.srcPort, flow.dstPort].some(port => port === 53 || port === 5353 || port === 5355)) {
    // The queried name is visible as evidence, but it is not the destination
    // domain of the resolver flow itself.
    return 'resolver traffic';
  }
  // Without the prebuilt index this is O(mappings + dns) per call, which turns
  // the packet-row pass quadratic on large captures. The pipeline builds the
  // indexes once and passes them in.
  const index = indexes ?? buildUnknownReasonIndexes(db);
  const domains = index.mappingsByIp.get(flow.dstIp);
  if (domains && domains.size > 1) return 'shared IP';
  const dnsAnswers = index.answered.has(flow.dstIp);
  if (flow.dstPort === 443 || (config.knownDohResolvers ?? []).map(String).includes(String(flow.dstIp))) {
    if (encrypted) return 'encrypted DNS';
    if (!dnsAnswers) return 'no SNI';
  }
  if (!dnsAnswers) return 'no DNS observed';
  return 'insufficient evidence';
}

/** Build the destination-IP lookups used by unknownReason exactly once. */
function buildUnknownReasonIndexes(db) {
  const mappingsByIp = new Map();
  for (const mapping of db.mappings.values()) {
    const name = mapping.domain?.canonical;
    if (!name) continue;
    const names = mappingsByIp.get(mapping.ipAddress);
    if (names) names.add(name);
    else mappingsByIp.set(mapping.ipAddress, new Set([name]));
  }
  const answered = new Set();
  for (const observation of db.dns ?? []) {
    for (const record of observation.answerRecords ?? []) {
      if (record.rrType === 'A' || record.rrType === 'AAAA' || (!record.rrType && record.rdata)) {
        answered.add(record.rdata);
      }
    }
  }
  return { mappingsByIp, answered };
}

function processCapture(capture, config, options = {}) {
  const db = new DomainDB(capture.packets, config);
  db.analysis = {
    toolVersion: TOOL_VERSION,
    captureFileName: capture.source?.name ?? options.sourceName ?? null,
    captureSha256: capture.source?.sha256 ?? options.captureSha256 ?? null,
    config: publicAnalysisConfig(config),
    rules: ruleStatuses(config)
  };
  const errors = [...capture.errors];
  for (const cidr of config.internalCIDR ?? []) {
    if (!isValidCidr(cidr)) addError(errors, parseError('Configuration', 0, `invalid internal CIDR ${cidr}`, 'ConfigError'));
  }
  const progress = options.onProgress ?? config.onProgress ?? null;
  const total = capture.packets.length;
  const report = (phase, current, extra = {}) => {
    if (typeof progress === 'function') progress({ phase, current, total, ...extra });
  };

  const dns = new DnsExtractor(config);
  const quic = new QuicExtractor(config);
  const fragments = new FragmentReassembler(config);
  const tcp = new TcpReassembler({ ...config, lazyData: true });
  const tracker = new FlowTracker(config);
  const tlsObservations = [];
  const httpObservations = [];
  const httpResponses = [];
  const protocolObservations = [];
  const pendingFtpFiles = new Map();
  const pendingHttpFiles = new Map();
  const fileHasher = new FileHasher(config);
  const keyLog = readKeyLog(config.keyLogFilePath);
  const decryptionRecords = [];
  const streamsByFlow = new Map();
  const httpOptions = { excerptChars: config.storylineMessageExcerpts ? 80 : 0 };
  const packetRows = [];
  const expireIntervalUs = Math.max(1_000_000, ((config.streamTimeoutMs ?? 60_000) * 1000) / 10);
  let lastExpiryTime = null;
  let latestTimestamp = null;
  const stats = () => ({
    dnsObservations: dns.observations.length,
    domainRecords: db.mappings.size,
    errors: errors.length,
    flows: tracker.flows.size
  });
  report('packets', 0, stats());

  for (let index = 0; index < capture.packets.length; index++) {
    const packet = capture.packets[index];
    if (index > 0 && index % 1000 === 0) report('packets', index, stats());
    const decoded = safeDecode(packet);
    if (decoded.skipped) {
      packetRows.push(baseRow(packet, {
        protocol: decoded.etherType === 0x0806 ? 'ARP' : 'Non-IP',
        transport: null,
        skipped: true,
        skipReason: decoded.reason
      }));
      continue;
    }
    if (decoded.error) {
      addError(errors, decoded.error, packet);
      packetRows.push(baseRow(packet, { parseError: decoded.error.code ?? 'Malformed', transport: null }));
      continue;
    }
    let ip = decoded;
    let fragmentIncomplete = false;
    if (ip.mf || ip.fragmentOffset) {
      const assembled = fragments.add(ip, packet.captureTimestamp ?? 0, packet.packetNumber);
      if (!assembled?.complete) {
        fragmentIncomplete = true;
        packetRows.push(baseRow(packet, {
          srcIp: ip.src, dstIp: ip.dst, protocol: transportName(ip.protocol),
          transport: transportName(ip.protocol), fragment: true
        }));
        continue;
      }
      ip = { ...ip, payload: assembled.payload, mf: false, fragmentOffset: 0 };
    }

    const transport = transportName(ip.protocol);
    if (ip.protocol === 17) {
      const udp = decodeUdp(ip.payload);
      if (udp.error) {
        addError(errors, udp.error, packet);
        packetRows.push(baseRow(packet, { srcIp: ip.src, dstIp: ip.dst, protocol: 'UDP', transport: 'UDP', parseError: udp.error.code }));
        continue;
      }
      const payloadOffset = ip.payloadOffset + 8;
      const ref = evidence(packet, payloadOffset, udp.payload.length);
      const meta = {
        srcIp: ip.src, dstIp: ip.dst, srcPort: udp.srcPort, dstPort: udp.dstPort,
        timestamp: packet.captureTimestamp, packetNumber: packet.packetNumber,
        byteOffset: packet.byteOffset, connectionInstance: 0, evidence: ref
      };
      const observed = tracker.observeUdp({
        srcIp: ip.src, dstIp: ip.dst, srcPort: udp.srcPort, dstPort: udp.dstPort,
        timestamp: packet.captureTimestamp, packetNumber: packet.packetNumber,
        length: packet.capturedLength, evidence: ref
      });
      meta.flowId = observed.flow.id;
      meta.internalHost = observed.flow.internalHost;
      meta.connectionInstance = observed.flow.connectionInstance;
      if (DNS_PORTS.has(udp.srcPort) || DNS_PORTS.has(udp.dstPort)) dns.parse(udp.payload, meta);
      if (QUIC_PORTS.has(udp.srcPort) || QUIC_PORTS.has(udp.dstPort)) {
        const observation = quic.add(udp.payload, meta);
        if (observation?.flowId == null && observation) observation.flowId = observed.flow.id;
      }
      packetRows.push(baseRow(packet, {
        srcIp: ip.src, dstIp: ip.dst, srcPort: udp.srcPort, dstPort: udp.dstPort,
        protocol: appProtocol(udp.srcPort, udp.dstPort, 'UDP'), transport: 'UDP',
        internalHost: observed.flow.internalHost, flowId: observed.flow.id,
        connectionInstance: observed.flow.connectionInstance, fragment: fragmentIncomplete,
        truncated: Boolean(ip.truncated)
      }));
      continue;
    }

    if (ip.protocol === 6) {
      const tcpHeader = decodeTcp(ip.payload);
      if (tcpHeader.error) {
        addError(errors, tcpHeader.error, packet);
        packetRows.push(baseRow(packet, { srcIp: ip.src, dstIp: ip.dst, protocol: 'TCP', transport: 'TCP', parseError: tcpHeader.error.code }));
        continue;
      }
      const payloadOffset = ip.payloadOffset + tcpHeader.payloadOffset;
      const ref = evidence(packet, payloadOffset, tcpHeader.payload.length);
      const observed = tracker.observeTcp({
        srcIp: ip.src, dstIp: ip.dst, srcPort: tcpHeader.srcPort, dstPort: tcpHeader.dstPort,
        seq: tcpHeader.seq, flags: tcpHeader.flags, timestamp: packet.captureTimestamp,
        packetNumber: packet.packetNumber, length: packet.capturedLength, evidence: ref
      });
      tcp.add({
        srcIp: ip.src, dstIp: ip.dst, srcPort: tcpHeader.srcPort, dstPort: tcpHeader.dstPort,
        seq: tcpHeader.seq, flags: tcpHeader.flags, payload: tcpHeader.payload,
        timestamp: packet.captureTimestamp, packetNumber: packet.packetNumber,
        evidence: ref, connectionInstance: observed.flow.connectionInstance,
        flowId: observed.flow.id, internalHost: observed.flow.internalHost,
        truncated: Boolean(ip.truncated)
      });
      packetRows.push(baseRow(packet, {
        srcIp: ip.src, dstIp: ip.dst, srcPort: tcpHeader.srcPort, dstPort: tcpHeader.dstPort,
        protocol: appProtocol(tcpHeader.srcPort, tcpHeader.dstPort, 'TCP'), transport: 'TCP',
        internalHost: observed.flow.internalHost, flowId: observed.flow.id,
        connectionInstance: observed.flow.connectionInstance, fragment: fragmentIncomplete,
        truncated: Boolean(ip.truncated)
      }));
      if (packet.captureTimestamp != null) {
        latestTimestamp = packet.captureTimestamp;
        if (lastExpiryTime == null || packet.captureTimestamp - lastExpiryTime >= expireIntervalUs) {
          fragments.expire(packet.captureTimestamp);
          tcp.expire(packet.captureTimestamp);
          lastExpiryTime = packet.captureTimestamp;
        }
      }
      continue;
    }

    packetRows.push(baseRow(packet, {
      srcIp: ip.src, dstIp: ip.dst, protocol: transport, transport,
      fragment: fragmentIncomplete, truncated: Boolean(ip.truncated)
    }));
  }

  report('reassembly', total, stats());
  // Expire against the final capture timestamp so throttled expiry cannot
  // turn a timed-out stream into an "end of capture" stream.
  if (latestTimestamp != null) {
    fragments.expire(latestTimestamp);
    tcp.expire(latestTimestamp);
  }
  fragments.flush();
  const streams = tcp.finalize();
  for (const stream of streams) {
    if (!stream.data?.length) continue;
    const flow = stream.meta.flowId ? tracker.get(stream.meta.flowId) : null;
    const firstEvidence = stream.evidence?.[0] ?? null;
    const meta = {
      ...stream.meta,
      timestamp: stream.firstTimestamp,
      packetNumber: firstEvidence?.packetNumber ?? null,
      byteOffset: firstEvidence?.byteOffset ?? 0,
      evidence: stream.evidence ?? [],
      connectionInstance: flow?.connectionInstance ?? stream.meta.connectionInstance ?? 0,
      flowId: flow?.id ?? stream.meta.flowId ?? null,
      internalHost: flow?.internalHost ?? stream.meta.internalHost ?? null
    };
    const data = stream.data;
    if (meta.flowId) {
      if (!streamsByFlow.has(meta.flowId)) streamsByFlow.set(meta.flowId, { client: [], server: [] });
      const pair = streamsByFlow.get(meta.flowId);
      const toServer = TLS_PORTS.has(meta.dstPort) || (meta.dstPort === 443 && meta.protocol === 'TCP');
      pair[toServer ? 'client' : 'server'].push({ data, meta });
    }
    if (stream.meta.srcPort === 53 || stream.meta.dstPort === 53) {
      dns.parseStream(data, meta);
    }
    const isTls = TLS_PORTS.has(stream.meta.srcPort) || TLS_PORTS.has(stream.meta.dstPort) || looksLikeTls(data);
    if (isTls) {
      const observation = extractTls(data, meta, config);
      if (observation?.error) addError(errors, observation.error, null);
      else if (observation) tlsObservations.push(observation);
    }
    const isHttp = HTTP_PORTS.has(stream.meta.srcPort) || HTTP_PORTS.has(stream.meta.dstPort) || looksLikeHttp(data);
    let streamResponses = [];
    let streamRequests = [];
    if (isHttp) {
      streamRequests = extractHttpAll(data, meta, httpOptions);
      for (const observation of streamRequests) {
        if (observation.error) addError(errors, observation.error, null);
        else httpObservations.push(observation);
      }
      streamResponses = extractHttpResponses(data, meta);
      for (const response of streamResponses) httpResponses.push(response);
      for (const item of streamRequests) {
        if (!item.path) continue;
        const name = String(item.path).split('?')[0].split('/').filter(Boolean).slice(-1)[0] ?? null;
        if (name) pendingHttpFiles.set(`${meta.srcIp}|${meta.dstIp}`, name);
      }
    }

    // Phase B: metadata-only protocol observation for cleartext control streams.
    const addProtocolObservations = observations => {
      for (const observation of observations) {
        observation.flowId = meta.flowId ?? null;
        observation.internalHost = meta.internalHost ?? null;
        protocolObservations.push(observation);
      }
    };
    if (FTP_PORTS.has(stream.meta.srcPort) || FTP_PORTS.has(stream.meta.dstPort)) {
      const ftpObservations = parseFtp(data, meta);
      for (const observation of ftpObservations) {
        if (observation.fileName) {
          pendingFtpFiles.set(`${meta.srcIp}|${meta.dstIp}`, observation.fileName);
          pendingFtpFiles.set(`${meta.dstIp}|${meta.srcIp}`, observation.fileName);
        }
      }
      addProtocolObservations(ftpObservations);
    }
    if (SMTP_PORTS.has(stream.meta.srcPort) || SMTP_PORTS.has(stream.meta.dstPort)) {
      addProtocolObservations(parseSmtp(data, meta));
    }
    if (IRC_PORTS.has(stream.meta.srcPort) || IRC_PORTS.has(stream.meta.dstPort)) {
      addProtocolObservations(parseIrc(data, meta, httpOptions));
    }

    // Hash only streams that are actually file transfers: FTP data channels and
    // HTTP responses carrying downloadable content types.
    const ftpData = stream.meta.srcPort === 20 || stream.meta.dstPort === 20;
    const downloadContent = streamResponses.some(response =>
      /^(?:application\/(?:octet-stream|zip|pdf|msdownload|x-)|image\/|audio\/|video\/)/i.test(String(response.contentType ?? '')));
    if (ftpData || (isHttp && HTTP_PORTS.has(stream.meta.srcPort) && downloadContent)) {
      const lastRequest = [...streamRequests].reverse().find(item => item.path);
      const serverIsSource = ftpData || HTTP_PORTS.has(stream.meta.srcPort);
      const clientIp = serverIsSource ? stream.meta.dstIp : stream.meta.srcIp;
      const serverIp = serverIsSource ? stream.meta.srcIp : stream.meta.dstIp;
      const fileName = ftpData
        ? pendingFtpFiles.get(`${clientIp}|${serverIp}`) ?? pendingFtpFiles.get(`${serverIp}|${clientIp}`) ?? null
        : lastRequest
          ? String(lastRequest.path).split('?')[0].split('/').filter(Boolean).slice(-1)[0] ?? null
          : pendingHttpFiles.get(`${clientIp}|${serverIp}`) ?? null;
      let hashBytes = data;
      if (!ftpData && streamResponses.length) {
        const headerEnd = data.indexOf('\r\n\r\n');
        if (headerEnd >= 0) hashBytes = data.subarray(headerEnd + 4);
      }
      fileHasher.add(
        `${meta.flowId ?? 'flow'}|${meta.connectionInstance ?? 0}|${stream.meta.srcPort}`,
        hashBytes,
        meta,
        {
          complete: stream.complete !== false && !stream.reason,
          source: ftpData ? 'ftp-data' : 'http-download',
          direction: 'received',
          fileName,
          contentType: streamResponses[0]?.contentType ?? null,
          expectedSize: streamResponses.find(item => Number.isFinite(item.contentLength))?.contentLength ?? null
        }
      );
    }
  }

  // Phase C: decrypt TLS streams when a local NSS key log has matching secrets.
  for (const observation of tlsObservations) {
    if (!keyLog.secrets.size) {
      if (observation.alpnValues?.includes('h2')
        && (observation.sni?.kind === 'Present' || observation.parseStatus?.kind === 'Partial')) {
        db.createNote(`flow:${observation.flowId ?? 'unknown'}`,
          'HTTP/2 over TLS, :authority not available without key log',
          observation.captureTimestamp ?? 0);
      }
      continue;
    }
    const pair = streamsByFlow.get(observation.flowId);
    const record = {
      id: `decrypt-${observation.id}`,
      flowId: observation.flowId ?? null,
      tlsVersion: observation.tlsVersionLabel ?? null,
      status: 'Unavailable',
      method: null,
      decryptedBytes: 0,
      httpObservationCount: 0,
      reason: 'no key log or matching ClientHello random'
    };
    if (pair && observation.clientRandom && keyLog.secrets.has(observation.clientRandom.toLowerCase())) {
      const clientBytes = Buffer.concat(pair.client.map(item => item.data));
      const serverBytes = Buffer.concat(pair.server.map(item => item.data));
      const result = decryptFlow({
        clientBytes, serverBytes,
        secrets: keyLog.secrets,
        clientRandom: observation.clientRandom
      });
      record.status = result.status;
      record.method = result.method ?? null;
      record.tlsVersion = result.tlsVersion ?? record.tlsVersion;
      record.reason = result.reason ?? null;
      record.decryptedBytes = (result.clientPlaintext?.length ?? 0) + (result.serverPlaintext?.length ?? 0);
      if (result.clientPlaintext?.length) {
        const refs = pair.client.flatMap(item => item.meta.evidence ?? []);
        const meta = {
          srcIp: observation.srcIp, srcPort: observation.srcPort,
          dstIp: observation.dstIp, dstPort: observation.dstPort,
          connectionInstance: observation.connectionInstance ?? 0,
          timestamp: observation.captureTimestamp,
          packetNumber: refs[0]?.packetNumber ?? null,
          evidence: refs
        };
        const decryptedRequests = extractHttpAll(result.clientPlaintext, meta, {
          assumeH2: observation.alpnValues?.includes('h2'), decrypted: true
        });
        for (const item of decryptedRequests) {
          if (item.error) continue;
          item.source = 'tls-decrypted';
          item.tlsFlowId = observation.flowId ?? null;
          item.decryptionStatus = result.status;
          httpObservations.push(item);
        }
        record.httpObservationCount = decryptedRequests.filter(item => !item.error).length;
      }
      if (result.serverPlaintext?.length && !observation.alpnValues?.includes('h2')) {
        const refs = pair.server.flatMap(item => item.meta.evidence ?? []);
        const meta = {
          srcIp: observation.dstIp, srcPort: observation.dstPort,
          dstIp: observation.srcIp, dstPort: observation.srcPort,
          connectionInstance: observation.connectionInstance ?? 0,
          timestamp: observation.captureTimestamp,
          evidence: refs
        };
        for (const response of extractHttpResponses(result.serverPlaintext, meta)) httpResponses.push(response);
      }
      observation.decryption = {
        status: result.status, method: result.method ?? null,
        decryptedBytes: record.decryptedBytes, httpObservationCount: record.httpObservationCount
      };
    } else if (observation.alpnValues?.includes('h2')
      && (observation.sni?.kind === 'Present' || observation.parseStatus?.kind === 'Partial')) {
      db.createNote(`flow:${observation.flowId ?? 'unknown'}`,
        'HTTP/2 over TLS, :authority not available without key log',
        observation.captureTimestamp ?? 0);
    }
    decryptionRecords.push(record);
  }

  dns.finalize();
  for (const error of dns.errors) addError(errors, error, null);
  for (const error of quic.errors) addError(errors, error, null);

  const quicObservations = quic.observations;
  for (const observation of quicObservations) {
    if (observation.alpnValues?.includes('h3')) {
      db.createNote(`flow:${observation.id}`,
        'HTTP/3 over QUIC, :authority unavailable without key log',
        observation.captureTimestamp ?? 0);
    }
  }
  const combinedTls = [...tlsObservations, ...quicObservations];

  db.dns = dns.observations;
  db.tls = tlsObservations;
  db.quic = quicObservations;
  db.http = httpObservations;
  db.httpResponses = httpResponses;
  db.protocolEvents = protocolObservations;
  db.decryption = { summary: keyLogSummary(keyLog), flows: decryptionRecords };
  db.files = fileHasher.finalize();
  db.reassemblyEvents = [...fragments.events, ...tcp.events];
  db.nameResolution = capture.nameResolution ?? [];
  db.flows = tracker.list();

  const insert = record => {
    try {
      db.insertMapping({ notes: [], tags: [], isUserCreated: false, ...record });
    } catch (error) {
      addError(errors, parseError('DomainDB', 0, error.message, 'IntegrityError'), null);
    }
  };
  for (const observation of db.dns) {
    const timestamp = observation.responseTimestamp ?? observation.queryTimestamp ?? 0;
    for (const mapping of dns.mappings(observation)) {
      insert({
        ...mapping,
        firstSeen: timestamp,
        lastSeen: timestamp,
        internalHosts: [observation.clientIp].filter(Boolean)
      });
    }
    for (const mapping of dns.ptrMappings(observation)) {
      insert({
        ...mapping,
        firstSeen: timestamp,
        lastSeen: timestamp,
        internalHosts: [observation.clientIp].filter(Boolean)
      });
    }
  }

  report('correlation', total, stats());
  const dnsMappings = [...db.mappings.values()].filter(mapping => ['DNS_A', 'DNS_AAAA'].includes(mapping.evidenceSourceType));
  const ptrMappings = [...db.mappings.values()].filter(mapping => mapping.evidenceSourceType === 'PTR');
  const correlation = correlate(db.flows, {
    dns: db.dns, tls: combinedTls, http: db.http, dnsMappings, ptrMappings
  });
  db.flowAttributions = correlation.attributions;
  db.assignments = correlation.assignments;
  for (const mapping of correlation.mappingInputs) insert(mapping);

  report('detection', total, stats());
  const fileHashBlocklist = new Set((config.fileHashBlocklist ?? []).map(value => String(value).toLowerCase()));
  const hashFindings = [];
  const domainByFlow = new Map();
  for (const attribution of db.flowAttributions) {
    if (attribution.flowId && attribution.domain?.canonical && !domainByFlow.has(attribution.flowId)) {
      domainByFlow.set(attribution.flowId, attribution.domain);
    }
  }
  for (const artifact of db.files) {
    if (!artifact.sha256 || !fileHashBlocklist.has(artifact.sha256)) continue;
    const domain = domainByFlow.get(artifact.flowId);
    hashFindings.push(finding('known-bad-file-hash', 'Known-bad file hash', Severity.HIGH, {
      key: artifact.id,
      id: `known-bad-file-hash:${artifact.id}`,
      domains: domain ? [domain] : [],
      ips: artifact.dstIp ? [artifact.dstIp] : [],
      hosts: artifact.sourceIp ? [artifact.sourceIp] : [],
      evidenceRefs: artifact.evidenceRefs,
      timestamp: artifact.firstSeen ?? 0,
      description: `Transferred file ${artifact.fileName ?? '(name unavailable)'} has SHA-256 ${artifact.sha256}, which matches the configured file-hash blocklist.`,
      significance: 'A configured hash indicator matched a transferred file; the file itself is not stored or reproduced.',
      nextSteps: 'Review the cited packets and the destination domain before taking action.'
    }));
  }
  db.findings = [
    ...detect({
      mappings: db.mappings, dns: db.dns, tls: combinedTls, http: db.http,
      flows: db.flows, packetRows, httpResponses
    }, config),
    ...hashFindings
  ].sort((a, b) => String(a.id).localeCompare(String(b.id)));
  const encryptedFlowIds = new Set(db.findings
    .filter(item => ['dot-likely', 'doh-likely'].includes(item.ruleId))
    .map(item => String(item.id).slice(String(item.ruleId).length + 1)));
  const unknownIndexes = buildUnknownReasonIndexes(db);

  const attributionByFlow = new Map();
  const attributionByIp = new Map();
  for (const attribution of db.flowAttributions) {
    if (attribution.domain && attribution.flowId) {
      const prior = attributionByFlow.get(attribution.flowId);
      if (!prior || confidenceRank[attribution.confidenceClass] < confidenceRank[prior.confidenceClass]) attributionByFlow.set(attribution.flowId, attribution);
    }
    if (attribution.domain) {
      const list = attributionByIp.get(attribution.ipAddress) ?? [];
      list.push(attribution);
      attributionByIp.set(attribution.ipAddress, list);
    }
  }

  const flowsById = new Map(db.flows.map(flow => [flow.id, flow]));
  for (const attribution of db.flowAttributions) {
    if (!attribution.domain) {
      attribution.unknownReason = unknownReason(flowsById.get(attribution.flowId), db, config, encryptedFlowIds, unknownIndexes);
    }
  }

  for (const row of packetRows) {
    const flow = row.flowId ? flowsById.get(row.flowId) : null;
    let attribution = row.flowId ? attributionByFlow.get(row.flowId) : null;
    if (!attribution && row.dstIp) {
      const candidates = (attributionByIp.get(row.dstIp) ?? []).slice().sort((a, b) =>
        confidenceRank[a.confidenceClass] - confidenceRank[b.confidenceClass]
        || String(a.domain?.canonical).localeCompare(String(b.domain?.canonical))
        || String(a.flowId).localeCompare(String(b.flowId)));
      attribution = candidates[0] ?? null;
    }
    if (attribution?.domain) {
      row.domain = attribution.domain;
      row.dstHostname = attribution.domain.canonical;
      row.domainConfidence = attribution.confidenceClass;
      row.evidenceType = attribution.evidenceSourceType;
      row.domainUnknownReason = null;
    } else {
      row.domain = null;
      row.dstHostname = null;
      row.domainUnknownReason = unknownReason(flow, db, config, encryptedFlowIds, unknownIndexes);
    }
  }

  db.packetRows = packetRows;
  db.errors = errors;
  capture.flows = db.flows;

  report('storyline', total, stats());
  try {
    db.storyline = buildStoryline(db, config);
  } catch (error) {
    addError(errors, parseError('Storyline', 0, error.message, 'StorylineError'), null);
    db.storyline = buildStoryline({}, config, { storylineEnabled: true });
  }
  db.errors = errors;

  report('complete', total, { ...stats(), findings: db.findings.length, storylineEvents: db.storyline?.summary?.events ?? 0 });
  return { db, capture, errors, flows: db.flows, findings: db.findings };
}

export function analyze(path, config = {}, options = {}) {
  const merged = makeConfig(config);
  // Guard before parsing so an oversized upload cannot exhaust memory. A stat
  // failure is left to readCapture, which reports it as a structured IO error.
  let size = null;
  try { size = statSync(path).size; } catch { /* readCapture reports IO errors */ }
  if (size != null) assertCaptureSize(size, merged);
  const capture = readCapture(path, merged);
  capture.source = {
    name: options.sourceName ?? basename(String(path)),
    sha256: options.captureSha256 ?? sha256File(path)
  };
  return processCapture(capture, merged, options);
}

export function analyzeBytes(bytes, config = {}, options = {}) {
  const merged = makeConfig(config);
  if (bytes?.length) assertCaptureSize(bytes.length, merged);
  const capture = readCaptureBytes(bytes, merged);
  capture.source = {
    name: options.sourceName ?? 'capture.pcap',
    sha256: options.captureSha256 ?? createHash('sha256').update(bytes).digest('hex')
  };
  return processCapture(capture, merged, options);
}

export { processCapture, unknownReason };
