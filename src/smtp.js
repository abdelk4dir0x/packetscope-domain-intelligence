/**
 * SMTP control-stream metadata. Only command names, envelope counts, domain
 * portions, reply codes and attachment filenames are retained. Addresses,
 * AUTH arguments, subjects and message bodies are never stored.
 */
import { sanitize } from './normalize.js';

const COMMANDS = new Set([
  'EHLO', 'HELO', 'MAIL', 'RCPT', 'DATA', 'AUTH', 'QUIT', 'RSET', 'NOOP',
  'STARTTLS', 'VRFY', 'EXPN', 'BDAT'
]);

function domainOnly(value) {
  const text = sanitize(value, 256).trim();
  const match = /@([A-Za-z0-9.-]{1,253})/.exec(text);
  return match ? match[1].toLowerCase().replace(/\.$/, '') : null;
}

function attachmentName(value) {
  const match = /filename\s*=\s*"([^"]{1,255})"/i.exec(value) || /\bfilename\s*=\s*([^\s;]{1,255})/i.exec(value);
  if (!match) return null;
  const text = sanitize(match[1], 255).trim();
  return text || null;
}

/** Parse a reassembled SMTP control stream (commands and replies). */
export function parseSmtp(bytes, meta = {}) {
  const text = Buffer.isBuffer(bytes) ? bytes.toString('utf8') : String(bytes ?? '');
  const direction = [25, 465, 587].includes(meta.srcPort) ? 'server' : 'client';
  const observations = [];
  let inData = false;
  const lines = text.split(/\r?\n/u);
  for (let index = 0; index < lines.length && observations.length < 4096; index++) {
    const line = lines[index].trim();
    if (!line) continue;
    if (inData) {
      if (line === '.') { inData = false; continue; }
      const hasSubject = /^subject\s*:/i.test(line);
      const name = attachmentName(line);
      if (hasSubject || name) {
        observations.push({
          id: `smtp-${meta.packetNumber ?? 0}-${index}`,
          protocol: 'SMTP', direction: 'message',
          hasSubject, attachmentFileName: name,
          srcIp: meta.srcIp, dstIp: meta.dstIp, srcPort: meta.srcPort, dstPort: meta.dstPort,
          connectionInstance: meta.connectionInstance ?? 0, captureTimestamp: meta.timestamp ?? null,
          evidence: Array.isArray(meta.evidence) ? meta.evidence : [meta.evidence].filter(Boolean)
        });
      }
      continue;
    }
    const reply = /^(\d{3})(?:[\s-](.*))?$/.exec(line);
    if (reply) {
      observations.push({
        id: `smtp-${meta.packetNumber ?? 0}-${index}`,
        protocol: 'SMTP', direction: 'server', replyCode: Number(reply[1]),
        srcIp: meta.srcIp, dstIp: meta.dstIp, srcPort: meta.srcPort, dstPort: meta.dstPort,
        connectionInstance: meta.connectionInstance ?? 0, captureTimestamp: meta.timestamp ?? null,
        evidence: Array.isArray(meta.evidence) ? meta.evidence : [meta.evidence].filter(Boolean)
      });
      continue;
    }
    const match = /^([A-Za-z]{2,12})(?:\s+(.*))?$/.exec(line);
    if (!match) continue;
    const command = match[1].toUpperCase();
    if (!COMMANDS.has(command)) continue;
    if (command === 'DATA') inData = true;
    observations.push({
      id: `smtp-${meta.packetNumber ?? 0}-${index}`,
      protocol: 'SMTP', direction: 'client', command,
      fromDomain: command === 'MAIL' ? domainOnly(match[2] ?? '') : null,
      recipientDomain: command === 'RCPT' ? domainOnly(match[2] ?? '') : null,
      authCommand: command === 'AUTH',
      srcIp: meta.srcIp, dstIp: meta.dstIp, srcPort: meta.srcPort, dstPort: meta.dstPort,
      connectionInstance: meta.connectionInstance ?? 0, captureTimestamp: meta.timestamp ?? null,
      evidence: Array.isArray(meta.evidence) ? meta.evidence : [meta.evidence].filter(Boolean)
    });
  }
  return observations;
}

/** Roll per-line SMTP observations into one metadata record per flow. */
export function summarizeSmtp(observations = [], flowId = null) {
  const summary = {
    protocol: 'SMTP', flowId,
    commands: [], replyCodes: [], fromDomains: [], recipientDomains: [],
    messageCount: 0, attachmentFileNames: [], hasSubject: false, authAttempted: false
  };
  for (const observation of observations) {
    if (observation.command && !summary.commands.includes(observation.command)) summary.commands.push(observation.command);
    if (Number.isInteger(observation.replyCode) && !summary.replyCodes.includes(observation.replyCode)) summary.replyCodes.push(observation.replyCode);
    if (observation.fromDomain && !summary.fromDomains.includes(observation.fromDomain)) summary.fromDomains.push(observation.fromDomain);
    if (observation.recipientDomain && !summary.recipientDomains.includes(observation.recipientDomain)) summary.recipientDomains.push(observation.recipientDomain);
    if (observation.command === 'DATA') summary.messageCount += 1;
    if (observation.hasSubject) summary.hasSubject = true;
    if (observation.authCommand) summary.authAttempted = true;
    if (observation.attachmentFileName && !summary.attachmentFileNames.includes(observation.attachmentFileName)) {
      summary.attachmentFileNames.push(observation.attachmentFileName);
    }
  }
  summary.commands = summary.commands.slice(0, 24);
  summary.replyCodes = summary.replyCodes.slice(0, 24);
  summary.fromDomains = summary.fromDomains.slice(0, 16);
  summary.recipientDomains = summary.recipientDomains.slice(0, 16);
  summary.attachmentFileNames = summary.attachmentFileNames.slice(0, 16);
  return summary;
}
