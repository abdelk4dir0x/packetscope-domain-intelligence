/**
 * IRC control-stream metadata. Nicknames, credentials and message bodies are
 * not retained by default. Optional short excerpts use the same redaction
 * policy as HTTP message excerpts and are disabled unless opted in.
 */
import { sanitize } from './normalize.js';

const COMMANDS = new Set([
  'NICK', 'USER', 'JOIN', 'PART', 'QUIT', 'PRIVMSG', 'NOTICE', 'PING', 'PONG',
  'DCC', 'MODE', 'WHOIS', 'WHO', 'LIST', 'TOPIC', 'INVITE', 'KICK', 'AWAY'
]);

const CREDENTIAL = /(?:pass(word)?|pwd|secret|token|nickserv|auth)\s*[:=]/i;

function shortExcerpt(value, options = {}) {
  const limit = Math.max(0, Math.min(80, Number(options.excerptChars) || 0));
  if (!limit) return null;
  const text = sanitize(value, 512).replace(/[\u0000-\u001f\u007f]/gu, ' ').replace(/\s+/g, ' ').trim();
  if (!text || CREDENTIAL.test(text) || /[A-Za-z0-9+/]{40,}/.test(text)) return null;
  return text.length > limit ? `${text.slice(0, limit - 1)}…` : text;
}

/** Parse a reassembled IRC stream into bounded metadata observations. */
export function parseIrc(bytes, meta = {}, options = {}) {
  const text = Buffer.isBuffer(bytes) ? bytes.toString('utf8') : String(bytes ?? '');
  const observations = [];
  const lines = text.split(/\r?\n/u);
  for (let index = 0; index < lines.length && observations.length < 4096; index++) {
    const line = lines[index].trim();
    if (!line) continue;
    const prefixed = /^:[^ ]+\s+/.test(line);
    const commandText = prefixed ? line.slice(line.indexOf(' ') + 1) : line;
    const match = /^([A-Za-z]{2,12})(?:\s+(.*))?$/.exec(commandText);
    if (!match) continue;
    const command = match[1].toUpperCase();
    if (!COMMANDS.has(command)) continue;
    const rest = String(match[2] ?? '');
    const channel = command === 'JOIN' || command === 'PART'
      ? sanitize(rest.split(/\s/u)[0] ?? '', 64) : null;
    const colon = rest.indexOf(':');
    const message = ['PRIVMSG', 'NOTICE'].includes(command) && colon >= 0 ? rest.slice(colon + 1) : null;
    const dcc = command === 'DCC' ? /\b(?:SEND|GET)\s+(\S+)/i.exec(rest)?.[1] ?? null : null;
    observations.push({
      id: `irc-${meta.packetNumber ?? 0}-${index}`,
      protocol: 'IRC', command,
      channel: channel || null,
      messageBytes: message ? Buffer.byteLength(message) : 0,
      excerpt: message ? shortExcerpt(message, options) : null,
      dccFileName: dcc ? sanitize(dcc, 255) : null,
      srcIp: meta.srcIp, dstIp: meta.dstIp, srcPort: meta.srcPort, dstPort: meta.dstPort,
      connectionInstance: meta.connectionInstance ?? 0, captureTimestamp: meta.timestamp ?? null,
      evidence: Array.isArray(meta.evidence) ? meta.evidence : [meta.evidence].filter(Boolean)
    });
  }
  return observations;
}

/** One metadata record per IRC flow; never includes nicknames or raw bodies. */
export function summarizeIrc(observations = [], flowId = null) {
  const summary = {
    protocol: 'IRC', flowId, commands: [], channels: [], messageCount: 0,
    messageBytes: 0, dccFileNames: [], excerpts: []
  };
  for (const observation of observations) {
    if (!summary.commands.includes(observation.command)) summary.commands.push(observation.command);
    if (observation.channel && !summary.channels.includes(observation.channel)) summary.channels.push(observation.channel);
    if (observation.command === 'PRIVMSG' || observation.command === 'NOTICE') {
      summary.messageCount += 1;
      summary.messageBytes += Number(observation.messageBytes) || 0;
    }
    if (observation.dccFileName && !summary.dccFileNames.includes(observation.dccFileName)) summary.dccFileNames.push(observation.dccFileName);
    if (observation.excerpt && !summary.excerpts.includes(observation.excerpt)) summary.excerpts.push(observation.excerpt);
  }
  summary.commands = summary.commands.slice(0, 24);
  summary.channels = summary.channels.slice(0, 16);
  summary.dccFileNames = summary.dccFileNames.slice(0, 16);
  summary.excerpts = summary.excerpts.slice(0, 3);
  return summary;
}
