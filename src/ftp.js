/**
 * FTP control-stream metadata. Command names, safe arguments and reply codes
 * are retained; USER/PASS arguments and all free-form server text are never
 * stored. Files are identified by name only — content is not retained here.
 */
import { sanitize } from './normalize.js';

const COMMANDS = new Set([
  'USER', 'PASS', 'ACCT', 'CWD', 'CDUP', 'PWD', 'LIST', 'NLST', 'RETR', 'STOR', 'APPE',
  'DELE', 'MKD', 'RMD', 'RNFR', 'RNTO', 'PASV', 'EPSV', 'PORT', 'EPRT', 'TYPE', 'MODE',
  'STRU', 'QUIT', 'FEAT', 'SYST', 'SIZE', 'MDTM', 'REST', 'ABOR', 'NOOP', 'STAT', 'HELP'
]);

const SAFE_ARGUMENT = new Set(['CWD', 'RETR', 'STOR', 'APPE', 'DELE', 'MKD', 'RMD', 'RNFR', 'RNTO', 'SIZE', 'MDTM']);

function safeArgument(value) {
  const text = sanitize(value, 256).trim();
  if (!text || text.length > 255) return null;
  return text;
}

/** Parse a reassembled FTP control stream in either direction. */
export function parseFtp(bytes, meta = {}) {
  const text = Buffer.isBuffer(bytes) ? bytes.toString('utf8') : String(bytes ?? '');
  const direction = meta.srcPort === 21 ? 'server' : 'client';
  const observations = [];
  let pending = null;
  const lines = text.split(/\r?\n/u);
  for (let index = 0; index < lines.length && observations.length < 4096; index++) {
    const line = lines[index].trim();
    if (!line) continue;
    const reply = /^(\d{3})(?:[\s-](.*))?$/.exec(line);
    if (reply) {
      observations.push({
        id: `ftp-${meta.packetNumber ?? 0}-${index}`,
        protocol: 'FTP', direction: 'server',
        srcIp: meta.srcIp, dstIp: meta.dstIp, srcPort: meta.srcPort, dstPort: meta.dstPort,
        connectionInstance: meta.connectionInstance ?? 0, captureTimestamp: meta.timestamp ?? null,
        replyCode: Number(reply[1]), command: null, argument: null,
        evidence: Array.isArray(meta.evidence) ? meta.evidence : [meta.evidence].filter(Boolean)
      });
      continue;
    }
    const match = /^([A-Za-z]{2,12})(?:\s+(.*))?$/.exec(line);
    if (!match) continue;
    const command = match[1].toUpperCase();
    if (!COMMANDS.has(command)) continue;
    const credentialCommand = command === 'USER' || command === 'PASS' || command === 'ACCT';
    const argument = !credentialCommand && SAFE_ARGUMENT.has(command) ? safeArgument(match[2] ?? '') : null;
    const observation = {
      id: `ftp-${meta.packetNumber ?? 0}-${index}`,
      protocol: 'FTP', direction,
      srcIp: meta.srcIp, dstIp: meta.dstIp, srcPort: meta.srcPort, dstPort: meta.dstPort,
      connectionInstance: meta.connectionInstance ?? 0, captureTimestamp: meta.timestamp ?? null,
      command, argument, credentialCommand, replyCode: null,
      fileName: ['RETR', 'STOR', 'APPE'].includes(command) ? argument : null,
      evidence: Array.isArray(meta.evidence) ? meta.evidence : [meta.evidence].filter(Boolean)
    };
    observations.push(observation);
    if (['RETR', 'STOR', 'APPE'].includes(command)) pending = command;
    else if (command === 'QUIT') pending = null;
  }
  return observations;
}
