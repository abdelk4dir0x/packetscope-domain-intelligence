#!/usr/bin/env node
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, extname, join } from 'node:path';
import { homedir } from 'node:os';
import { analyze } from '../src/pipeline.js';
import { exportCsv, exportHtml, exportJson, exportPdf, exportSummaryJson } from '../src/export.js';
import { openBrowser } from '../src/ui-server/browser.js';
import { TOOL_VERSION } from '../src/version.js';
import { createPacketScopeServer } from '../src/ui-server/server.js';

const FORMATS = new Set(['json', 'csv', 'html', 'pdf']);

function usage() {
  return `PacketScope Domain Intelligence

Usage:
  packetscope serve [--port N] [--no-open] [--max-upload-mb N]
  packetscope analyze <capture.pcap|capture.pcapng> --out <report.json|report.csv|report.html|report.pdf>
  packetscope analyze <capture> [--format json|csv|html|pdf] [--config settings.json] [--key-log keys.txt]

Options:
  --port N            TCP port on 127.0.0.1 (default: choose an available port)
  --no-open           Do not open the default browser
  --max-upload-mb N   Upload limit for the web UI (default: 1024)
  --settings-file PATH Settings file persisted across restarts
  --no-settings-persistence  Keep settings in memory for this server only
  --out PATH          Write the analysis report to PATH
  --format FORMAT     json, csv, html, or pdf; inferred from --out when omitted
  --config PATH       JSON configuration for the analyzer
  --key-log PATH      Local NSS key log for TLS decryption (keys are never exported)
  --summary PATH      Also write a compact shareable JSON summary
  --help              Show this help
  --version           Print the tool version

The web server binds only to 127.0.0.1. It serves all HTML, CSS, JavaScript,
and icons locally, makes no outbound calls, and emits no telemetry.`;
}

function takeValue(args, index) {
  const value = args[index + 1];
  if (value == null || value.startsWith('--')) throw new Error(`missing value for ${args[index]}`);
  return value;
}

function parseServe(args) {
  const options = {
    port: 0, open: true, maxUploadBytes: 1024 * 1024 * 1024,
    settingsPath: join(homedir(), '.packetscope', 'settings.json')
  };
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--no-open') { options.open = false; continue; }
    if (arg === '--no-settings-persistence') { options.settingsPath = null; continue; }
    if (arg === '--settings-file') { options.settingsPath = takeValue(args, i++); continue; }
    if (arg === '--port') {
      const value = takeValue(args, i++);
      const port = Number(value);
      if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error('--port must be an integer between 0 and 65535');
      options.port = port;
      continue;
    }
    if (arg === '--max-upload-mb') {
      const value = Number(takeValue(args, i++));
      if (!Number.isFinite(value) || value <= 0) throw new Error('--max-upload-mb must be a positive number');
      options.maxUploadBytes = Math.floor(value * 1024 * 1024);
      continue;
    }
    if (arg === '--help' || arg === '-h') { options.help = true; continue; }
    throw new Error(`unknown serve option: ${arg}`);
  }
  return options;
}

function parseAnalyze(args) {
  const options = { file: null, out: null, format: null, configPath: null, keyLogPath: null, summaryPath: null };
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--out' || arg === '-o') { options.out = takeValue(args, i++); continue; }
    if (arg === '--format' || arg === '-f') { options.format = takeValue(args, i++).toLowerCase(); continue; }
    if (arg === '--config') { options.configPath = takeValue(args, i++); continue; }
    if (arg === '--key-log') { options.keyLogPath = takeValue(args, i++); continue; }
    if (arg === '--summary') { options.summaryPath = takeValue(args, i++); continue; }
    if (arg === '--help' || arg === '-h') { options.help = true; continue; }
    if (arg.startsWith('-')) throw new Error(`unknown analyze option: ${arg}`);
    if (options.file) throw new Error('only one capture file may be analyzed at a time');
    options.file = arg;
  }
  if (!options.file && !options.help) throw new Error('a capture file is required');
  if (options.format && !FORMATS.has(options.format)) throw new Error('--format must be json, csv, html, or pdf');
  return options;
}

async function runServe(args) {
  const options = parseServe(args);
  if (options.help) { process.stdout.write(`${usage()}\n`); return; }
  const app = await createPacketScopeServer({
    port: options.port,
    maxUploadBytes: options.maxUploadBytes,
    settingsPath: options.settingsPath
  });
  const { url } = await app.start();
  process.stdout.write(`PacketScope is listening on ${url}\n`);
  process.stdout.write('All analysis runs locally. Press Ctrl+C to stop and remove temporary uploads.\n');
  if (options.open) {
    const opened = openBrowser(url);
    if (!opened) process.stdout.write(`Could not open a browser automatically. Open ${url} manually.\n`);
  }
  let closing = false;
  const shutdown = async () => {
    if (closing) return;
    closing = true;
    process.stdout.write('\nShutting down PacketScope...\n');
    await app.close();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

function formatFromOptions(options) {
  if (options.format) return options.format;
  if (!options.out) return 'json';
  const extension = extname(options.out).slice(1).toLowerCase();
  if (!FORMATS.has(extension)) throw new Error('cannot infer report format; use --format or a .json/.csv/.html/.pdf output path');
  return extension;
}

async function runAnalyze(args) {
  const options = parseAnalyze(args);
  if (options.help) { process.stdout.write(`${usage()}\n`); return; }
  const format = formatFromOptions(options);
  if (format === 'pdf' && !options.out) throw new Error('PDF output requires --out');
  let config = {};
  if (options.configPath) {
    try { config = JSON.parse(readFileSync(options.configPath, 'utf8')); } catch (error) {
      throw new Error(`could not read config ${options.configPath}: ${error.message}`);
    }
    if (!config || typeof config !== 'object' || Array.isArray(config)) throw new Error('config file must contain a JSON object');
  }
  if (options.keyLogPath) config.keyLogFilePath = options.keyLogPath;
  const result = analyze(options.file, config);
  const db = result.db;
  if (options.summaryPath) {
    mkdirSync(dirname(options.summaryPath), { recursive: true });
    exportSummaryJson(db, options.summaryPath);
  }
  let output;
  if (format === 'json') output = `${JSON.stringify(exportJson(db), null, 2)}\n`;
  else if (format === 'csv') output = exportCsv(db);
  else if (format === 'html') output = exportHtml(db);
  else output = exportPdf(db);

  if (!options.out) {
    process.stdout.write(output);
    return;
  }
  mkdirSync(dirname(options.out), { recursive: true });
  writeFileSync(options.out, output);
  process.stdout.write(
    `Analyzed ${result.capture.packets.length} packets, ${db.mappings.size} domain mappings, ` +
    `${db.findings.length} findings (${result.errors.length} parse errors). ` +
    `Wrote ${format.toUpperCase()} to ${options.out}\n`
  );
}

async function main() {
  const [command, ...args] = process.argv.slice(2);
  if (!command || command === '--help' || command === '-h' || command === 'help') {
    process.stdout.write(`${usage()}\n`);
    return;
  }
  if (command === '--version' || command === '-v' || command === 'version') {
    process.stdout.write(`${TOOL_VERSION}\n`);
    return;
  }
  if (command === 'serve') return runServe(args);
  if (command === 'analyze') return runAnalyze(args);
  throw new Error(`unknown command: ${command}`);
}

main().catch(error => {
  process.stderr.write(`PacketScope error: ${error.message}\n`);
  process.exitCode = 2;
});
