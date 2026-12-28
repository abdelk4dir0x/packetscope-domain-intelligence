import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { analyze } from '../src/pipeline.js';
import { exportJson } from '../src/export.js';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const bin = join(root, 'bin', 'packetscope.js');
const fixture = join(root, 'fixtures', 'app-dashboard.pcap');

function run(args, options = {}) {
  return spawnSync(process.execPath, [bin, ...args], {
    cwd: root,
    encoding: 'utf8',
    timeout: 120_000,
    ...options
  });
}

function tempDirectory() {
  return mkdtempSync(join(tmpdir(), 'packetscope-cli-test-'));
}

test('CLI help and usage errors exit predictably', () => {
  const help = run(['--help']);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /PacketScope Domain Intelligence/);
  assert.match(help.stdout, /packetscope serve/);
  assert.match(help.stdout, /packetscope analyze/);

  const unknown = run(['nonsense']);
  assert.equal(unknown.status, 2);
  assert.match(unknown.stderr, /unknown command: nonsense/);

  const badFormat = run(['analyze', fixture, '--format', 'xml']);
  assert.equal(badFormat.status, 2);
  assert.match(badFormat.stderr, /--format must be json, csv, html, or pdf/);

  const badExtension = run(['analyze', fixture, '--out', 'report.bin']);
  assert.equal(badExtension.status, 2);
  assert.match(badExtension.stderr, /cannot infer report format/);

  const badServePort = run(['serve', '--port', '70000']);
  assert.equal(badServePort.status, 2);
  assert.match(badServePort.stderr, /--port must be an integer between 0 and 65535/);

  const missingCapture = run(['analyze', join(root, 'fixtures', 'does-not-exist.pcap'), '--format', 'json']);
  assert.equal(missingCapture.status, 0, 'structured IOError is emitted in the report');
  const missingReport = JSON.parse(missingCapture.stdout);
  assert.equal(missingReport.errors[0].code, 'IOError');
  assert.equal(missingReport.mappings.length, 0);
});

test('CLI JSON output matches the shared exporter and is byte-deterministic', () => {
  const directory = tempDirectory();
  try {
    const first = join(directory, 'first.json');
    const second = join(directory, 'second.json');
    const one = run(['analyze', fixture, '--out', first]);
    assert.equal(one.status, 0, one.stderr);
    assert.match(one.stdout, /Analyzed 3 packets, 2 domain mappings, 1 findings/);
    const two = run(['analyze', fixture, '--out', second]);
    assert.equal(two.status, 0, two.stderr);
    assert.equal(readFileSync(first, 'utf8'), readFileSync(second, 'utf8'), 'CLI output must be deterministic');

    const parsed = JSON.parse(readFileSync(first, 'utf8'));
    const direct = JSON.parse(JSON.stringify(exportJson(analyze(fixture).db)));
    assert.deepEqual(parsed, direct);
    assert.equal(parsed.format, 'packetscope-domain-intelligence');
    assert.equal(parsed.mappings.length, 2);
    assert.equal(parsed.findings.length, 1);
    assert.ok(parsed.findings.every(finding => finding.indicatorLabel === 'Indicator for analyst review'));
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('CLI writes CSV, HTML, and PDF reports and honors --config', () => {
  const directory = tempDirectory();
  try {
    const config = join(directory, 'config.json');
    writeFileSync(config, JSON.stringify({ internalCIDR: [], knownDohResolvers: [] }));

    const csv = run(['analyze', fixture, '--out', join(directory, 'report.csv'), '--config', config]);
    assert.equal(csv.status, 0, csv.stderr);
    const csvText = readFileSync(join(directory, 'report.csv'), 'utf8');
    assert.match(csvText, /canonicalDomain/);
    assert.match(csvText, /dashboard\.example/);

    const html = run(['analyze', fixture, '--format', 'html']);
    assert.equal(html.status, 0, html.stderr);
    assert.match(html.stdout, /<html/i);
    assert.match(html.stdout, /dashboard\.example/);

    const pdf = run(['analyze', fixture, '--out', join(directory, 'report.pdf')]);
    assert.equal(pdf.status, 0, pdf.stderr);
    const pdfBytes = readFileSync(join(directory, 'report.pdf'));
    assert.equal(pdfBytes.subarray(0, 4).toString('utf8'), '%PDF');
    assert.ok(pdfBytes.length > 1000);

    const stdoutJson = run(['analyze', fixture, '--format', 'json', '--config', config]);
    assert.equal(stdoutJson.status, 0, stdoutJson.stderr);
    const parsed = JSON.parse(stdoutJson.stdout);
    assert.deepEqual(parsed, JSON.parse(JSON.stringify(exportJson(analyze(fixture, { internalCIDR: [], knownDohResolvers: [] }).db))));
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('CLI rejects malformed configuration files without writing a report', () => {
  const directory = tempDirectory();
  try {
    const invalidJson = join(directory, 'invalid.json');
    writeFileSync(invalidJson, '{not json');
    const invalid = run(['analyze', fixture, '--config', invalidJson, '--out', join(directory, 'report.json')]);
    assert.equal(invalid.status, 2);
    assert.match(invalid.stderr, /could not read config/);

    const arrayConfig = join(directory, 'array.json');
    writeFileSync(arrayConfig, '[]');
    const array = run(['analyze', fixture, '--config', arrayConfig, '--out', join(directory, 'report.json')]);
    assert.equal(array.status, 2);
    assert.match(array.stderr, /config file must contain a JSON object/);

    const missing = run(['analyze', fixture, '--config', join(directory, 'missing.json')]);
    assert.equal(missing.status, 2);
    assert.match(missing.stderr, /could not read config/);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
