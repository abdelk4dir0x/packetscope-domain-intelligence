import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * R28.4 mutation harness.
 *
 * Each mutation is applied to a throwaway copy of the module, then the full
 * test suite runs in that copy. The mutation is "caught" when at least one
 * existing test fails. The real working tree is never modified.
 */

const project = dirname(dirname(fileURLToPath(import.meta.url)));

const MUTATIONS = Object.freeze([
  {
    id: 'inverted-ttl-window-boundary',
    file: 'src/correlation.js',
    find: 'flow.timestamp >= candidate.windowStart && flow.timestamp <= candidate.windowEnd',
    replace: 'flow.timestamp <= candidate.windowStart || flow.timestamp >= candidate.windowEnd',
    description: 'Invert the inclusive effective-TTL observation window.'
  },
  {
    id: 'dropped-dns-a-record',
    file: 'src/dns.js',
    find: '      observation.answerRecords = answerRecords;',
    replace: [
      '      const droppedA = answerRecords.findIndex(record => record.rrType === \'A\');',
      '      observation.answerRecords = droppedA < 0 ? answerRecords : answerRecords.filter((record, index) => index !== droppedA);'
    ].join('\n'),
    description: 'Drop the first A record from DNS extraction.'
  },
  {
    id: 'skipped-normalizer-lowercase',
    file: 'src/normalize.js',
    find: "      if (!ASCII_LABEL.test(label)) return { error: normalizationError(original, 'invalid label characters') };\n      ascii = label.toLowerCase();",
    replace: "      if (!ASCII_LABEL.test(label)) return { error: normalizationError(original, 'invalid label characters') };\n      ascii = label;",
    description: 'Skip the lowercase step for ASCII labels.'
  },
  {
    id: 'direct-as-strong',
    file: 'src/correlation.js',
    find: '      emit(candidate, ConfidenceClass.DIRECT, {',
    replace: '      emit(candidate, ConfidenceClass.STRONG, {',
    description: 'Misassign Direct_Observation evidence as Strong_Correlation.'
  }
]);

const COPY = ['package.json', 'src', 'test', 'tools', 'fixtures'];

function copyModule(destination) {
  mkdirSync(destination, { recursive: true });
  for (const name of COPY) cpSync(join(project, name), join(destination, name), { recursive: true });
}

function failureLines(output) {
  return [...new Set(output.split(/\r?\n/)
    .map(line => line.trim())
    .filter(line => line.startsWith('✖') || line.includes('AssertionError')))].slice(0, 5);
}

const workspace = mkdtempSync(join(tmpdir(), 'packetscope-mutations-'));
const results = [];
try {
  for (const mutation of MUTATIONS) {
    const directory = join(workspace, mutation.id);
    copyModule(directory);
    const path = join(directory, mutation.file);
    const source = readFileSync(path, 'utf8');
    const occurrences = source.split(mutation.find).length - 1;
    if (occurrences !== 1) {
      throw new Error(`${mutation.id}: expected exactly one mutation site in ${mutation.file}, found ${occurrences}`);
    }
    writeFileSync(path, source.replace(mutation.find, mutation.replace));

    const run = spawnSync(process.execPath, ['--test'], {
      cwd: directory,
      encoding: 'utf8',
      timeout: 180_000,
      env: { ...process.env, PACKETSCOPE_MUTATION: mutation.id }
    });
    const output = `${run.stdout ?? ''}\n${run.stderr ?? ''}`;
    const failures = failureLines(output);
    const caught = run.status !== 0 || run.error != null;
    results.push({
      id: mutation.id,
      description: mutation.description,
      file: mutation.file,
      caught,
      exitCode: run.status,
      failures
    });
    console.log(`${caught ? 'CAUGHT' : 'MISSED'} ${mutation.id} (exit ${run.status})`);
    for (const failure of failures) console.log(`  ${failure}`);
  }
} finally {
  rmSync(workspace, { recursive: true, force: true });
}

const missed = results.filter(result => !result.caught);
console.log(JSON.stringify({
  mutations: results.length,
  caught: results.length - missed.length,
  missed: missed.map(result => result.id)
}, null, 2));
if (missed.length) process.exitCode = 1;
