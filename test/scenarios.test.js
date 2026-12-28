import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { allScenarios, scenarioCounts, scenarioIds } from '../src/scenarios.js';
import { runScenario } from '../src/harness.js';
import { expectedDocument, scenarioFileNames, writeScenario, writeScenarioFiles } from '../tools/scenarios.js';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const fixtures = join(root, 'fixtures');

function read(path) {
  return readFileSync(path);
}

test('scenario catalog covers the required size and categories', () => {
  const scenarios = allScenarios();
  assert.ok(scenarios.length >= 70, `expected at least 70 scenarios, got ${scenarios.length}`);
  assert.deepEqual(scenarioCounts(), {
    F1: 14, F2: 7, F3: 9, F4: 12, F5: 12, F6: 5, F7: 9, Additional: 4
  });
  assert.equal(new Set(scenarioIds).size, scenarioIds.length, 'scenario ids must be unique');
  for (const scenario of scenarios) {
    assert.match(scenario.id, /^[a-z0-9-]+$/, `${scenario.id} has an unsafe fixture name`);
    assert.ok(scenario.category, `${scenario.id} is missing a category`);
    assert.ok(scenario.description?.length > 10, `${scenario.id} is missing a design description`);
    assert.ok(scenario.expected && typeof scenario.expected === 'object', `${scenario.id} is missing expected projections`);
    assert.ok(!('actual' in scenario), `${scenario.id} must not embed analyzer output`);
  }
});

test('every generated scenario matches its hand-authored expectation', () => {
  const directory = mkdtempSync(join(tmpdir(), 'packetscope-scenarios-'));
  try {
    const failures = [];
    for (const scenario of allScenarios()) {
      const { capturePath, expectedPath } = writeScenario(scenario, directory);
      const outcome = runScenario(capturePath, expectedPath);
      if (!outcome.ok) {
        failures.push(`${scenario.id}:\n  ${outcome.problems.join('\n  ')}`);
      }
    }
    assert.deepEqual(failures, [], `${failures.length} scenario(s) failed`);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('committed fixtures are byte-identical to the declarative catalog', () => {
  const directory = mkdtempSync(join(tmpdir(), 'packetscope-scenarios-'));
  try {
    writeScenarioFiles(directory);
    const expectedFiles = new Set(readdirSync(directory));
    const committedFiles = new Set(readdirSync(fixtures).filter(name => name.endsWith('.pcap') || name.endsWith('.pcapng') || name.endsWith('.expected.json')));
    assert.deepEqual([...committedFiles].sort(), [...expectedFiles].sort(),
      'fixtures/ is out of date; run node tools/scenarios.js');

    const mismatches = [];
    for (const name of expectedFiles) {
      const generated = read(join(directory, name));
      const committed = read(join(fixtures, name));
      if (!generated.equals(committed)) mismatches.push(name);
    }
    assert.deepEqual(mismatches, [], `fixture bytes differ for: ${mismatches.join(', ')}; run node tools/scenarios.js`);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('scenario writer is idempotent and documents every expectation file', () => {
  const directory = mkdtempSync(join(tmpdir(), 'packetscope-scenarios-'));
  try {
    const first = writeScenarioFiles(directory);
    const snapshot = new Map(first.map(({ capturePath, expectedPath }) => [capturePath, [read(capturePath), read(expectedPath)]]));
    const second = writeScenarioFiles(directory);
    for (const { capturePath, expectedPath } of second) {
      const [capture, expected] = snapshot.get(capturePath);
      assert.ok(read(capturePath).equals(capture), `${capturePath} changed on regeneration`);
      assert.ok(read(expectedPath).equals(expected), `${expectedPath} changed on regeneration`);
    }
    for (const scenario of allScenarios()) {
      const { captureFile, expectedFile } = scenarioFileNames(scenario);
      assert.equal(expectedFile, `${scenario.id}.expected.json`);
      const document = JSON.parse(read(join(directory, expectedFile)).toString('utf8'));
      assert.deepEqual(document, expectedDocument(scenario));
      assert.equal(document.captureFile, captureFile);
      assert.equal(document.scenarioId, scenario.id);
      assert.ok(existsSync(join(directory, captureFile)), `${captureFile} is missing`);
    }
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
