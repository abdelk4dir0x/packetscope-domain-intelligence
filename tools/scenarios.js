import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { allScenarios, scenarioCounts } from '../src/scenarios.js';
import { writePcap, writePcapng } from '../src/generator.js';

/**
 * Materialize the declarative scenario catalog.
 *
 * Captures are synthesized from the packet-level design in src/scenarios.js.
 * Expected JSON is copied from the same declaration; it is never derived from
 * analyzer output. Running this tool twice must produce byte-identical files.
 */

export function scenarioFileNames(scenario) {
  const extension = scenario.extension ?? (scenario.format === 'pcapng' ? 'pcapng' : 'pcap');
  return {
    captureFile: `${scenario.id}.${extension}`,
    expectedFile: `${scenario.id}.expected.json`
  };
}

export function expectedDocument(scenario) {
  const { captureFile, expectedFile } = scenarioFileNames(scenario);
  return {
    scenarioId: scenario.id,
    category: scenario.category,
    description: scenario.description,
    captureFile,
    expectedFile,
    config: scenario.config ?? {},
    domainMappings: scenario.domainMappings ?? [],
    findings: scenario.findings ?? [],
    findingExcludes: scenario.findingExcludes ?? [],
    parseErrors: scenario.parseErrors ?? [],
    parseErrorExcludes: scenario.parseErrorExcludes ?? [],
    expected: scenario.expected ?? {}
  };
}

export function writeScenario(scenario, directory) {
  const { captureFile, expectedFile } = scenarioFileNames(scenario);
  mkdirSync(directory, { recursive: true });
  const capturePath = join(directory, captureFile);
  if (scenario.rawBytes) {
    writeFileSync(capturePath, Buffer.from(scenario.rawBytes));
  } else if (scenario.format === 'pcapng') {
    writePcapng(capturePath, scenario.packets, scenario.interfaces);
  } else {
    writePcap(capturePath, scenario.packets, scenario.linkType ?? 1);
  }
  const document = expectedDocument(scenario);
  writeFileSync(join(directory, expectedFile), `${JSON.stringify(document, null, 2)}\n`);
  return { capturePath, expectedPath: join(directory, expectedFile), document };
}

export function writeScenarioFiles(directory, scenarios = allScenarios()) {
  const written = [];
  for (const scenario of scenarios) written.push(writeScenario(scenario, directory));
  return written;
}

const invokedDirectly = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (invokedDirectly) {
  const directory = join(dirname(dirname(fileURLToPath(import.meta.url))), 'fixtures');
  const written = writeScenarioFiles(directory);
  const counts = scenarioCounts();
  const summary = Object.entries(counts).map(([category, count]) => `${category}=${count}`).join(' ');
  console.log(`wrote ${written.length} scenario captures and expectations to fixtures (${summary})`);
}
