import { analyze } from '../src/pipeline.js';import { exportJson } from '../src/export.js';
const p=process.argv[2];if(!p)throw Error('usage: npm run analyze -- capture.pcap');const x=analyze(p);console.log(JSON.stringify({packets:x.capture.packets.length,errors:x.errors.length,mappings:x.db.mappings.size,findings:x.db.findings.length},null,2));console.log(exportJson(x.db));
