import { parentPort, workerData } from 'node:worker_threads';
import { analyze, analyzeBytes } from './pipeline.js';

/**
 * Worker entry point for background capture analysis (R23.4).
 * All messages are plain structured-clone values; errors are normalized so a
 * parser failure can never escape as an unhandled worker exception.
 */
const { input, config = {}, sourceName = null } = workerData ?? {};

function send(message) {
  parentPort?.postMessage(message);
}

try {
  const onProgress = progress => send({ type: 'progress', progress });
  let result;
  if (input?.kind === 'path') {
    result = analyze(input.value, config, { onProgress, sourceName });
  } else if (input?.kind === 'bytes') {
    result = analyzeBytes(Buffer.from(input.value), config, { onProgress, sourceName });
  } else {
    throw new Error('background analysis requires a capture path or byte buffer');
  }
  send({ type: 'result', result });
} catch (error) {
  send({
    type: 'error',
    error: {
      name: error?.name ?? 'Error',
      message: error?.message ?? String(error),
      stack: error?.stack ?? null,
      code: error?.code ?? null
    }
  });
}
