import assert from 'node:assert/strict';
import { mkdir, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { explainFindings, scanSources } from '../dist/index.js';

try {
  process.loadEnvFile(
    fileURLToPath(new URL('../apps/web/.env.local', import.meta.url)),
  );
} catch (error) {
  if (error.code !== 'ENOENT') throw error;
}
const model = process.env.OLLAMA_MODEL;
assert.ok(model, 'Set OLLAMA_MODEL in apps/web/.env.local first.');
const origin = new URL(process.env.OLLAMA_BASE_URL || 'http://127.0.0.1:11434');
assert.ok(
  origin.protocol === 'http:' &&
    ['127.0.0.1', 'localhost', '[::1]'].includes(origin.hostname) &&
    !origin.username &&
    !origin.password,
  'The smoke test only supports a local Ollama endpoint.',
);
const localGet = async (path) => {
  const response = await fetch(origin.origin + path, {
    signal: AbortSignal.timeout(5000),
    redirect: 'error',
  });
  assert.ok(response.ok, 'Local Ollama health request failed.');
  return response.json();
};
const [version, tags] = await Promise.all([
  localGet('/api/version'),
  localGet('/api/tags'),
]);
const installed = tags.models.find(
  (item) => item.name === model || item.model === model,
);
assert.ok(installed, 'The configured model has not been pulled into Ollama.');

// This intentionally unsafe sample is parsed as text; it is never executed.
const sources = [
  {
    file: 'server.js',
    source: `import express from 'express';
import { exec } from 'node:child_process';
const app = express();
app.get('/ping', (req, res) => {
  exec('ping ' + req.query.host, (error, stdout) => res.send(stdout));
});
app.get('/calculate', (req, res) => {
  res.json({ result: eval(req.query.expression) });
});`,
  },
];
const report = await scanSources(sources, { dependencies: false });
assert.ok(report.findings.length >= 2, 'Expected both unsafe sample findings.');
const baseline = JSON.stringify(report.findings);
const requests = [];
const started = performance.now();
const ai = await explainFindings(report, sources, {
  model,
  baseUrl: origin.origin,
  language: 'uk',
  maxFindings: 2,
  timeoutMs: 180000,
  context:
    'A demonstration Express service exposes /ping and /calculate endpoints. The sample does not show authentication, input validation or the deployment environment. Explain in Ukrainian; do not assume these missing protections exist or are absent elsewhere.',
  fetch: async (url, options) => {
    const start = performance.now();
    const response = await fetch(url, options);
    if (response.ok) {
      const data = await response.clone().json();
      requests.push({
        durationMs: Math.round(performance.now() - start),
        promptTokens: data.prompt_eval_count,
        outputTokens: data.eval_count,
        outputTokensPerSecond: data.eval_duration
          ? Math.round((data.eval_count / (data.eval_duration / 1e9)) * 10) / 10
          : null,
        loadMs: Math.round((data.load_duration || 0) / 1e6),
      });
    }
    return response;
  },
});
assert.equal(
  JSON.stringify(report.findings),
  baseline,
  'AI must preserve scanner findings.',
);
const artifact = {
  testedAt: new Date().toISOString(),
  runtime: version.version,
  model,
  digest: installed.digest,
  modelBytes: installed.size,
  durationMs: Math.round(performance.now() - started),
  requests,
  sources,
  findings: report.findings,
  ai,
};
const output = new URL('../reports/local-ai-smoke.json', import.meta.url);
await mkdir(new URL('../reports/', import.meta.url), { recursive: true });
await writeFile(output, JSON.stringify(artifact, null, 2) + '\n');
console.log(
  JSON.stringify(
    {
      status: ai.status,
      model,
      durationMs: artifact.durationMs,
      requests,
      explanations: ai.explanations,
    },
    null,
    2,
  ),
);
console.log('Report: ' + fileURLToPath(output));
assert.equal(
  ai.status,
  'completed',
  'Local AI did not complete; inspect the smoke report.',
);
assert.equal(ai.explanations.length, 2);
