import assert from 'node:assert/strict';
import { test } from 'node:test';
import { scanSources } from 'node-vulnerability-analyzer-prototype/sources';
import { buildPdfDefinition, createReportPdf } from '../lib/pdf-report.ts';
test('PDF includes merged detectors and external coverage; analyzer failures remain incomplete', async () => {
  const report = await scanSources(
    [{ file: 'source.js', source: 'eval(input);' }],
    { dependencies: false, eslintSecurity: true },
  );
  report.engines.dependencies.status = 'completed';
  report.engines.external = {
    semgrep: {
      status: 'failed',
      provider: 'Semgrep CE',
      reason: 'ANALYZER_TIMEOUT',
      findings: 0,
      durationMs: 180000,
    },
    snykCode: {
      status: 'not-run',
      provider: 'Snyk Code',
      reason: 'Requires token',
      findings: 0,
      durationMs: 0,
    },
  };
  const definition = JSON.stringify(
    buildPdfDefinition({ report, locale: 'en' }),
  );
  for (const expected of [
    'Semgrep CE',
    'ANALYZER_TIMEOUT',
    'Snyk Code',
    'ESL005',
    'Duplicate reports merged',
    'incomplete',
  ])
    assert.ok(definition.includes(expected), expected);
  const bytes = Buffer.from(
    await (await createReportPdf({ report, locale: 'uk' })).arrayBuffer(),
  );
  assert.equal(bytes.subarray(0, 5).toString(), '%PDF-');
});
