import assert from 'node:assert/strict';
import { test } from 'node:test';
import { scanSources } from 'node-vulnerability-analyzer-prototype';
import { repositoryOverview } from '../lib/repository-overview.ts';
import {
  buildPdfDefinition,
  createReportPdf,
  reportFilename,
  PDF_FINDING_LIMIT,
} from '../lib/pdf-report.ts';

test('PDF overview matches the dashboard index, matrix and coverage using the full saved report', async () => {
  const report = await scanSources(
    [{ file: 'examples/app.ts', source: 'eval(input);' }],
    { dependencies: false },
  );
  const overview = repositoryOverview(report);
  const document = JSON.stringify(buildPdfDefinition({ report, locale: 'en' }));
  assert.ok(document.includes(overview.method));
  assert.ok(document.includes(overview.score + ' / 100'));
  assert.ok(document.includes('Examples and demos: 1'));
  assert.ok(
    document.includes('These findings remain in the report and overall score'),
  );
  for (const label of [
    'Strongest signal weight',
    'Severity-weighted exposure',
    'Where the risk is concentrated',
    'What keeps recurring',
    'Analysis has limitations',
  ])
    assert.ok(document.includes(label), label);
});

test('PDF renderer embeds fonts and emits an actual document for all three locales', async () => {
  const report = await scanSources(
    [{ file: 'приклади/Überprüfung.js', source: 'eval(input);' }],
    { dependencies: false },
  );
  for (const locale of ['uk', 'en', 'de']) {
    const blob = await createReportPdf({ report, locale });
    assert.equal(blob.type, 'application/pdf');
    const bytes = Buffer.from(await blob.arrayBuffer());
    assert.equal(bytes.subarray(0, 5).toString(), '%PDF-');
    assert.ok(bytes.length > 15000);
    assert.match(bytes.toString('latin1'), /Roboto/);
  }
});

test('export preserves input, metadata and source indexes while sorting by severity', async () => {
  const report = await scanSources(
    [
      {
        file: 'source.js',
        source: `eval(input); require('child_process').exec(command);`,
      },
    ],
    { dependencies: false },
  );
  const before = JSON.stringify(report);
  const run = {
    id: 'example-run',
    repository: 'owner/repo',
    branch: 'feature/export',
    commit: 'abcdef1234567890',
    status: 'completed',
  };
  const document = buildPdfDefinition({ report, run, locale: 'en' });
  const serialized = JSON.stringify(document);
  assert.equal(JSON.stringify(report), before);
  for (const value of [
    'owner/repo',
    'feature/export',
    'abcdef1234567890',
    'example-run',
    'JS001',
    'JS003',
    'Europe/Kyiv',
  ])
    assert.ok(serialized.includes(value), value);
  assert.equal(document.pageSize, 'A4');
  assert.ok(serialized.includes('incomplete'));
  assert.equal(document.info.author, 'NodeRG scanner');
});

test('empty and skipped scans never claim certified security; filenames are bounded', async () => {
  const report = await scanSources(
    [{ file: 'safe.js', source: 'const x = 1;' }],
    { dependencies: false, target: '../../Проєкт/Überprüfung?name=<script>' },
  );
  const input = { report, locale: 'uk' };
  const serialized = JSON.stringify(buildPdfDefinition(input));
  assert.ok(serialized.includes('не сертифікат'));
  assert.ok(serialized.includes('Покриття перевірки неповне'));
  const name = reportFilename(input);
  assert.ok(name.endsWith('-uk.pdf'));
  assert.ok(!/[\/\\<>?]/.test(name));
  assert.ok(name.length < 120);
});

test('advisory text remains plain text and unsafe hyperlink protocols are excluded', async () => {
  const report = await scanSources(
    [{ file: 'safe.js', source: 'const x=1;' }],
    { dependencies: false },
  );
  report.findings.push({
    kind: 'dependency',
    ruleId: 'SCA001',
    severity: 'high',
    confidence: 'high',
    advisoryId: '1',
    url: 'javascript:alert(1)',
    packageName: 'package',
    version: '1.0.0',
    vulnerableRange: '<2.0.0',
    dependencyType: 'unknown',
    paths: ['yarn.lock#package'],
    message: '<script>alert(1)</script>',
    recommendation: 'Upgrade',
    usage: { status: 'unknown', evidence: [] },
  });
  report.summary.total = 1;
  report.summary.dependencies = 1;
  report.summary.bySeverity.high = 1;
  const serialized = JSON.stringify(
    buildPdfDefinition({ report, locale: 'en' }),
  );
  assert.ok(serialized.includes('<script>alert(1)</script>'));
  assert.ok(!serialized.includes('javascript:'));
});

test('large reports explicitly disclose PDF detail limits without changing overview totals', async () => {
  const report = await scanSources(
    [{ file: 'unsafe.js', source: 'eval(input);' }],
    { dependencies: false },
  );
  const finding = report.findings[0];
  report.findings = Array.from({ length: PDF_FINDING_LIMIT + 1 }, (_, i) => ({
    ...finding,
    line: i + 1,
  }));
  report.summary.total = report.findings.length;
  report.summary.code = report.findings.length;
  report.summary.bySeverity.medium = report.findings.length;
  const serialized = JSON.stringify(
    buildPdfDefinition({ report, locale: 'en' }),
  );
  assert.ok(serialized.includes('first 1000 of 1001'));
  assert.equal((serialized.match(/CWE-95/g) || []).length, PDF_FINDING_LIMIT);
});

test('diagnostics and optional AI explanations retain limitations and finding references', async () => {
  const report = await scanSources(
    [{ file: 'unsafe.js', source: 'eval(input);' }],
    { dependencies: false },
  );
  report.diagnostics = Array.from({ length: 201 }, () => ({
    code: 'UNSUPPORTED_DEPENDENCY',
    level: 'warning',
    file: 'yarn.lock',
    message: 'Workspace entry skipped.',
  }));
  const ai = {
    status: 'completed',
    model: 'fixture-model',
    explanations: [
      {
        findingIndex: 0,
        risk: 'Fixture risk',
        conditions: 'Fixture conditions',
        recommendation: 'Fixture recommendation',
        missingContext: 'Fixture missing context',
      },
    ],
  };
  const serialized = JSON.stringify(
    buildPdfDefinition({ report, locale: 'en', ai }),
  );
  for (const value of [
    'first 200 of 201',
    'Fixture risk',
    'Fixture conditions',
    'Fixture recommendation',
    'Fixture missing context',
    'AI explanations are advisory',
  ])
    assert.ok(serialized.includes(value), value);
});

test('PDF includes expanded AI evidence and ordered steps, excludes blank and out-of-range legacy entries', async () => {
  const report = await scanSources([{ file: 'a.js', source: 'eval(input)' }], {
    dependencies: false,
  });
  const explanation = {
    findingIndex: 0,
    summary: 'Readable summary fixture',
    evidence: 'Observed code fixture',
    risk: 'Conditional impact',
    conditions: 'Required conditions',
    recommendation: 'Concrete fix',
    missingContext: 'Missing proof',
    remediationSteps: ['First change the call', 'Then verify rejected input'],
  };
  const ai = {
    status: 'completed',
    model: 'test',
    explanations: [
      explanation,
      {
        findingIndex: 0,
        risk: '####',
        conditions: '####',
        recommendation: '####',
        missingContext: '####',
      },
      {
        ...explanation,
        findingIndex: 999,
        risk: 'Out of range should not appear',
      },
    ],
  };
  const doc = JSON.stringify(buildPdfDefinition({ report, locale: 'en', ai }));
  for (const text of [
    'Readable summary fixture',
    'Observed code fixture',
    'First change the call',
    'Then verify rejected input',
    'What still needs checking',
  ])
    assert.ok(doc.includes(text), text);
  assert.ok(doc.includes('"ol"'));
  assert.ok(!doc.includes('####'));
  assert.ok(!doc.includes('Out of range should not appear'));
});

test('PDF includes the stored summary unchanged and does not request a new generation', async () => {
  const report = await scanSources(
    [{ file: 'app.js', source: 'eval(input)' }],
    { dependencies: false },
  );
  const summary = {
    status: 'completed',
    language: 'uk',
    promptVersion: 'report-v1',
    overview: 'Збережений загальний висновок про динамічне виконання коду.',
    priorities: [
      {
        findingIndex: 0,
        reason: 'Перевірити джерело аргументу цього виклику.',
      },
    ],
    actionPlan: ['Використати явний набір дозволених операцій.'],
    limitations: 'Статичний аналіз не доводить можливості експлуатації.',
  };
  const text = JSON.stringify(
    buildPdfDefinition({
      report,
      locale: 'de',
      ai: { status: 'not-requested', explanations: [], summary },
    }),
  );
  assert.ok(text.includes(summary.overview));
  assert.ok(text.includes(summary.limitations));
  assert.ok(text.includes('UK'));
});
