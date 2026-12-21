import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  severityDistribution,
  dependencyExplanation,
  selectFindingEntries,
  explainedFindingIndices,
  analysisCoverageReasons,
  coverageGapLabel,
  engineFindingIndices,
  externalEngineReason,
  codeFileContext,
  codeContextGroups,
} from '../lib/report-insights.ts';
import { diagnosticHelp, faqs, localize } from '../lib/help-content.ts';

test('file context keeps all findings and original indices, without treating other files as safe', () => {
  for (const file of [
    'examples/unsafe.js',
    'src/rule-examples.ts',
    'demo/index.ts',
    'samples/a.js',
  ])
    assert.equal(codeFileContext(file), 'examples');
  for (const file of [
    'apps/web/tests/a.mjs',
    'src/a.spec.ts',
    'src/a.test.tsx',
    'C:\\repo\\fixtures\\a.js',
    '__tests__/a.js',
  ])
    assert.equal(codeFileContext(file), 'tests');
  for (const file of [
    'src/server.ts',
    'scripts/build.mjs',
    'src/testament.js',
    'src/examples-service.ts',
  ])
    assert.equal(
      codeFileContext(file),
      file.endsWith('examples-service.ts') ? 'examples' : 'other',
    );
  const findings = [
    { kind: 'code', file: 'src/server.ts' },
    { kind: 'code', file: 'examples/a.js' },
    { kind: 'dependency', packageName: 'example' },
    { kind: 'code', file: 'tests/a.mjs' },
  ];
  const snapshot = JSON.stringify(findings);
  assert.deepEqual(codeContextGroups(findings), {
    tests: [3],
    examples: [1],
    other: [0],
  });
  assert.equal(JSON.stringify(findings), snapshot);
});

test('stage navigation includes merged detector evidence without reindexing findings', () => {
  assert.match(
    externalEngineReason('en', 'codeql', {
      status: 'interrupted',
      reason: 'CodeQL requires confirmed public-repository scope.',
    }),
    /interrupted before completion/,
  );
  assert.match(
    externalEngineReason('en', 'codeql', {
      status: 'not-run',
      reason: 'Cancelled during this stage before a result was available.',
    }),
    /interrupted/,
  );
  assert.match(
    externalEngineReason('en', 'semgrep', {
      status: 'not-run',
      reason: 'Waiting for this analysis stage.',
    }),
    /has not started/,
  );
  const findings = [
    { kind: 'code', engine: 'ast', detectors: [{ engine: 'eslint-security' }] },
    { kind: 'dependency' },
    { kind: 'code', engine: 'codeql' },
    { kind: 'code', engine: 'snyk-code' },
    { kind: 'code' },
  ];
  assert.deepEqual(engineFindingIndices(findings, 'ast'), [0, 4]);
  assert.deepEqual(engineFindingIndices(findings, 'eslint'), [0]);
  assert.deepEqual(engineFindingIndices(findings, 'dependencies'), [1]);
  assert.deepEqual(engineFindingIndices(findings, 'codeql'), [2]);
  assert.deepEqual(engineFindingIndices(findings, 'snykCode'), [3]);
  assert.deepEqual(engineFindingIndices(findings, 'semgrep'), []);
});

test('incomplete analysis has actionable reasons in every locale, independent of AI completeness', () => {
  const report = {
    findings: [],
    diagnostics: [
      { code: 'PARSE_ERROR', file: 'broken.ts' },
      { code: 'READ_ERROR', file: '' },
    ],
    coverage: { skippedFiles: ['large.ts'] },
    engines: {
      code: { status: 'partial', filesScanned: 1 },
      dependencies: { status: 'not-run', packagesScanned: 0 },
      eslintSecurity: { status: 'failed' },
      external: {
        codeql: { status: 'failed', reason: 'Extractor failed' },
        semgrep: { status: 'partial', reason: 'Time limit' },
        snykCode: { status: 'failed', reason: '' },
      },
    },
  };
  for (const locale of ['uk', 'en', 'de']) {
    const reasons = analysisCoverageReasons(report, locale);
    assert.equal(reasons.length, 8);
    assert.ok(
      reasons.every(
        (reason) => reason.label.length > 10 && reason.detail.length > 30,
      ),
    );
    assert.ok(
      reasons.some((reason) => reason.detail.includes('Extractor failed')),
    );
    assert.deepEqual(reasons.find((reason) => reason.gap === 'skipped').files, [
      'large.ts',
    ]);
    assert.deepEqual(
      reasons.find((reason) => reason.gap === 'diagnostics').files,
      ['broken.ts'],
    );
    assert.ok(
      coverageGapLabel('external:custom-tool', locale).includes('custom-tool'),
    );
    assert.ok(coverageGapLabel('unrecognized', locale).length > 3);
  }
  const complete = {
    findings: [],
    diagnostics: [],
    engines: {
      code: { status: 'completed', filesScanned: 1 },
      dependencies: { status: 'completed', packagesScanned: 1 },
    },
  };
  assert.deepEqual(
    analysisCoverageReasons({ ...complete, ai: { status: 'partial' } }, 'en'),
    [],
  );
  assert.deepEqual(analysisCoverageReasons(complete, 'en'), []);
  assert.deepEqual(
    analysisCoverageReasons(
      { ...complete, interruption: { phase: 'ai' } },
      'en',
    ),
    [],
  );
  assert.ok(
    analysisCoverageReasons(
      { ...complete, interruption: { phase: 'codeql' } },
      'en',
    ).some((item) => item.gap === 'interrupted'),
  );
});

test('findings show accepted AI explanations first without changing saved indices or filters', () => {
  const findings = [
    { kind: 'dependency', severity: 'critical', message: 'package' },
    { kind: 'code', severity: 'low', message: 'TLS' },
    { kind: 'code', severity: 'high', message: 'shell' },
    { kind: 'dependency', severity: 'high', message: 'dependency' },
    { kind: 'code', severity: 'high', message: 'query' },
  ];
  const ai = {
    explanations: [
      {
        findingIndex: 1,
        risk: 'Risk',
        conditions: 'Conditions',
        recommendation: 'Fix',
        missingContext: 'Unknown',
      },
      {
        findingIndex: 3,
        risk: 'Risk',
        conditions: 'Conditions',
        recommendation: 'Fix',
        missingContext: 'Unknown',
      },
      { findingIndex: 1 },
      {
        findingIndex: 0,
        risk: '',
        conditions: '',
        recommendation: '',
        missingContext: '',
      },
      {
        findingIndex: 2,
        risk: '####',
        conditions: '####',
        recommendation: '####',
        missingContext: '####',
      },
      { findingIndex: 999 },
      { findingIndex: -1 },
      { findingIndex: 0.5 },
    ],
  };
  assert.deepEqual([...explainedFindingIndices(findings, ai)], [1, 3]);
  assert.deepEqual(
    selectFindingEntries(findings, ai).map((item) => item.index),
    [1, 3, 2, 4, 0],
  );
  assert.deepEqual(
    selectFindingEntries(findings, ai, { ai: 'with' }).map(
      (item) => item.index,
    ),
    [1, 3],
  );
  assert.deepEqual(
    selectFindingEntries(findings, ai, { ai: 'without' }).map(
      (item) => item.index,
    ),
    [2, 4, 0],
  );
  assert.deepEqual(
    selectFindingEntries(findings, ai, {
      ai: 'with',
      kind: 'code',
      severity: 'low',
      query: ' TLS ',
    }).map((item) => item.index),
    [1],
  );
  assert.equal(selectFindingEntries(findings, null, { ai: 'with' }).length, 0);
  assert.equal(
    selectFindingEntries(findings, undefined, { ai: 'without' }).length,
    5,
  );
  assert.equal(findings[0].kind, 'dependency');
});

test('severity scope changes counts without applying the independent findings filter', () => {
  const findings = [
    { kind: 'code', severity: 'high' },
    { kind: 'code', severity: 'medium' },
    { kind: 'dependency', severity: 'critical' },
    { kind: 'dependency', severity: 'high' },
  ];
  assert.deepEqual(severityDistribution(findings, 'all'), {
    total: 4,
    bySeverity: { critical: 1, high: 2, medium: 1, low: 0 },
  });
  assert.deepEqual(severityDistribution(findings, 'code'), {
    total: 2,
    bySeverity: { critical: 0, high: 1, medium: 1, low: 0 },
  });
  assert.deepEqual(severityDistribution(findings, 'dependency'), {
    total: 2,
    bySeverity: { critical: 1, high: 1, medium: 0, low: 0 },
  });
  assert.deepEqual(severityDistribution([], 'code'), {
    total: 0,
    bySeverity: { critical: 0, high: 0, medium: 0, low: 0 },
  });
});
test('transitive findings explain why missing direct imports do not suppress advisory matches', () => {
  const finding = {
    packageName: 'form-data',
    version: '3.0.2',
    vulnerableRange: '>=3.0.0 <3.0.4',
    dependencyType: 'transitive',
    usage: { status: 'unknown' },
  };
  const explanation = dependencyExplanation(finding, 'en');
  assert.ok(explanation.reason.includes('form-data 3.0.2'));
  assert.equal(explanation.range, '>=3.0.0 <3.0.4');
  assert.ok(explanation.usage.includes('parent package'));
  assert.ok(explanation.action.includes('parent dependency'));
  assert.ok(!explanation.usage.includes('Unknown'));
});
test('direct matches, observed imports and historical missing ranges have explicit explanations', () => {
  const base = {
    packageName: 'package',
    version: '1.0.0',
    vulnerableRange: '',
    dependencyType: 'direct',
    usage: { status: 'observed' },
  };
  for (const locale of ['uk', 'en', 'de']) {
    const explanation = dependencyExplanation(base, locale);
    assert.ok(explanation.range.trim());
    assert.ok(explanation.usage.trim());
    assert.ok(explanation.action.trim());
    assert.ok(!explanation.reason.includes('{'));
  }
});
test('public FAQ and diagnostics have substantive explanations and actions in every locale', () => {
  assert.equal(
    new Set(diagnosticHelp.map((item) => item.code)).size,
    diagnosticHelp.length,
  );
  for (const locale of ['uk', 'en', 'de']) {
    for (const item of diagnosticHelp) {
      assert.ok(localize(locale, item.description).length > 20);
      assert.ok(localize(locale, item.action).length > 30);
    }
    for (const item of faqs) {
      assert.ok(localize(locale, item.question).length > 10);
      assert.ok(localize(locale, item.answer).length > 100);
    }
  }
});
