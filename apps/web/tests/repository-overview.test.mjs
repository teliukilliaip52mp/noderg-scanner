import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  repositoryOverview,
  observedRisk,
  riskBand,
} from '../lib/repository-overview.ts';
import { selectFindingEntries } from '../lib/report-insights.ts';

const code = (patch = {}) => ({
  kind: 'code',
  ruleId: 'JS001',
  severity: 'high',
  confidence: 'high',
  cwe: 'CWE-95',
  file: 'src/app.ts',
  line: 1,
  column: 1,
  message: 'Dynamic code',
  recommendation: 'Validate',
  snippet: 'eval(input)',
  ...patch,
});
const dep = (patch = {}) => ({
  kind: 'dependency',
  ruleId: 'SCA001',
  severity: 'critical',
  packageName: 'example',
  version: '1.0.0',
  advisoryId: 'GHSA-1',
  message: 'Advisory',
  usage: { status: 'unknown', evidence: [] },
  dependencyType: 'transitive',
  paths: ['node_modules/example'],
  ...patch,
});
const report = (findings = []) => ({
  findings,
  diagnostics: [],
  engines: {
    code: { status: 'completed', filesScanned: 5, rules: [] },
    dependencies: { status: 'completed', packagesScanned: 20 },
  },
});

test('v3 separates repeated advisories from affected scope and reserves 100 for fully critical scope', () => {
  const one = observedRisk([dep()], 1000);
  const repeated = observedRisk(
    Array.from({ length: 500 }, (_, i) => dep({ advisoryId: 'GHSA-' + i })),
    1000,
  );
  assert.deepEqual(repeated, one);
  assert.equal(one.score, 80);
  assert.equal(one.factors.affectedUnits, 1);
  assert.equal(observedRisk([dep()], 10).score, 82);
  assert.equal(
    observedRisk(
      Array.from({ length: 999 }, (_, i) => dep({ version: '1.' + i })),
      1000,
    ).score,
    99,
  );
  assert.equal(
    observedRisk(
      Array.from({ length: 1000 }, (_, i) => dep({ version: '1.' + i })),
      1000,
    ).score,
    100,
  );
  assert.equal(observedRisk([dep()], NaN).score, 100);
  const mixed = observedRisk(
    [
      dep(),
      dep({ version: '2', severity: 'low' }),
      dep({ version: '3', severity: 'medium' }),
    ],
    100,
  );
  assert.equal(mixed.factors.severity, 60);
  assert.equal(mixed.factors.mix, 20);
  assert.equal(mixed.factors.density, 0.32);
  assert.ok(mixed.score >= one.score);
});

test('risk bands have explicit boundaries and severity anchors', () => {
  for (const [score, expected] of [
    [0, 'low'],
    [19, 'low'],
    [20, 'guarded'],
    [39, 'guarded'],
    [40, 'elevated'],
    [59, 'elevated'],
    [60, 'high'],
    [79, 'high'],
    [80, 'critical'],
    [100, 'critical'],
  ])
    assert.equal(riskBand(score), expected);
  assert.equal(observedRisk([]).score, 0);
  assert.equal(observedRisk([]).highest, null);
  for (const [severity, score] of [
    ['low', 11],
    ['medium', 28],
    ['high', 70],
    ['critical', 100],
  ])
    assert.equal(observedRisk([code({ severity })]).score, score);
});

test('duplicates, lockfile paths and detector order do not inflate risk', () => {
  const a = code();
  const b = code({
    ruleId: 'QL:js/test',
    engine: 'codeql',
    severity: 'critical',
  });
  assert.deepEqual(observedRisk([a, b]), observedRisk([b, a]));
  assert.equal(observedRisk([a, a, { ...a, ruleId: 'SEM001' }]).score, 70);
  assert.equal(
    observedRisk([dep(), dep({ paths: ['client/node_modules/example'] })])
      .score,
    100,
  );
  assert.equal(
    observedRisk([code({ cwe: '' }), code({ cwe: '', ruleId: 'JS002' })]).score,
    70,
  );
});

test('volume is monotonic and bounded by the highest severity', () => {
  for (const [severity, ceiling] of [
    ['low', 11],
    ['medium', 28],
    ['high', 70],
    ['critical', 100],
  ]) {
    let previous = 0;
    for (const count of [1, 2, 10, 100, 1000]) {
      const score = observedRisk(
        Array.from({ length: count }, (_, i) =>
          code({ severity, file: 'file-' + i + '.ts' }),
        ),
      ).score;
      assert.ok(score >= previous);
      assert.ok(score <= ceiling);
      previous = score;
    }
    assert.equal(previous, ceiling);
  }
});

test('a completed empty scan has zero observed risk; unavailable and partial scans remain distinct', () => {
  const complete = repositoryOverview(report());
  assert.equal(complete.score, 0);
  assert.equal(complete.coverage, 'complete');
  assert.deepEqual(complete.gaps, []);
  const empty = report();
  empty.engines.code.filesScanned = 0;
  empty.engines.dependencies = { status: 'not-run', packagesScanned: 0 };
  const unavailable = repositoryOverview(empty);
  assert.equal(unavailable.score, null);
  assert.equal(unavailable.band, null);
  assert.equal(unavailable.coverage, 'unavailable');
  assert.equal(unavailable.codeRisk, null);
  assert.equal(unavailable.dependencyRisk, null);
  const partial = report();
  partial.engines.code.status = 'partial';
  partial.engines.dependencies.status = 'partial';
  const result = repositoryOverview(partial);
  assert.equal(result.score, 0);
  assert.equal(result.coverage, 'limited');
  assert.deepEqual(result.gaps, ['codePartial', 'dependenciesPartial']);
  const failed = report([code()]);
  failed.engines.code.status = 'failed';
  failed.engines.dependencies.status = 'failed';
  assert.equal(repositoryOverview(failed).coverage, 'limited');
  assert.equal(repositoryOverview(failed).score, 58);
});

test('coverage includes failed tools, diagnostics and skipped files, but not an optional disabled engine', () => {
  const input = report();
  input.engines.external = {
    snykCode: { status: 'not-run' },
    semgrep: { status: 'completed' },
  };
  assert.equal(repositoryOverview(input).coverage, 'complete');
  input.engines.external.codeql = { status: 'failed' };
  input.engines.external.semgrep.status = 'partial';
  input.engines.eslintSecurity = { status: 'failed' };
  input.diagnostics = [{ code: 'PARSE_ERROR', message: 'Invalid syntax' }];
  input.coverage = { skippedFiles: ['large.ts'] };
  const result = repositoryOverview(input);
  assert.equal(result.coverage, 'limited');
  assert.equal(result.diagnostics, 1);
  assert.equal(result.skippedFiles, 1);
  assert.deepEqual(result.gaps, [
    'eslintIncomplete',
    'external:semgrep',
    'external:codeql',
    'diagnostics',
    'skipped',
  ]);
  assert.equal(
    repositoryOverview({ ...report(), coverage: { skippedFiles: [] } })
      .coverage,
    'complete',
  );
});

test('patterns, files and packages preserve exact original indices and separate advisories from installations', () => {
  const input = report([
    dep(),
    code({ severity: 'medium' }),
    dep({
      advisoryId: 'GHSA-2',
      dependencyType: 'direct',
      usage: { status: 'observed', evidence: [] },
    }),
    code({ line: 2 }),
    dep({ version: '2.0.0', dependencyType: 'unknown' }),
    code({
      file: 'src/b.ts',
      ruleId: 'JS029',
      cwe: 'CWE-798',
      severity: 'low',
    }),
    code({
      file: 'src/b.ts',
      line: 3,
      ruleId: 'JS004',
      cwe: 'CWE-259',
      severity: 'critical',
    }),
  ]);
  const before = structuredClone(input),
    result = repositoryOverview(input);
  assert.deepEqual(input, before);
  assert.equal(result.score, 87);
  assert.equal(result.affectedFiles, 2);
  assert.equal(result.affectedPackages, 1);
  assert.equal(result.affectedVersions, 2);
  assert.equal(result.importedPackages, 1);
  const pkg = result.groups.find((g) => g.kind === 'dependency');
  assert.deepEqual(pkg.indices, [0, 2, 4]);
  assert.equal(pkg.advisories, 2);
  assert.equal(pkg.versions, 2);
  assert.deepEqual(
    result.groups.find((g) => g.ruleId === 'JS001').indices,
    [1, 3],
  );
  assert.deepEqual(result.urgentCode, [3, 6]);
  assert.deepEqual(result.urgentDependencies, [0, 2, 4]);
  assert.deepEqual(result.secrets, [5, 6]);
  assert.deepEqual(result.dependencyTypes, {
    direct: [2],
    transitive: [0],
    unknown: [4],
  });
  assert.deepEqual(result.matrix.code, {
    critical: 1,
    high: 1,
    medium: 1,
    low: 1,
  });
  assert.deepEqual(result.matrix.dependency, {
    critical: 3,
    high: 0,
    medium: 0,
    low: 0,
  });
  assert.equal(result.hotspots[0].file, 'src/app.ts');
  assert.equal(result.hotspots[0].severe, 1);
  assert.deepEqual(JSON.parse(JSON.stringify(result)), result);
});

test('groups and hotspots order deterministically by frequency and severity', () => {
  const result = repositoryOverview(
    report([
      code({ file: 'b.ts', ruleId: 'JS002', cwe: 'CWE-1', severity: 'low' }),
      code({ file: 'a.ts', ruleId: 'JS001', severity: 'medium' }),
      code({ file: 'c.ts', ruleId: 'JS003', severity: 'high' }),
    ]),
  );
  assert.deepEqual(
    result.groups.map((g) => g.ruleId),
    ['JS003', 'JS001', 'JS002'],
  );
  assert.deepEqual(
    result.hotspots.map((g) => g.file),
    ['c.ts', 'a.ts', 'b.ts'],
  );
  const tie = repositoryOverview(
    report([
      code({ file: 'b.ts', ruleId: 'JS002' }),
      code({ file: 'a.ts', ruleId: 'JS001' }),
    ]),
  );
  assert.deepEqual(
    tie.groups.map((g) => g.ruleId),
    ['JS001', 'JS002'],
  );
  assert.deepEqual(
    tie.hotspots.map((g) => g.file),
    ['a.ts', 'b.ts'],
  );
});

test('large dependency reports do not hide code priorities or change AI finding indices', () => {
  const findings = Array.from({ length: 600 }, (_, i) =>
    dep({ advisoryId: 'GHSA-' + i }),
  );
  findings.splice(300, 0, code());
  const input = report(findings),
    overview = repositoryOverview(input);
  assert.equal(overview.total, 601);
  assert.deepEqual(overview.urgentCode, [300]);
  assert.equal(overview.urgentDependencies.length, 600);
  const ai = {
    explanations: [
      {
        findingIndex: 300,
        risk: 'Context',
        conditions: 'Review input origin',
        recommendation: 'Use a safer API',
        missingContext: 'Caller is not shown',
      },
    ],
  };
  const selected = selectFindingEntries(findings, ai, { ai: 'with' }).filter(
    (item) => overview.urgentCode.includes(item.index),
  );
  assert.equal(selected.length, 1);
  assert.equal(selected[0].index, 300);
  assert.equal(selected[0].finding, findings[300]);
  assert.equal(repositoryOverview({ ...input, ai }).score, overview.score);
});

test('a single analyzed scope can provide observed risk without claiming full coverage', () => {
  const input = report([dep()]);
  input.engines.code = { status: 'failed', filesScanned: 0 };
  let result = repositoryOverview(input);
  assert.equal(result.codeRisk, null);
  assert.equal(result.dependencyRisk.score, 81);
  assert.equal(result.score, 81);
  assert.equal(result.coverage, 'limited');
  input.findings = [code()];
  input.engines.code = { status: 'completed', filesScanned: 1 };
  input.engines.dependencies = { status: 'not-run', packagesScanned: 0 };
  result = repositoryOverview(input);
  assert.equal(result.dependencyRisk, null);
  assert.equal(result.score, 70);
});

test('low-confidence indexing patterns do not make a mostly low report dangerous', () => {
  const findings = Array.from({ length: 23 }, (_, index) =>
    code({
      ruleId: 'ESL012',
      severity: 'low',
      confidence: 'low',
      file: index === 0 ? 'Multimap.js' : 'shell.js',
      line: index + 1,
    }),
  );
  findings.push(
    code({
      ruleId: 'ESL004',
      severity: 'medium',
      confidence: 'low',
      file: 'fixtures/getChunks.js',
    }),
  );
  const input = report(findings);
  input.engines.code.filesScanned = 14;
  input.engines.dependencies = { status: 'failed', packagesScanned: 0 };
  const overview = repositoryOverview(input);
  assert.equal(overview.score, 11);
  assert.equal(overview.band, 'low');
  assert.equal(overview.coverage, 'limited');
  assert.equal(overview.dependencyRisk, null);
  assert.deepEqual(overview.gaps, ['dependenciesUnavailable']);
  assert.equal(findings[23].severity, 'medium');
});

test('confidence affects code prioritization while advisory severity and serious findings remain visible', () => {
  const lowConfidence = observedRisk([code({ confidence: 'low' })], 20);
  const mediumConfidence = observedRisk([code({ confidence: 'medium' })], 20);
  const highConfidence = observedRisk([code({ confidence: 'high' })], 20);
  assert.ok(lowConfidence.score < mediumConfidence.score);
  assert.ok(mediumConfidence.score < highConfidence.score);
  assert.equal(observedRisk([dep({ confidence: 'low' })], 20).score, 81);
  const input = report([code({ confidence: 'low', severity: 'critical' })]);
  assert.equal(repositoryOverview(input).urgentCode.length, 1);
  assert.equal(repositoryOverview(input).matrix.code.critical, 1);
  assert.equal(
    observedRisk([code({ confidence: undefined })], 20).score,
    mediumConfidence.score,
  );
});

test('adding weaker evidence never lowers a score in an unchanged scanned scope', () => {
  const findings = [code({ severity: 'critical', file: 'critical.js' })];
  let previous = observedRisk(findings, 100).score;
  for (let i = 0; i < 99; i++) {
    findings.push(
      code({ severity: 'low', confidence: 'low', file: 'weak-' + i + '.js' }),
    );
    const next = observedRisk(findings, 100).score;
    assert.ok(next >= previous);
    previous = next;
  }
  const before = observedRisk(findings, 100).score;
  findings.push(
    code({ severity: 'medium', confidence: 'high', file: 'weak-0.js' }),
  );
  assert.ok(observedRisk(findings, 100).score >= before);
  assert.equal(
    observedRisk([code({ severity: 'critical', confidence: 'low' })]).score,
    50,
  );
  assert.equal(
    observedRisk([code({ severity: 'critical', confidence: 'high' })]).score,
    100,
  );
});
