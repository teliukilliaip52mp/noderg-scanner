import assert from 'node:assert/strict';
import { test } from 'node:test';
import { aggregateFindings, scanSources } from '../dist/index.js';

const code = (overrides = {}) => ({
  kind: 'code',
  ruleId: 'JS001',
  severity: 'high',
  confidence: 'high',
  file: 'src/a.js',
  line: 1,
  column: 1,
  endLine: 1,
  endColumn: 12,
  cwe: 'CWE-95',
  message: 'eval',
  recommendation: 'avoid',
  snippet: 'eval(input)',
  ...overrides,
});
const dependency = (overrides = {}) => ({
  kind: 'dependency',
  ruleId: 'SCA001',
  severity: 'high',
  confidence: 'high',
  advisoryId: '123',
  url: 'https://github.com/advisories/GHSA-test',
  packageName: 'demo',
  version: '1.0.0',
  vulnerableRange: '<2',
  dependencyType: 'transitive',
  paths: ['node_modules/demo'],
  message: 'demo',
  recommendation: 'update',
  usage: { status: 'unknown', evidence: [] },
  ...overrides,
});

test('AST and ESLint share one finding while retaining both detectors and input immutability', async () => {
  const report = await scanSources([{ file: 'a.js', source: 'eval(input)' }], {
    dependencies: false,
    eslintSecurity: true,
  });
  assert.equal(report.summary.code, 1);
  assert.deepEqual(
    report.findings[0].detectors.map((d) => d.ruleId),
    ['JS001', 'ESL005'],
  );
  assert.deepEqual(report.aggregation, {
    rawFindings: 2,
    uniqueFindings: 1,
    duplicatesMerged: 1,
  });
  const input = [code(), code({ ruleId: 'ESL005', engine: 'eslint-security' })];
  const before = structuredClone(input);
  const merged = aggregateFindings(input);
  assert.deepEqual(input, before);
  merged.findings[0].snippet = 'changed';
  assert.equal(input[0].snippet, 'eval(input)');
});
test('distinct risks, source files, lines, disjoint operations and same-engine rules stay separate', () => {
  for (const other of [
    { cwe: 'CWE-78', engine: 'codeql', ruleId: 'QL:cmd' },
    { file: 'src/b.js', engine: 'eslint-security', ruleId: 'ESL005' },
    { line: 2, engine: 'eslint-security', ruleId: 'ESL005' },
    { column: 20, endColumn: 30, engine: 'eslint-security', ruleId: 'ESL005' },
    { ruleId: 'JS002' },
  ])
    assert.equal(
      aggregateFindings([code(), code(other)]).findings.length,
      2,
      JSON.stringify(other),
    );
});
test('cross-tool span matches retain three detectors without inflating severity', () => {
  const merged = aggregateFindings([
    code({ ruleId: 'SEM005', engine: 'semgrep', cwe: 'CWE-78', column: 3 }),
    code({ ruleId: 'QL:command', engine: 'codeql', cwe: 'CWE-78', column: 2 }),
    code({ ruleId: 'JS003', cwe: 'CWE-78', severity: 'medium' }),
  ]);
  assert.equal(merged.findings.length, 1);
  assert.equal(merged.findings[0].severity, 'medium');
  assert.equal(merged.findings[0].detectors.length, 3);
});
test('merging an external finding preserves every supplied CWE', () => {
  const merged = aggregateFindings([
    code(),
    code({
      engine: 'codeql',
      ruleId: 'QL:code',
      cwe: 'CWE-94',
      cwes: ['CWE-94', 'CWE-95'],
    }),
  ]);
  assert.deepEqual(merged.findings[0].cwes, ['CWE-95', 'CWE-94']);
});
test('explicit template and memory equivalences work across different CWE labels', () => {
  assert.equal(
    aggregateFindings([
      code({ ruleId: 'JS036', cwe: 'CWE-943', column: 21, endColumn: 93 }),
      code({
        ruleId: 'QL:js/code-injection',
        sourceRule: 'js/code-injection',
        engine: 'codeql',
        cwe: 'CWE-94',
        column: 29,
        endColumn: 93,
      }),
    ]).findings.length,
    1,
  );
  for (const [sem, cwe, sourceRule, qlCwe] of [
    ['SEM006', 'CWE-1336', 'js/code-injection', 'CWE-94'],
    ['SEM004', 'CWE-789', 'js/resource-exhaustion', 'CWE-400'],
  ]) {
    assert.equal(
      aggregateFindings([
        code({ ruleId: sem, engine: 'semgrep', cwe }),
        code({
          ruleId: 'QL:' + sourceRule,
          sourceRule,
          engine: 'codeql',
          cwe: qlCwe,
        }),
      ]).findings.length,
      1,
    );
  }
});
test('same package/version/advisory across lockfiles merges paths, evidence and fixes', () => {
  const fix = {
    lockfile: 'b/package-lock.json',
    name: 'demo',
    version: '2.0.0',
    breaking: true,
  };
  const result = aggregateFindings([
    dependency(),
    dependency({
      advisoryId: 'another-registry-id',
      paths: ['b/node_modules/demo'],
      dependencyType: 'direct',
      fixes: [fix],
    }),
  ]);
  assert.equal(result.findings.length, 1);
  assert.deepEqual(result.findings[0].paths, [
    'b/node_modules/demo',
    'node_modules/demo',
  ]);
  assert.deepEqual(result.findings[0].fixes, [fix]);
  assert.equal(result.findings[0].dependencyType, 'direct');
  for (const overrides of [
    { version: '1.1.0' },
    { url: 'https://github.com/advisories/GHSA-other' },
    { packageName: 'other' },
  ])
    assert.equal(
      aggregateFindings([dependency(), dependency(overrides)]).findings.length,
      2,
    );
});
