import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  DEFAULT_ANALYSIS_SELECTION,
  normalizeAnalysisSelection,
} from '../lib/analysis-options.ts';
import { analyzeRepository } from '../lib/analyze-repository.ts';
import { externalAnalysis } from '../lib/external-analysis.ts';
import { repositoryOverview } from '../lib/repository-overview.ts';
import { runPipeline } from '../lib/run-pipeline.ts';

const only = (key) =>
  Object.fromEntries(
    Object.keys(DEFAULT_ANALYSIS_SELECTION).map((name) => [name, name === key]),
  );
const archive = (entries) => ({
  files: new Map(entries),
  totalFiles: entries.length,
  skipped: [],
});
const options = { ai: false, locale: 'uk', progress() {} };
const runtime = {
  disabled: false,
  npm: 'fake-npm',
  semgrep: 'fake-semgrep',
  codeql: 'fake-codeql',
  snyk: 'fake-snyk',
  snykReady: true,
  privateCodeql: true,
};
const never = async () => {
  throw Error('unselected provider must not run');
};

test('analysis choices default to all local analyzers with explicit cloud opt-in and reject malformed selections', () => {
  const selection = normalizeAnalysisSelection();
  assert.deepEqual(selection, DEFAULT_ANALYSIS_SELECTION);
  assert.equal(selection.snykCode, false);
  selection.ast = false;
  assert.equal(DEFAULT_ANALYSIS_SELECTION.ast, true);
  assert.equal(normalizeAnalysisSelection({ snykCode: true }).snykCode, true);
  for (const invalid of [
    null,
    false,
    [],
    'ast',
    new Date(),
    { ast: 1 },
    { unknown: true },
    { ast: 'false' },
  ])
    assert.throws(
      () => normalizeAnalysisSelection(invalid),
      /INVALID_ANALYSIS_SELECTION/,
    );
  assert.throws(
    () => normalizeAnalysisSelection(only('none')),
    /ANALYSIS_REQUIRED/,
  );
});

test('AST-only selection never runs SCA, ESLint or external providers and records omitted scope honestly', async () => {
  const phases = [];
  const result = await analyzeRepository(
    archive([
      ['index.js', 'eval(userInput);'],
      ['package-lock.json', '{invalid'],
    ]),
    'fixture',
    {
      ...options,
      analysis: only('ast'),
      progress: (phase) => phases.push(phase),
    },
    {
      runtime: () => runtime,
      audit: never,
      external: never,
    },
  );
  assert.ok(result.report.findings.some((f) => f.ruleId === 'JS001'));
  assert.ok(
    result.report.findings.every((f) => f.kind === 'code' && !f.engine),
  );
  assert.equal(result.report.engines.dependencies.status, 'not-run');
  assert.equal(result.report.engines.eslintSecurity.status, 'not-run');
  assert.equal(result.report.engines.code.status, 'completed');
  assert.equal(result.report.coverage.lockfiles.length, 0);
  assert.deepEqual(result.report.analysis, only('ast'));
  assert.deepEqual(result.report.diagnostics, []);
  assert.ok(
    !phases.some((phase) =>
      [
        'eslint',
        'dependencies',
        'npmAudit',
        'semgrep',
        'codeql',
        'snykCode',
      ].includes(phase),
    ),
  );
  assert.equal(repositoryOverview(result.report).dependencyRisk, null);
  assert.equal(repositoryOverview(result.report).coverage, 'limited');
});

test('SCA-only selection preserves package import evidence without emitting AST findings or claiming AST coverage', async () => {
  let audits = 0;
  const result = await analyzeRepository(
    archive([
      ['index.js', 'import demo from "demo"; eval(userInput); demo();'],
      [
        'package-lock.json',
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            '': { dependencies: { demo: '1.0.0' } },
            'node_modules/demo': { version: '1.0.0' },
          },
        }),
      ],
    ]),
    'fixture',
    { ...options, analysis: only('dependencies') },
    {
      runtime: () => runtime,
      audit: async () => {
        audits++;
        return {
          advisories: {
            demo: [
              {
                id: 1,
                title: 'Synthetic advisory',
                severity: 'high',
                vulnerable_versions: '<2.0.0',
                url: 'https://github.com/advisories/GHSA-fixture',
              },
            ],
          },
          fixes: new Map(),
          metaPackages: [],
        };
      },
      external: never,
    },
  );
  assert.equal(audits, 1);
  assert.equal(result.report.findings.length, 1);
  assert.equal(result.report.findings[0].kind, 'dependency');
  assert.equal(result.report.findings[0].usage.status, 'observed');
  assert.equal(result.report.engines.code.status, 'not-run');
  assert.equal(result.report.engines.code.filesScanned, 0);
  assert.equal(result.report.engines.dependencies.status, 'completed');
  assert.equal(repositoryOverview(result.report).codeRisk, null);
});

test('ESLint can run with AST rules off and contributes an observed code score', async () => {
  const result = await analyzeRepository(
    archive([['index.js', 'eval(userInput);']]),
    'fixture',
    { ...options, analysis: only('eslint') },
    { runtime: () => runtime, audit: never, external: never },
  );
  assert.equal(result.report.engines.code.status, 'not-run');
  assert.equal(result.report.engines.eslintSecurity.status, 'completed');
  assert.ok(result.report.findings.length);
  assert.ok(
    result.report.findings.every((f) => f.engine === 'eslint-security'),
  );
  assert.ok(repositoryOverview(result.report).codeRisk.score > 0);
  assert.equal(repositoryOverview(result.report).coverage, 'limited');
});

test('external-only scans do not run the local parser and unselected CLIs never spawn', async () => {
  const phases = [];
  const result = await analyzeRepository(
    archive([['index.js', 'not valid syntax {{{']]),
    'fixture',
    {
      ...options,
      analysis: only('semgrep'),
      progress: (phase) => phases.push(phase),
    },
    {
      runtime: () => runtime,
      audit: never,
      external: async (_, config) => {
        assert.deepEqual(config.analysis, only('semgrep'));
        config.progress('semgrep');
        return {
          findings: [],
          diagnostics: [],
          engines: {
            semgrep: {
              status: 'completed',
              findings: 0,
              provider: 'fixture',
              reason: 'done',
              durationMs: 1,
            },
          },
        };
      },
    },
  );
  assert.deepEqual(result.report.diagnostics, []);
  assert.deepEqual(phases, ['semgrep']);
  const overview = repositoryOverview(result.report);
  assert.equal(overview.score, 0);
  assert.equal(overview.coverage, 'limited');
  const skipped = await externalAnalysis(
    new Map([['index.js', 'eval(input);']]),
    { runtime, analysis: only('ast'), runner: never },
  );
  assert.deepEqual(skipped.findings, []);
  assert.deepEqual(skipped.diagnostics, []);
  for (const engine of Object.values(skipped.engines)) {
    assert.equal(engine.status, 'not-run');
    assert.equal(engine.reason, 'Not selected for this run.');
  }
});

test('active pipeline never marks deliberately omitted analyzers as completed', () => {
  const stages = runPipeline(
    {
      phase: 'report',
      progress: 98,
      aiRequested: false,
      analysis: only('ast'),
    },
    { npmAudit: true, semgrep: true, codeql: true, snykCode: true },
  );
  for (const name of [
    'eslint',
    'dependencies',
    'npmAudit',
    'semgrep',
    'codeql',
    'snykCode',
    'ai',
  ])
    assert.equal(
      stages.find((stage) => stage.phase === name).state,
      'disabled',
    );
  assert.equal(stages.find((stage) => stage.phase === 'code').state, 'done');
});
