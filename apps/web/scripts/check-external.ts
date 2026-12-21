import { readFile, mkdir, writeFile } from 'node:fs/promises';
import { externalAnalysis } from '../lib/external-analysis.ts';
import { analyzerRuntime, projectRoot } from '../lib/analyzer-runtime.ts';
import { join } from 'node:path';
import assert from 'node:assert/strict';
import { aggregateFindings } from 'node-vulnerability-analyzer-prototype/sources';
import { scanSources } from 'node-vulnerability-analyzer-prototype/sources';
import { semgrepRules } from 'node-vulnerability-analyzer-prototype/rules';
import { ruleExamples } from '../lib/rule-examples.ts';
const additions = JSON.parse(
  await readFile(
    join(projectRoot, 'apps/web/analyzers/semgrep-fixtures.json'),
    'utf8',
  ),
) as { id: string; unsafe: string; safe: string }[];
const files = new Map([
  [
    'typed-fixture.ts',
    'export const typedFixture: string = "TypeScript extraction smoke";',
  ],
  [
    'fixture.js',
    await readFile(
      join(projectRoot, 'examples/ast-lab/external-unsafe.js'),
      'utf8',
    ),
  ],
]);
for (const f of additions) files.set('unsafe/' + f.id + '.js', f.unsafe);
for (const rule of semgrepRules)
  files.set('docs/' + rule.id + '.js', ruleExamples[rule.id]!.unsafe);
const runtime = analyzerRuntime();
if (process.argv.includes('--semgrep-only')) runtime.codeql = null;
const result = await externalAnalysis(files, {
  repositoryPrivate: false,
  runtime,
  progress: (engine) => console.log('Checking ' + engine + '…'),
});
if (runtime.codeql && !runtime.disabled)
  assert.equal(
    result.engines.codeql.status,
    'completed',
    result.engines.codeql.reason,
  );
if (runtime.semgrep)
  assert.equal(
    result.engines.semgrep.status,
    'completed',
    result.engines.semgrep.reason,
  );
if (result.engines.semgrep.status === 'completed')
  assert.deepEqual(
    [
      ...new Set(
        result.findings
          .filter((f) => f.engine === 'semgrep')
          .map((f) => f.ruleId),
      ),
    ].sort(),
    semgrepRules.map((r) => r.id).sort(),
  );
for (const f of additions)
  assert.ok(
    result.findings.some(
      (hit) => hit.ruleId === f.id && hit.file === 'unsafe/' + f.id + '.js',
    ),
    'Missing own-file fixture: ' + f.id,
  );
for (const rule of semgrepRules)
  assert.ok(
    result.findings.some(
      (f) => f.ruleId === rule.id && f.file === 'docs/' + rule.id + '.js',
    ),
    'Missing documented example: ' + rule.id,
  );
const safeRuntime = { ...runtime, codeql: null, snyk: null, snykReady: false };
const safe = await externalAnalysis(
  new Map([
    ...semgrepRules.map(
      (rule) =>
        ['docs-safe/' + rule.id + '.js', ruleExamples[rule.id]!.safer] as [
          string,
          string,
        ],
    ),
    ...additions.map(
      (f) => ['safe/' + f.id + '.js', f.safe] as [string, string],
    ),
    ...additions
      .filter((f) => f.unsafe.includes('import '))
      .map(
        (f) =>
          [
            'foreign/' + f.id + '.js',
            f.unsafe.replace(/from '[^']+'/g, "from './unrelated'"),
          ] as [string, string],
      ),
    ...additions.map(
      (f) =>
        [
          'overwrite/' + f.id + '.js',
          f.unsafe.replace(
            'value=transformInput(value)',
            'value="fixed-value"',
          ),
        ] as [string, string],
    ),
    [
      'safe.js',
      await readFile(
        join(projectRoot, 'examples/ast-lab/external-safe.js'),
        'utf8',
      ),
    ],
  ]),
  { runtime: safeRuntime },
);
assert.equal(safe.findings.length, 0, JSON.stringify(safe));
if (runtime.semgrep) assert.equal(safe.engines.semgrep.status, 'completed');
const aggregation = aggregateFindings(result.findings).aggregation;
const ast = await scanSources(
  [...files].map(([file, source]) => ({ file, source })),
  { dependencies: false },
);
const combined = aggregateFindings([...ast.findings, ...result.findings]);
assert.ok(
  combined.aggregation.duplicatesMerged > 0,
  'Cross-engine overlapping findings must merge',
);
await mkdir(join(projectRoot, 'reports'), { recursive: true });
await writeFile(
  join(projectRoot, 'reports/external-smoke.json'),
  JSON.stringify(result, null, 2),
);
console.log(
  JSON.stringify({
    engines: result.engines,
    aggregation,
    combinedAstSemgrep: combined.aggregation,
    negativeFixtureFindings: safe.findings.length,
    findings: result.findings.map((f) => ({
      rule: f.ruleId,
      file: f.file,
      line: f.line,
      cwe: f.cwe,
    })),
    diagnostics: result.diagnostics,
  }),
);
