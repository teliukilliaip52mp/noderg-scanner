import assert from 'node:assert/strict';
import { test } from 'node:test';
import { spawnSync } from 'node:child_process';
import { scanSources, formatText, getExitCode } from '../dist/index.js';
test('text reports preserve code, dependency evidence, diagnostics and independent engine coverage', async () => {
  const report = await scanSources(
    [
      { file: 'app.js', source: 'eval(input);' },
      { file: 'bad.js', source: 'function {' },
    ],
    {
      eslintSecurity: true,
      lockfile: {
        lockfileVersion: 3,
        packages: {
          '': { dependencies: { demo: '1.0.0' } },
          'node_modules/demo': { version: '1.0.0' },
        },
      },
      advisories: {
        demo: [
          {
            id: 1,
            url: 'https://github.com/advisories/GHSA-fixture',
            title: 'Fixture advisory',
            severity: 'high',
            vulnerable_versions: '<2',
          },
        ],
      },
    },
  );
  const before = structuredClone(report);
  const text = formatText(report);
  for (const part of [
    'app.js:1:1',
    'JS001',
    'ESLint security:',
    'demo@1.0.0',
    'advisory 1',
    'Usage: unknown',
    'PARSE_ERROR',
    'Recommendation:',
    'Findings: 2',
  ])
    assert.ok(text.includes(part), part);
  assert.deepEqual(report, before);
  assert.equal(getExitCode(report, 'critical'), 2);
});
test('exit status honors failed or partial external engines even without diagnostics', async () => {
  const report = await scanSources(
    [{ file: 'safe.js', source: 'const value=1;' }],
    { dependencies: false },
  );
  for (const [status, exit] of [
    ['completed', 0],
    ['not-run', 0],
    ['partial', 2],
    ['failed', 2],
  ]) {
    report.engines.external = {
      codeql: {
        status,
        provider: 'fixture',
        reason: '',
        findings: 0,
        durationMs: 1,
      },
    };
    assert.equal(getExitCode(report), exit);
  }
});
for (const args of [[], ['--help'], ['rules']])
  test(
    'CLI lists usage/catalogue without running a target: ' + args.join(' '),
    () => {
      const result = spawnSync(process.execPath, ['dist/cli.js', ...args], {
        encoding: 'utf8',
      });
      assert.equal(result.status, 0, result.stderr);
      assert.ok(
        result.stdout.includes(args[0] === 'rules' ? 'JS043' : 'Usage:'),
      );
    },
  );
for (const args of [
  ['scan', 'examples/fixed-project', '--fail-on', 'nonsense'],
  ['scan', 'examples/fixed-project', '--rules', 'UNKNOWN'],
])
  test('CLI rejects invalid policy instead of pretending the scan is clean', () => {
    const result = spawnSync(process.execPath, ['dist/cli.js', ...args], {
      encoding: 'utf8',
    });
    assert.equal(result.status, 2);
    assert.match(result.stderr, /Invalid|Unknown/);
  });
