import assert from 'node:assert/strict';
import { test } from 'node:test';
import { spawnSync } from 'node:child_process';
import { scanSources, formatTerminal } from '../dist/index.js';

test('terminal view presents engine scope and bounded findings without mutating the report', async () => {
  const report = await scanSources(
    [{ file: 'demo.js', source: 'eval(input); new Function(body);' }],
    { dependencies: false },
  );
  const original = structuredClone(report);
  const text = formatTerminal(report, { limit: 1 });
  assert.match(text, /NodeRG scanner/);
  assert.match(text, /AST \/ syntax patterns/);
  assert.match(text, /not-run/);
  assert.match(text, /Showing 1 of 2/);
  assert.match(text, /Location.*demo.js:1:/);
  assert.doesNotMatch(text, /\u001b/);
  assert.deepEqual(report, original);
});
test('source text cannot inject terminal escape commands or fake control lines', async () => {
  const report = await scanSources(
    [{ file: 'demo.js', source: 'eval(input);' }],
    { dependencies: false },
  );
  report.target = '\u001b[2Jtarget\r\nspoof';
  report.findings[0].message = '\u001b[31mmessage\u0007';
  assert.doesNotMatch(formatTerminal(report), /\u001b|\u0007|\r/);
  const colored = formatTerminal(report, { color: true });
  assert.match(colored, /\u001b\[92m/);
  assert.doesNotMatch(colored, /\u001b\[2J/);
});
test('CLI terminal mode has the same policy exit code and rejects invalid limits', () => {
  const result = spawnSync(
    process.execPath,
    [
      'dist/cli.js',
      'scan',
      'examples/demo-project',
      '--offline',
      '--format',
      'terminal',
      '--limit',
      '2',
    ],
    { encoding: 'utf8' },
  );
  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stdout, /NodeRG scanner/);
  for (const limit of ['0', '1.5', '1001', 'no']) {
    const invalid = spawnSync(
      process.execPath,
      [
        'dist/cli.js',
        'scan',
        'examples/demo-project',
        '--offline',
        '--limit',
        limit,
      ],
      { encoding: 'utf8' },
    );
    assert.equal(invalid.status, 2);
    assert.match(invalid.stderr, /Invalid --limit/);
  }
});
