import assert from 'node:assert/strict';
import { test } from 'node:test';
import { scanSources } from '../dist/index.js';
test('stage observer reports AST and ESLint only when each engine actually runs', async () => {
  const phases = [];
  const report = await scanSources(
    [
      { file: 'ok.js', source: 'eval(input)' },
      { file: 'invalid.js', source: 'const = ???' },
    ],
    {
      dependencies: false,
      eslintSecurity: true,
      onCodePhase: (p) => phases.push(p),
    },
  );
  assert.deepEqual(phases, ['code', 'eslint', 'code']);
  assert.equal(report.engines.eslintSecurity.filesScanned, 1);
  assert.equal(report.engines.code.filesScanned, 1);
  assert.equal(report.engines.code.status, 'partial');
});
