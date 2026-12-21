import assert from 'node:assert/strict';
import { test } from 'node:test';
import { analyzeSource, scanSources } from '../dist/index.js';

test('Function constructor calls and construction are detected, shadowing is respected', () => {
  const source = `new Function('x', code); Function('x', code);
    function local(Function) { return new Function('x'); }
    const service = { Function() {} }; service.Function();`;
  const result = analyzeSource(source);
  assert.equal(result.diagnostics.length, 0);
  assert.deepEqual(
    result.findings.map((item) => item.ruleId),
    ['JS002', 'JS002'],
  );
});

test('shell rule resolves ESM, CJS, namespaces, computed properties and immutable aliases', () => {
  for (const source of [
    `import { exec as run } from 'node:child_process'; run(command);`,
    `import cp from 'child_process'; cp.execSync(command);`,
    `import * as cp from 'node:child_process'; cp['exec']?.(command);`,
    `const { exec: run } = require('child_process'); run(command);`,
    `const cp = require('node:child_process'); const run = cp.exec; run(command);`,
    `require('child_process').exec(command);`,
  ]) {
    const result = analyzeSource(source);
    assert.equal(result.diagnostics.length, 0, source);
    assert.deepEqual(
      result.findings.map((item) => item.ruleId),
      ['JS003'],
      source,
    );
  }
});

test('shell rule ignores unrelated, shadowed, reassigned and static calls', () => {
  for (const source of [
    `service.exec(command);`,
    `const { exec } = require('other-library'); exec(command);`,
    `import { exec } from 'child_process'; function local(exec) { exec(command); }`,
    `function local(require) { require('child_process').exec(command); }`,
    `let run = require('child_process').exec; run = custom; run(command);`,
    `import { exec, execFile } from 'child_process'; exec('node --version'); execFile('node', [value]);`,
    'import { exec } from "child_process"; exec(`node --version`);',
  ])
    assert.equal(analyzeSource(source).findings.length, 0, source);
});

test('TSX parses, type-only imports produce no runtime usage, rule selection is explicit', async () => {
  const report = await scanSources(
    [
      {
        file: 'view.tsx',
        source: `import type { Thing } from 'thing'; const view = <div/>; eval(value); new Function(body);`,
      },
    ],
    { rules: ['JS002'], dependencies: false },
  );
  assert.equal(report.engines.code.status, 'completed');
  assert.deepEqual(
    report.findings.map((item) => item.ruleId),
    ['JS002'],
  );
  assert.deepEqual(report.usage, []);
});
