import assert from 'node:assert/strict';
import { test } from 'node:test';
import { analyzeSource } from '../dist/index.js';

test('reports global eval with an exact source location', () => {
  const result = analyzeSource('\neval(input);', 'server.js');
  assert.equal(result.diagnostics.length, 0);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].line, 2);
  assert.equal(result.findings[0].column, 1);
  assert.equal(result.findings[0].cwe, 'CWE-95');
});

test('ignores comments, strings, property names and JSON.parse', () => {
  const result = analyzeSource(`
    // eval(input)
    const text = "eval(input)";
    const value = JSON.parse(text);
    service.eval(value);
  `);
  assert.deepEqual(result, { findings: [], diagnostics: [] });
});

test('ignores a locally shadowed eval but keeps a separate global call', () => {
  const result = analyzeSource(
    `
    function local(eval) { return eval('data'); }
    eval(input);
  `,
    'legacy.cjs',
  );
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].line, 3);
});

test('supports TypeScript syntax and optional eval calls', () => {
  const result = analyzeSource(
    'const input: string = "data"; eval?.(input);',
    'server.ts',
  );
  assert.equal(result.diagnostics.length, 0);
  assert.equal(result.findings.length, 1);
});

test('returns a diagnostic for malformed source', () => {
  const result = analyzeSource('function {', 'broken.js');
  assert.equal(result.findings.length, 0);
  assert.equal(result.diagnostics[0].code, 'PARSE_ERROR');
});
