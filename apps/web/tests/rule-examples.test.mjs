import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  rules,
  semgrepRules,
  eslintSecurityRules,
} from 'node-vulnerability-analyzer-prototype/rules';
import { analyzeSource } from 'node-vulnerability-analyzer-prototype';
import { analyzeEslintSecurity } from '../../../dist/eslint-security.js';
import { ruleExamples } from '../lib/rule-examples.ts';
test('the FAQ has a pattern and alternative for every local AST, Semgrep, ESLint and SCA rule', () => {
  const ids = [
    'SCA001',
    ...rules.map((r) => r.id),
    ...semgrepRules.map((r) => r.id),
    ...eslintSecurityRules.map((r) => r.id),
  ].sort();
  assert.deepEqual(Object.keys(ruleExamples).sort(), ids);
  for (const [id, example] of Object.entries(ruleExamples)) {
    assert.ok(example.unsafe.length > 10, id);
    assert.ok(example.safer.length > 10, id);
    assert.notEqual(example.unsafe, example.safer, id);
  }
});
test('documented AST and ESLint examples still match their rule and clear its alternative', () => {
  for (const { id } of [...rules, ...eslintSecurityRules]) {
    const example = ruleExamples[id];
    const analyze = id.startsWith('JS') ? analyzeSource : analyzeEslintSecurity;
    assert.ok(
      analyze(example.unsafe, 'example.tsx').findings.some(
        (f) => f.ruleId === id,
      ),
      id,
    );
    assert.ok(
      !analyze(example.safer, 'example.tsx').findings.some(
        (f) => f.ruleId === id,
      ),
      id,
    );
  }
});
