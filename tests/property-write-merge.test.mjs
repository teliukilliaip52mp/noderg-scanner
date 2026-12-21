import test from 'node:test';
import assert from 'node:assert/strict';
import { scanSources, aggregateFindings } from '../dist/index.js';
const f = (extra = {}) => ({
  kind: 'code',
  ruleId: 'JS020',
  cwe: 'CWE-1321',
  operation: 'property-write',
  file: 'a.js',
  line: 1,
  column: 1,
  endLine: 1,
  endColumn: 9,
  severity: 'medium',
  confidence: 'medium',
  snippet: 'obj[key] = src[key]',
  message: 'write',
  recommendation: 'validate key',
  ...extra,
});
test('native destination merges with its generic warning and retains the RHS read', async () => {
  const r = await scanSources(
    [
      {
        file: 'a.js',
        source: 'function put(obj,key,src) { obj[key] = src[key]; }',
      },
    ],
    { dependencies: false, eslintSecurity: true },
  );
  const native = r.findings.find((x) => x.ruleId === 'JS020');
  assert.equal(native.operation, 'property-write');
  assert.equal(native.detectors.length, 2);
  assert.equal(r.findings.filter((x) => x.ruleId === 'ESL012').length, 1);
  assert.equal(native.endColumn - native.column, 8);
});
test('specific CWE among external metadata can match a confirmed write', () => {
  const input = [
    f(),
    f({
      operation: undefined,
      engine: 'codeql',
      ruleId: 'QL:js/prototype-pollution-utility',
      cwe: 'CWE-78',
      cwes: ['CWE-78', 'CWE-1321'],
    }),
  ];
  const before = structuredClone(input),
    r = aggregateFindings(input);
  assert.equal(r.findings.length, 1);
  assert.equal(r.findings[0].detectors.length, 2);
  assert.deepEqual(input, before);
  assert.ok(r.findings[0].cwes.includes('CWE-1321'));
});
test('generic reads and unanchored library warnings do not acquire write equivalence', () => {
  assert.equal(
    aggregateFindings([
      f({ operation: undefined }),
      f({
        operation: undefined,
        engine: 'eslint-security',
        ruleId: 'ESL012',
        cwe: 'CWE-915',
      }),
    ]).findings.length,
    2,
  );
  assert.equal(
    aggregateFindings([
      f(),
      f({
        operation: undefined,
        engine: 'eslint-security',
        ruleId: 'ESL012',
        cwe: 'CWE-915',
        column: 12,
        endColumn: 20,
      }),
    ]).findings.length,
    2,
  );
});
test('a computed key read within a destination is distinct when its start differs', () => {
  assert.equal(
    aggregateFindings([
      f({ endColumn: 25 }),
      f({
        operation: undefined,
        engine: 'eslint-security',
        ruleId: 'ESL012',
        cwe: 'CWE-915',
        column: 5,
        endColumn: 12,
      }),
    ]).findings.length,
    2,
  );
});
