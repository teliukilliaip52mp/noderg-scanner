import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFile } from 'node:fs/promises';
import { parse } from 'yaml';
import { semgrepRules } from '../dist/rule-catalog.js';

test('42 documented Semgrep checks exactly match the shipped local config', async () => {
  const config = parse(
    await readFile('apps/web/analyzers/semgrep.yml', 'utf8'),
  );
  assert.deepEqual(
    config.rules.map((r) => r.id),
    semgrepRules.map((r) => r.id),
  );
  assert.equal(config.rules.length, 42);
  for (const r of config.rules) {
    const catalog = semgrepRules.find((c) => c.id === r.id);
    assert.equal(r.metadata.cwe, catalog.cwe);
    assert.equal(r.metadata.severity, catalog.severity);
    assert.ok(r.metadata.fix.length > 15);
    assert.deepEqual(r.languages, ['javascript', 'typescript']);
  }
  const fixtures = JSON.parse(
    await readFile('apps/web/analyzers/semgrep-fixtures.json', 'utf8'),
  );
  assert.deepEqual(
    fixtures.map((f) => f.id),
    semgrepRules.slice(8).map((r) => r.id),
  );
});
