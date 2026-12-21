import assert from 'node:assert/strict';
import { test } from 'node:test';
import { wikiTerms, scanStages } from '../lib/wiki-content.ts';
import { localize } from '../lib/help-content.ts';
test('wiki concepts have unique stable anchors, meaningful explanations and examples in all three languages', () => {
  assert.ok(wikiTerms.length >= 20);
  assert.equal(
    new Set(wikiTerms.map((item) => item.id)).size,
    wikiTerms.length,
  );
  for (const item of wikiTerms) {
    assert.match(item.id, /^[a-z][a-z-]+$/);
    assert.ok(
      ['analysis', 'results', 'dependencies', 'workflow'].includes(item.group),
    );
    for (const locale of ['uk', 'en', 'de']) {
      assert.ok(localize(locale, item.meaning).length > 70, item.id);
      assert.ok(localize(locale, item.example).length > 20, item.id);
    }
  }
  for (const id of [
    'sast',
    'ast',
    'sca',
    'taint',
    'reachability',
    'severity-confidence',
    'fp-fn',
    'coverage',
    'worker',
    'ai',
  ])
    assert.ok(
      wikiTerms.some((item) => item.id === id),
      id,
    );
});
test('scan guide includes input scope, independent engines, deduplication and human review', () => {
  assert.deepEqual(
    scanStages.map((stage) => stage.id),
    ['scope', 'patterns', 'packages', 'flows', 'merge', 'review'],
  );
  for (const stage of scanStages)
    for (const locale of ['uk', 'en', 'de']) {
      assert.ok(localize(locale, stage.title).length > 5);
      assert.ok(localize(locale, stage.description).length > 60);
    }
});
