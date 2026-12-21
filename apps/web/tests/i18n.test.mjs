import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  rules,
  eslintSecurityRules,
  semgrepRules,
} from 'node-vulnerability-analyzer-prototype';
import { messages, errorMessages, t } from '../lib/i18n.ts';
test('every interface message and application error has UK, EN and DE translations', () => {
  for (const [key, values] of Object.entries({
    ...messages,
    ...errorMessages,
  })) {
    assert.equal(values.length, 3, key);
    for (const value of values)
      assert.ok(typeof value === 'string' && value.trim().length, key);
  }
  assert.notEqual(t('uk', 'repositories'), t('en', 'repositories'));
  assert.notEqual(t('en', 'repositories'), t('de', 'repositories'));
});

test('every AST rule has localized title, explanation and recommendation', () => {
  for (const rule of [...rules, ...eslintSecurityRules, ...semgrepRules]) {
    for (const suffix of ['title', 'hint', 'fix']) {
      const key = rule.id + '_' + suffix;
      assert.ok(Object.hasOwn(messages, key), key);
      for (const locale of ['uk', 'en', 'de'])
        assert.ok(t(locale, key)?.trim(), key + ':' + locale);
    }
  }
});
