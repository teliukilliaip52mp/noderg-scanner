import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  billingMessages,
  billingText,
  billingCreditUnit,
} from '../lib/billing-messages.ts';

test('checkout and analyzer controls have complete translations and matching placeholders', () => {
  for (const [key, variants] of Object.entries(billingMessages)) {
    assert.equal(variants.length, 3, key);
    const placeholders = variants.map((text) =>
      [...text.matchAll(/\{([a-z]+)\}/g)].map((match) => match[1]).sort(),
    );
    for (const value of variants) assert.ok(value.trim().length > 0, key);
    assert.deepEqual(placeholders[0], placeholders[1], key);
    assert.deepEqual(placeholders[0], placeholders[2], key);
  }
  for (const locale of ['uk', 'en', 'de']) {
    const explanation = billingText(locale, 'aiCreditHint', {
      count: 2,
      cost: 10,
      unit: billingCreditUnit(locale, 10),
    });
    assert.match(explanation, /2/);
    assert.match(explanation, /10/);
    assert.doesNotMatch(explanation, /\{.+\}/);
    assert.match(
      billingText(locale, 'mockMode'),
      /не списуються|no money|kein Geld/,
    );
  }
});

test('credit units follow Ukrainian, English and German plural rules', () => {
  for (const [count, unit] of [
    [0, 'кредитів'],
    [1, 'кредит'],
    [2, 'кредити'],
    [4, 'кредити'],
    [5, 'кредитів'],
    [11, 'кредитів'],
    [21, 'кредит'],
    [22, 'кредити'],
    [111, 'кредитів'],
    [-1, 'кредит'],
  ])
    assert.equal(billingCreditUnit('uk', count), unit);
  for (const locale of ['en', 'de']) {
    const [singular, plural] =
      locale === 'en' ? ['credit', 'credits'] : ['Credit', 'Credits'];
    assert.equal(billingCreditUnit(locale, 1), singular);
    for (const count of [0, 2, 5, 10, 100])
      assert.equal(billingCreditUnit(locale, count), plural);
  }
});
