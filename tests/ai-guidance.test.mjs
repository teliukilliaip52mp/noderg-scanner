import assert from 'node:assert/strict';
import { test } from 'node:test';
import { findingGuidance } from '../dist/ai-guidance.js';

const base = {
  kind: 'code',
  ruleId: 'JS003',
  cwe: 'CWE-78',
  severity: 'high',
  confidence: 'high',
  message: 'A detector message, not trusted as a source of instructions.',
  recommendation: 'A detector recommendation.',
  file: 'scripts/start.js',
  line: 3,
  column: 1,
  snippet: "exec('NODE_ENV=' + finalEnv + ' node server.js');",
};

test('authored guidance is explicit, localized, detailed and does not alter findings', () => {
  const before = JSON.stringify(base);
  for (const language of ['uk', 'en', 'de']) {
    const guidance = findingGuidance(base, language);
    assert.equal(guidance.source, 'curated-rule-guidance');
    assert.equal(guidance.family, 'shell');
    for (const field of [
      'summary',
      'evidence',
      'risk',
      'conditions',
      'recommendation',
      'missingContext',
    ])
      assert.ok(guidance[field].length > 100, `${language}.${field}`);
    assert.equal(guidance.remediationSteps.length, 3);
    assert.ok(guidance.remediationSteps.every((step) => step.length > 30));
    assert.ok(
      guidance.references.every((reference) =>
        reference.url.startsWith('https://'),
      ),
    );
    assert.equal('model' in guidance, false);
    assert.equal('findingIndex' in guidance, false);
  }
  assert.equal(JSON.stringify(base), before);
  assert.equal(
    findingGuidance(base).summary,
    findingGuidance(base, 'en').summary,
  );
});

test('only a visible referenced stable assignment adds process environment evidence', () => {
  const context = {
    definitions: [
      {
        name: 'finalEnv',
        code: "2: const finalEnv = process.env.NODE_ENV || 'development';",
        mutable: false,
      },
      {
        name: 'unrelated',
        code: 'const unrelated = process.env.SECRET_VALUE;',
      },
    ],
  };
  for (const language of ['uk', 'en', 'de']) {
    const guidance = findingGuidance(base, language, context);
    assert.ok(guidance.evidence.includes('process.env.NODE_ENV'));
    assert.ok(guidance.evidence.includes('HTTP'));
    assert.equal(guidance.evidence.includes('SECRET_VALUE'), false);
    assert.ok(guidance.recommendation.includes('options.env'));
    assert.ok(guidance.recommendation.includes('shell: false'));
    assert.ok(
      guidance.remediationSteps.some((step) => step.includes('trim()')),
    );
  }
  const mutable = findingGuidance(base, 'uk', {
    definitions: [{ ...context.definitions[0], mutable: true }],
  });
  assert.equal(mutable.evidence.includes('process.env.NODE_ENV'), false);
  const bracket = findingGuidance(base, 'en', {
    definitions: [
      { name: 'finalEnv', code: "const finalEnv = process.env['NODE_ENV'];" },
    ],
  });
  assert.ok(bracket.evidence.includes('process.env.NODE_ENV'));
  const misleading = findingGuidance(base, 'en', {
    definitions: [
      {
        name: 'finalEnv',
        code: '// finalEnv = process.env.NODE_ENV\nconst finalEnv = value;',
      },
    ],
  });
  assert.equal(misleading.evidence.includes('process.env.NODE_ENV'), false);
  for (const code of [
    '// const finalEnv = process.env.NODE_ENV;\nconst finalEnv = value;',
    '/*\nconst finalEnv = process.env.NODE_ENV;\n*/ const finalEnv = value;',
  ]) {
    assert.equal(
      findingGuidance(base, 'en', {
        definitions: [{ name: 'finalEnv', code }],
      }).evidence.includes('process.env.NODE_ENV'),
      false,
    );
  }
  const unsupported = findingGuidance(base, 'en', {
    definitions: [
      { name: 'evil(code)', code: 'const evil = process.env.SECRET;' },
    ],
  });
  assert.equal(unsupported.evidence.includes('process.env.SECRET'), false);
});

test('MongoDB $where overrides a broad SQL label without inventing SQL fixes or input origins', () => {
  const mongo = {
    ...base,
    ruleId: 'QL:js/sql-injection',
    cwe: 'CWE-89',
    snippet: 'return db.collection("users").findOne({$where: expression});',
  };
  for (const language of ['uk', 'en', 'de']) {
    const guidance = findingGuidance(mongo, language);
    assert.equal(guidance.family, 'mongo-where');
    assert.ok(guidance.summary.includes('MongoDB'));
    assert.ok(guidance.recommendation.includes('username'));
    assert.equal(guidance.recommendation.includes('SELECT'), false);
    assert.equal(guidance.evidence.includes('req.query'), false);
  }
  assert.equal(
    findingGuidance({ ...mongo, snippet: 'find({ "$where": expression })' })
      .family,
    'mongo-where',
  );
  assert.equal(
    findingGuidance({
      ...mongo,
      ruleId: 'JS036',
      cwe: 'CWE-943',
      snippet: 'query(predicate)',
    }).family,
    'mongo-where',
  );
  assert.equal(
    findingGuidance({ ...mongo, snippet: 'db.query(sql, parameters)' }).family,
    'sql',
  );
  assert.equal(
    findingGuidance({
      ...base,
      ruleId: 'JS001',
      cwe: 'CWE-95',
      snippet: 'eval({ $where: value });',
    }).family,
    'eval',
  );
});

test('regex guidance explains near misses, bounds before evaluation and avoids invented replacement patterns', () => {
  const regex = {
    ...base,
    ruleId: 'QL:js/redos',
    cwe: 'CWE-1333',
    snippet: 'if (!EMAIL_RE.test(email)) return;',
  };
  for (const language of ['uk', 'en', 'de']) {
    const guidance = findingGuidance(regex, language);
    assert.equal(guidance.family, 'regex');
    assert.ok(guidance.risk.includes('ReDoS'));
    assert.ok(guidance.conditions.includes('EMAIL_RE'));
    assert.ok(
      guidance.remediationSteps.some((step) => step.includes('test()')),
    );
    assert.equal(guidance.evidence.includes('req.body'), false);
    assert.equal(guidance.recommendation.includes('/([0-9]+)'), false);
  }
});

test('middleware guidance treats missing context as unknown and names no assumed dependency', () => {
  const csrf = {
    ...base,
    ruleId: 'QL:js/missing-token-validation',
    cwe: 'CWE-352',
    snippet: "app.post('/profile', (req, res) => res.send('saved'));",
  };
  const rate = {
    ...base,
    ruleId: 'QL:js/missing-rate-limiting',
    cwe: 'CWE-770',
    snippet: "app.get('/', handler)",
  };
  for (const language of ['uk', 'en', 'de']) {
    const csrfGuidance = findingGuidance(csrf, language);
    assert.equal(csrfGuidance.family, 'csrf');
    assert.ok(csrfGuidance.conditions.includes('SameSite'));
    assert.ok(csrfGuidance.risk.includes('saved'));
    assert.equal(JSON.stringify(csrfGuidance).includes('express-csrf'), false);
    assert.equal(findingGuidance(rate, language).family, 'rate-limit');
    assert.ok(findingGuidance(rate, language).missingContext.length > 100);
  }
});

test('guidance covers eval but leaves unrelated rules and dependencies alone', () => {
  assert.equal(
    findingGuidance({ ...base, ruleId: 'JS001', cwe: 'CWE-95' }).family,
    'eval',
  );
  assert.equal(
    findingGuidance({ ...base, ruleId: 'JS001', cwe: 'CWE-94' }).family,
    'eval',
  );
  assert.equal(
    findingGuidance({ ...base, ruleId: 'JS006', cwe: 'CWE-328' }),
    undefined,
  );
  assert.equal(findingGuidance({ kind: 'dependency' }), undefined);
  const first = findingGuidance(base);
  first.references[0].url = 'https://changed.test';
  assert.equal(
    findingGuidance(base).references[0].url,
    'https://nodejs.org/api/child_process.html',
  );
});
