import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createAiContext } from '../dist/ai-context.js';
import {
  explanationProblem,
  explanationGroundingProblem,
  explanationPrompt,
} from '../dist/ai-prompt.js';
import { scanSources } from '../dist/index.js';

test('AI context resolves distant regex and input bindings without treating environment as request input', () => {
  const source = `import {exec} from 'node:child_process';\nconst EMAIL_RE = /([0-9]+)+#/;\nconst finalEnv = process.env.NODE_ENV || 'development';\n${'// unrelated\n'.repeat(40)}function login(req) {\nconst email = req.body.email;\nif(!EMAIL_RE.test(email)) return false;\nexec('NODE_ENV=' + finalEnv + ' node server.js');\n}`;
  const context = createAiContext([{ file: 'routes/session.js', source }], []);
  const regex = context('routes\\session.js', 46, 5);
  assert.equal(regex.parsed, true);
  assert.ok(
    regex.definitions.some(
      (x) =>
        x.name === 'EMAIL_RE' &&
        x.line === 2 &&
        x.code.includes('/([0-9]+)+#/'),
    ),
  );
  assert.ok(
    regex.definitions.some(
      (x) => x.name === 'email' && x.code.includes('req.body.email'),
    ),
  );
  assert.match(regex.enclosingFunction, /function login/);
  const shell = context('routes/session.js', 47, 2);
  assert.ok(
    shell.definitions.some(
      (x) => x.name === 'finalEnv' && x.code.includes('process.env.NODE_ENV'),
    ),
  );
  assert.match(shell.imports, /node:child_process/);
  assert.match(shell.limits, /not an interprocedural taint proof/);
});

test('AI context supports mutable bindings and parse failures; missing sources stay explicit', () => {
  const source = 'let value = input;\nvalue = update();\neval(value);';
  const build = createAiContext(
    [
      { file: 'a.ts', source },
      { file: 'broken.js', source: 'const = ???' },
    ],
    [],
  );
  assert.ok(
    build('a.ts', 3, 2).definitions.some(
      (x) => x.name === 'value' && x.mutable,
    ),
  );
  assert.equal(build('broken.js', 1).parsed, false);
  assert.match(build('broken.js', 1).focus, /const =/);
  assert.equal(build('missing.js', 10).focus, '');
  assert.doesNotThrow(() => build('missing.js', 1));
});

test('AI context conceals known credential literals in focused snippets and referenced definitions', async () => {
  const source = `const password = 'fixture-secret-never-send';\nlogin(password);`;
  const report = await scanSources([{ file: 'a.js', source }], {
    dependencies: false,
  });
  assert.ok(report.findings.some((f) => f.ruleId === 'JS029'));
  const context = createAiContext([{ file: 'a.js', source }], report.findings)(
    'a.js',
    2,
    2,
  );
  const text = JSON.stringify(context);
  assert.ok(!text.includes('fixture-secret-never-send'));
  assert.match(text, /REDACTED/);
});

test('AI context stays bounded on large local functions and cyclic aliases', () => {
  const source = `const a = b; const b = a;\nfunction run(req){\n${'//'.padEnd(1000, 'x') + '\n'.repeat(2)}${'// filler\n'.repeat(100)}eval(a);\n}`;
  const context = createAiContext([{ file: 'a.js', source }], [])(
    'a.js',
    106,
    2,
  );
  assert.ok(JSON.stringify(context).length < 11000);
  assert.ok(context.definitions.length <= 8);
});

test('AI schema and family guards reject placeholders and unrelated risk mechanisms', () => {
  assert.match(explanationProblem(null), /object/);
  assert.match(explanationProblem([]), /object/);
  assert.match(explanationProblem({ unexpected: true }), /Unexpected/);
  assert.match(
    explanationGroundingProblem(
      { summary: 'ReDoS regular expression' },
      { kind: 'code', cwe: 'CWE-78', ruleId: 'JS003', message: 'shell' },
    ),
    /mixed/,
  );
  assert.match(
    explanationGroundingProblem(
      { recommendation: 'Use shell:true' },
      { kind: 'code', cwe: 'CWE-78', ruleId: 'JS003', message: 'shell' },
    ),
    /shell:false/,
  );
  assert.equal(
    explanationGroundingProblem(
      { risk: 'ReDoS' },
      { kind: 'code', cwe: 'CWE-1333', ruleId: 'JS010', message: 'regex' },
    ),
    undefined,
  );
  assert.equal(
    explanationGroundingProblem({}, { kind: 'dependency' }),
    undefined,
  );
  for (const [cwe, message, term] of [
    ['CWE-1333', 'regular expression', 'BEFORE'],
    ['CWE-78', 'shell', 'env option'],
    ['CWE-89', 'sql', 'MongoDB'],
    ['CWE-352', 'csrf', 'session cookies'],
  ]) {
    const prompt = explanationPrompt('uk', {
      kind: 'code',
      cwe,
      ruleId: 'QL:test',
      message,
    });
    assert.ok(prompt.includes(term));
  }
  assert.match(explanationPrompt('en', { kind: 'dependency' }), /not proof/);
});

test('shell grounding rejects trim as protection and fabricated Node env flags, while allowing warnings', () => {
  const finding = {
    kind: 'code',
    cwe: 'CWE-78',
    ruleId: 'JS003',
    message: 'shell command',
    snippet: "exec('NODE_ENV=' + finalEnv + ' node server.js')",
  };
  for (const recommendation of [
    'Для валідації значення використовуйте .trim(), це забезпечить захист.',
    'Перевірте, чи не містить finalEnv небезпечні символи, використовуючи методи валідації, наприклад .trim().',
    'Use input.trim() for shell input validation.',
  ])
    assert.match(
      explanationGroundingProblem({ recommendation }, finding),
      /whitespace normalization/,
    );
  assert.match(
    explanationGroundingProblem(
      {
        remediationSteps: [
          "Use spawn('node', ['--env', finalEnv, 'server.js'])",
        ],
      },
      finding,
    ),
    /env option/,
  );
  assert.match(
    explanationGroundingProblem(
      {
        recommendation:
          "Use spawn(process.execPath, ['--env=production', 'server.js']).",
      },
      finding,
    ),
    /env option/,
  );
  for (const recommendation of [
    'Не використовуйте .trim() як захист від shell-інʼєкції.',
    '.trim() не захищає від команд shell, він прибирає пробіли.',
    'String.trim() is not validation against shell injection.',
    'Use .trim() to normalize surrounding whitespace only.',
    "Use spawn('node', ['server.js'], {env: {...process.env, NODE_ENV: finalEnv}, shell:false}).",
    "Use spawn('node', ['--env-file=.env', 'server.js'], {shell:false}).",
    "Use spawn('docker', ['run', '--env', 'NAME=value', 'image'], {shell:false}).",
    'Do not use shell:true.',
    'Не використовуйте shell:true.',
    'Replace shell:true with shell:false.',
  ])
    assert.equal(
      explanationGroundingProblem({ recommendation }, finding),
      undefined,
      recommendation,
    );
  assert.equal(
    explanationGroundingProblem(
      { risk: 'The original code uses shell:true, allowing shell expansion.' },
      finding,
    ),
    undefined,
  );
});

test('MongoDB grounding rejects SQL payload examples only when the observed API is $where', () => {
  const finding = {
    kind: 'code',
    cwe: 'CWE-89',
    ruleId: 'QL:js/sql-injection',
    message: 'Database query',
    snippet: 'db.collection("users").findOne({$where: predicate})',
  };
  assert.match(
    explanationGroundingProblem(
      {
        risk: "Username such as ' OR 1==1 -- bypasses this MongoDB predicate.",
      },
      finding,
    ),
    /JavaScript, not SQL/,
  );
  for (const risk of [
    'Do not use the SQL OR 1=1 -- example for a JavaScript predicate.',
    'Не використовуйте приклад OR 1==1 -- для MongoDB.',
    'If untrusted data changes the JavaScript expression, the query may match unintended documents.',
  ])
    assert.equal(
      explanationGroundingProblem({ risk }, finding),
      undefined,
      risk,
    );
  assert.equal(
    explanationGroundingProblem(
      { risk: "An SQL payload such as ' OR 1=1 -- may alter the predicate." },
      { ...finding, snippet: 'db.query(sql)' },
    ),
    undefined,
  );
});

test('middleware grounding rejects invented dependency advice and explicit unsupported global claims', () => {
  const finding = {
    kind: 'code',
    cwe: 'CWE-352',
    ruleId: 'QL:js/missing-token-validation',
    message: 'Missing CSRF middleware',
    snippet: "app.post('/profile', handler)",
  };
  assert.match(
    explanationGroundingProblem(
      { recommendation: 'Додайте middleware через бібліотеку express-csrf.' },
      finding,
    ),
    /unverified/,
  );
  assert.match(
    explanationGroundingProblem(
      { remediationSteps: ['Install express-csrf and configure it globally.'] },
      finding,
    ),
    /unverified/,
  );
  for (const evidence of [
    'Запити відправляються без інших захистних механізмів.',
    'У коді відсутній виклик middleware для CSRF, тому відсутній механізм перевірки токена.',
    'There are no CSRF protections anywhere in the application.',
  ])
    assert.match(
      explanationGroundingProblem({ evidence }, finding),
      /supplied code does not prove/,
    );
  for (const evidence of [
    'У наданому фрагменті не видно middleware для CSRF; перевірте порядок глобальних middleware.',
    'If there are no CSRF protections anywhere in the application, a cookie-authenticated change may be exposed.',
    'No CSRF middleware is shown in this excerpt; global protections need review.',
  ])
    assert.equal(
      explanationGroundingProblem({ evidence }, finding),
      undefined,
      evidence,
    );
  assert.equal(
    explanationGroundingProblem(
      {
        recommendation:
          'Do not install an unverified express-csrf package; check maintained alternatives.',
      },
      finding,
    ),
    undefined,
  );
  assert.equal(
    explanationGroundingProblem(
      {
        recommendation:
          'Не встановлюйте express-csrf без перевірки походження.',
      },
      finding,
    ),
    undefined,
  );
});
