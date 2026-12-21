import assert from 'node:assert/strict';
import { test } from 'node:test';
import { analyzeRepository } from '../lib/analyze-repository.ts';
import { readFile } from 'node:fs/promises';
const runtime = {
  npm: 'fake-npm',
  semgrep: null,
  codeql: null,
  snyk: null,
  snykReady: false,
  privateCodeql: false,
  disabled: false,
};
const lock = JSON.stringify({
  lockfileVersion: 3,
  packages: {
    '': { dependencies: { demo: '1.0.0' } },
    'node_modules/demo': { version: '1.0.0' },
  },
});
const advisory = {
  demo: [
    {
      id: 123,
      url: 'https://github.com/advisories/GHSA-fixture',
      title: 'Fixture advisory',
      severity: 'high',
      vulnerable_versions: '<2.0.0',
    },
  ],
};
const archive = (files, skipped = []) => ({
  files: new Map(files),
  totalFiles: files.length,
  skipped,
});
const options = { ai: false, locale: 'uk', progress() {} };
const emptyExternal = async () => ({
  findings: [],
  engines: {},
  diagnostics: [],
});
test('large repositories scan in batches and retain partial syntax/archive coverage', async () => {
  const files = Array.from({ length: 65 }, (_, i) => [
    'src/file' + i + '.js',
    'eval(input);',
  ]);
  files.push(['src/broken.js', 'function {']);
  const phases = [];
  const result = await analyzeRepository(
    archive(files, ['oversized.js']),
    'fixture',
    { ...options, external: false, progress: (...args) => phases.push(args) },
  );
  assert.equal(result.report.summary.code, 65);
  assert.equal(result.report.engines.code.filesScanned, 65);
  assert.equal(result.report.engines.code.status, 'partial');
  assert.equal(result.report.engines.eslintSecurity.status, 'partial');
  assert.equal(result.report.aggregation.duplicatesMerged, 65);
  assert.ok(phases.filter((p) => p[0] === 'code').length >= 2);
});
test('npm audit feeds SCA once, keeps fixes/meta parents and external findings redact existing secrets', async (t) => {
  let auditCalls = 0;
  const phases = [];
  t.mock.method(globalThis, 'fetch', async () => {
    throw Error('duplicate network query');
  });
  const result = await analyzeRepository(
    archive([
      ['index.js', 'const password="synthetic-hidden-secret";'],
      ['package-lock.json', lock],
      ['package.json', 'malformed manifest'],
    ]),
    'fixture',
    { ...options, progress: (name) => phases.push(name) },
    {
      runtime: () => runtime,
      audit: async () => {
        auditCalls++;
        return {
          advisories: advisory,
          fixes: new Map([
            ['demo', { name: 'parent', version: '2.0.0', breaking: true }],
          ]),
          metaPackages: ['parent'],
        };
      },
      external: async (files, params) => {
        params.progress('semgrep');
        return {
          engines: {
            semgrep: {
              status: 'completed',
              provider: 'fixture',
              reason: '',
              findings: 1,
              durationMs: 1,
            },
          },
          diagnostics: [],
          findings: [
            {
              kind: 'code',
              engine: 'semgrep',
              ruleId: 'SEM001',
              severity: 'medium',
              confidence: 'medium',
              file: 'index.js',
              line: 1,
              column: 1,
              cwe: 'CWE-916',
              message: 'Fixture',
              recommendation: 'Review',
              snippet: 'const password="synthetic-hidden-secret";',
            },
          ],
        };
      },
    },
  );
  assert.equal(auditCalls, 1);
  assert.equal(result.report.engines.dependencies.provider, 'npm-audit');
  assert.equal(result.report.summary.dependencies, 1);
  assert.equal(
    result.report.engines.dependencies.auditMetaPackages[0].packages[0],
    'parent',
  );
  assert.equal(
    result.report.findings.find((f) => f.kind === 'dependency').fixes[0].name,
    'parent',
  );
  assert.ok(!JSON.stringify(result).includes('synthetic-hidden-secret'));
  assert.ok(phases.includes('semgrep'));
  assert.ok(phases.includes('npmAudit'));
});

test('npm v1 uses exact-version SCA without a misleading failed-audit warning', async (t) => {
  const phases = [];
  let queries = 0;
  t.mock.method(globalThis, 'fetch', async (url, request) => {
    queries++;
    assert.deepEqual(JSON.parse(request.body), { demo: ['1.0.0'] });
    return Response.json(advisory);
  });
  const result = await analyzeRepository(
    archive([
      ['index.js', 'const value = 1;'],
      ['package.json', '{"dependencies":{"demo":"^1.0.0"}}'],
      [
        'package-lock.json',
        JSON.stringify({
          lockfileVersion: 1,
          dependencies: { demo: { version: '1.0.0' } },
        }),
      ],
    ]),
    'fixture',
    { ...options, progress: (phase) => phases.push(phase) },
    {
      runtime: () => runtime,
      audit: async () => {
        throw Error('npm v1 must not invoke audit or install');
      },
      external: emptyExternal,
    },
  );
  assert.equal(queries, 1);
  assert.equal(result.report.engines.dependencies.status, 'completed');
  assert.equal(
    result.report.engines.dependencies.provider,
    'npm-bulk-advisory',
  );
  assert.equal(result.report.engines.dependencies.packagesScanned, 1);
  assert.equal(result.report.findings[0].dependencyType, 'direct');
  assert.deepEqual(result.report.diagnostics, []);
  assert.ok(!phases.includes('npmAudit'));
});
test('linked local packages use bounded SCA without a misleading failed-audit diagnostic', async (t) => {
  let queries = 0;
  t.mock.method(globalThis, 'fetch', async (_url, request) => {
    queries++;
    assert.deepEqual(JSON.parse(request.body), { demo: ['1.0.0'] });
    return Response.json(advisory);
  });
  const linkedLock = JSON.parse(lock);
  linkedLock.packages['node_modules/local'] = { link: true, resolved: '../..' };
  const result = await analyzeRepository(
    archive([
      ['index.js', 'const value=1;'],
      ['package-lock.json', JSON.stringify(linkedLock)],
    ]),
    'fixture',
    options,
    {
      runtime: () => runtime,
      audit: async () => {
        throw Error('linked locks must not invoke npm audit');
      },
      external: emptyExternal,
    },
  );
  assert.equal(queries, 1);
  assert.equal(result.report.engines.dependencies.status, 'partial');
  assert.equal(result.report.summary.dependencies, 1);
  assert.deepEqual(
    result.report.diagnostics.map((item) => item.code),
    ['UNSUPPORTED_DEPENDENCY'],
  );
});

test('self-scan checks all registry versions and covers the local core through its own lockfile', async (t) => {
  const files = [];
  for (const directory of [
    '',
    'apps/web/',
    'examples/demo-project/',
    'scripts/analyzers/',
  ]) {
    for (const name of ['package.json', 'package-lock.json']) {
      const file = directory + name;
      files.push([
        file,
        await readFile(new URL('../../../' + file, import.meta.url), 'utf8'),
      ]);
    }
  }
  const sent = [];
  t.mock.method(globalThis, 'fetch', async (_url, request) => {
    sent.push(JSON.parse(request.body));
    return Response.json({});
  });
  const result = await analyzeRepository(archive(files), 'self-fixture', {
    ...options,
    external: false,
  });
  const engine = result.report.engines.dependencies;
  assert.equal(engine.status, 'completed');
  assert.equal(engine.packagesScanned, 421);
  assert.equal(engine.lockfiles.length, 4);
  assert.equal(
    engine.lockfiles.reduce(
      (sum, lock) => sum + lock.inventory.packages.length,
      0,
    ),
    421,
  );
  assert.ok(
    engine.lockfiles.every(
      (lock) => lock.status === 'completed' && !lock.inventory.skipped.length,
    ),
  );
  const web = engine.lockfiles.find(
    (lock) => lock.file === 'apps/web/package-lock.json',
  );
  assert.equal(web.inventory.links[0].coveredBy, 'package-lock.json');
  assert.ok(
    !result.report.diagnostics.some(
      (diagnostic) => diagnostic.code === 'UNSUPPORTED_DEPENDENCY',
    ),
  );
  assert.equal(sent.length, 4);
  assert.ok(
    sent.every(
      (payload) =>
        !Object.hasOwn(payload, 'node-vulnerability-analyzer-prototype'),
    ),
  );
});

test('npm audit failure falls back to bounded SCA and records the provider failure', async (t) => {
  let queries = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    queries++;
    return Response.json(advisory);
  });
  const result = await analyzeRepository(
    archive([
      ['index.js', 'const value=1;'],
      ['package-lock.json', lock],
    ]),
    'fixture',
    options,
    {
      runtime: () => runtime,
      audit: async () => {
        throw Error('ANALYZER_TIMEOUT');
      },
      external: emptyExternal,
    },
  );
  assert.equal(queries, 1);
  assert.equal(result.report.summary.dependencies, 1);
  assert.equal(
    result.report.engines.dependencies.provider,
    'npm-bulk-advisory',
  );
  assert.ok(
    result.report.diagnostics.some(
      (d) => d.code === 'EXTERNAL_ANALYZER_ERROR' && d.level === 'warning',
    ),
  );
});
test('lockfile count limits are explicit and mixed successes do not hide failed locks', async (t) => {
  t.mock.method(globalThis, 'fetch', async () => Response.json({}));
  const files = Array.from({ length: 21 }, (_, i) => [
    'package' + i + '/package-lock.json',
    i === 0 ? 'malformed' : lock,
  ]);
  const result = await analyzeRepository(archive(files), 'fixture', {
    ...options,
    external: false,
  });
  assert.equal(result.report.coverage.lockfiles.length, 20);
  assert.equal(result.report.engines.dependencies.status, 'partial');
  assert.ok(
    result.report.diagnostics.some((d) => d.message.includes('first 20')),
  );
});
test('local AI is optional and receives repository context without changing baseline findings', async () => {
  delete process.env.OLLAMA_MODEL;
  const input = archive([
    ['index.js', 'eval(input);'],
    ['README.md', 'Fixture project'],
    ['package.json', '{}'],
  ]);
  const unavailable = await analyzeRepository(input, 'fixture', {
    ...options,
    ai: true,
    external: false,
  });
  assert.equal(unavailable.ai.status, 'unavailable');
  process.env.OLLAMA_MODEL = 'fixture-local-model';
  process.env.OLLAMA_BASE_URL = 'http://127.0.0.1:11434';
  try {
    const result = await analyzeRepository(
      input,
      'fixture',
      { ...options, ai: true, external: false },
      {
        explain: async (report, sources, config) => {
          assert.ok(config.context.includes('Fixture project'));
          assert.equal(config.language, 'uk');
          assert.equal(config.model, 'fixture-local-model');
          assert.equal(config.maxFindings, 25);
          return { status: 'completed', explanations: [] };
        },
      },
    );
    assert.equal(result.ai.status, 'completed');
    assert.equal(result.report.summary.code, 1);
  } finally {
    delete process.env.OLLAMA_MODEL;
    delete process.env.OLLAMA_BASE_URL;
  }
});
test('cancelled audit preserves an explicitly interrupted snapshot instead of completing a report', async () => {
  const controller = new AbortController();
  const result = await analyzeRepository(
    archive([['package-lock.json', lock]]),
    'fixture',
    { ...options, signal: controller.signal },
    {
      runtime: () => runtime,
      audit: async () => {
        controller.abort();
        throw Error('CANCELLED');
      },
    },
  );
  assert.equal(result.report.interruption.reason, 'cancelled');
  assert.equal(result.report.interruption.phase, 'npmAudit');
  assert.equal(result.report.engines.dependencies.status, 'not-run');
});

test('cancellation between batches preserves completed files and truthful partial coverage', async () => {
  const controller = new AbortController();
  const checkpoints = [];
  const result = await analyzeRepository(
    archive(
      Array.from({ length: 65 }, (_, i) => [
        'src/f' + i + '.js',
        'eval(input);',
      ]),
    ),
    'fixture',
    {
      ...options,
      external: false,
      signal: controller.signal,
      checkpoint: (snapshot) => {
        checkpoints.push(snapshot);
        if (snapshot.report.engines.code.filesScanned === 32)
          controller.abort();
      },
    },
  );
  assert.ok(checkpoints.length >= 2);
  assert.equal(result.report.engines.code.filesScanned, 32);
  assert.equal(result.report.coverage.sourceFiles, 65);
  assert.equal(result.report.engines.code.status, 'partial');
  assert.equal(result.report.summary.code, 32);
  assert.equal(result.report.interruption.reason, 'cancelled');
  assert.equal(result.report.summary.total, result.report.findings.length);
  assert.equal(checkpoints[0].report.interruption, undefined);
});

test('accepted AI explanations survive cancellation and still point to the original finding', async (t) => {
  const previous = process.env.OLLAMA_MODEL;
  process.env.OLLAMA_MODEL = 'fixture';
  t.after(() =>
    previous === undefined
      ? delete process.env.OLLAMA_MODEL
      : (process.env.OLLAMA_MODEL = previous),
  );
  const controller = new AbortController();
  const result = await analyzeRepository(
    archive([['index.js', 'eval(input);']]),
    'fixture',
    { ...options, ai: true, external: false, signal: controller.signal },
    {
      explain: async (report, inputs, params) => {
        params.onProgress({
          status: 'partial',
          explanations: [
            {
              findingIndex: 0,
              risk: 'Risk',
              conditions: 'Condition',
              recommendation: 'Repair',
              missingContext: 'Unknown',
            },
          ],
        });
        controller.abort();
        throw Error('CANCELLED');
      },
    },
  );
  assert.equal(result.report.interruption.phase, 'ai');
  assert.equal(result.ai.explanations.length, 1);
  assert.equal(
    result.report.findings[result.ai.explanations[0].findingIndex].ruleId,
    'JS001',
  );
  assert.equal(result.ai.status, 'partial');
});
test('finding limits truncate detail explicitly while keeping trustworthy visible totals', async () => {
  const count = 10002;
  const result = await analyzeRepository(
    archive([['index.js', ';\n'.repeat(count)]]),
    'fixture',
    options,
    {
      runtime: () => ({ ...runtime, npm: null }),
      external: async () => ({
        engines: {},
        diagnostics: [],
        findings: Array.from({ length: count }, (_, i) => ({
          kind: 'code',
          engine: 'codeql',
          ruleId: 'QL:fixture',
          severity: 'medium',
          confidence: 'medium',
          file: 'index.js',
          line: i + 1,
          column: 1,
          cwe: 'CWE-89',
          message: 'Fixture',
          recommendation: 'Review',
          snippet: ';',
        })),
      }),
    },
  );
  assert.equal(result.report.summary.total, 10000);
  assert.equal(result.report.findings.length, 10000);
  assert.ok(
    result.report.diagnostics.some((d) => d.message.includes('10,000')),
  );
});

test('summary-only scan uses selected language, checkpoints the result and leaves findings unchanged', async () => {
  const original = process.env.OLLAMA_MODEL;
  process.env.OLLAMA_MODEL = 'fixture';
  try {
    let calls = 0;
    const checkpoints = [];
    const params = {
      ...options,
      aiSummary: true,
      external: false,
      analysis: {
        ast: true,
        dependencies: false,
        eslint: false,
        semgrep: false,
        codeql: false,
        snykCode: false,
      },
      checkpoint: (value) => checkpoints.push(structuredClone(value)),
    };
    const result = await analyzeRepository(
      archive([['app.js', 'eval(input)']]),
      'fixture',
      params,
      {
        summarize: async (report, settings) => {
          calls++;
          assert.equal(settings.language, 'uk');
          assert.equal(report.findings.length, 1);
          return {
            status: 'completed',
            language: 'uk',
            promptVersion: 'report-v1',
            overview: 'Saved summary.',
          };
        },
      },
    );
    assert.equal(calls, 1);
    assert.equal(result.ai.status, 'not-requested');
    assert.equal(result.ai.summary.status, 'completed');
    assert.equal(checkpoints.at(-1).ai.summary.overview, 'Saved summary.');
    await analyzeRepository(
      archive([['app.js', 'eval(input)']]),
      'fixture',
      { ...params, aiSummary: false },
      {
        summarize: async () => {
          throw Error('Summary must remain disabled');
        },
      },
    );
  } finally {
    if (original === undefined) delete process.env.OLLAMA_MODEL;
    else process.env.OLLAMA_MODEL = original;
  }
});
