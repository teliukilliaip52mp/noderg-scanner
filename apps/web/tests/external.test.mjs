import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFile, writeFile, access } from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createStage, safeSourcePath } from '../lib/analyzer-stage.ts';
import { externalAnalysis, codeqlFailure } from '../lib/external-analysis.ts';
import { auditNpmLock, supportsNpmAuditLock } from '../lib/npm-audit.ts';

test('npm audit only uses modern locks while legacy inventory remains available to bounded SCA', () => {
  for (const version of [2, 3])
    assert.equal(
      supportsNpmAuditLock(
        JSON.stringify({ lockfileVersion: version, packages: { '': {} } }),
      ),
      true,
    );
  assert.equal(supportsNpmAuditLock('{"lockfileVersion":3}'), false);
  for (const input of [
    'null',
    '{',
    '{"lockfileVersion":1}',
    '{"lockfileVersion":99}',
    '[]',
  ])
    assert.equal(supportsNpmAuditLock(input), false);
});
import { semgrepResults, sarifResults } from '../lib/external-results.ts';
import { runTool } from '../lib/tool-process.ts';
import { analyzeDependencies } from 'node-vulnerability-analyzer-prototype/sources';

const files = new Map([['src/a.js', 'eval(input);\nconst second=1;']]);

test('CodeQL diagnostics retain the extractor root cause instead of the final command wrapper', () => {
  const result = {
    code: 2,
    stdout:
      '[2026-10-17 19:22:11] [build-stderr] ReferenceError: exports is not defined in ES module scope\n    at main.js:11:23\n',
    stderr:
      'WARNING: A restricted method was called\nA fatal error occurred: Exit status 1 from command: runner.exe cmd.exe /C autobuild.cmd',
  };
  assert.equal(
    codeqlFailure(result, 'extraction'),
    'CodeQL extraction failed: ReferenceError: exports is not defined in ES module scope',
  );
  assert.match(
    codeqlFailure(
      {
        code: 2,
        stdout:
          '[time] [build-stderr] Only found source files containing syntax errors.',
        stderr: '',
      },
      'extraction',
    ),
    /Only found source files/,
  );
  assert.match(
    codeqlFailure(
      {
        code: 2,
        stdout: '',
        stderr: 'A fatal error occurred: queries could not be resolved',
      },
      'queries',
    ),
    /queries could not be resolved/,
  );
  assert.match(
    codeqlFailure({ code: -1, stdout: '', stderr: '' }, 'queries'),
    /status -1/,
  );
  assert.match(
    codeqlFailure(
      { code: 2, stdout: 'Unexpected extractor response', stderr: '' },
      'extraction',
    ),
    /Unexpected extractor response/,
  );
});
const runtime = {
  semgrep: 'fake-semgrep',
  codeql: 'fake-codeql',
  npm: null,
  snyk: 'fake-snyk',
  snykReady: false,
  privateCodeql: false,
  disabled: false,
};
const semgrep = {
  results: [
    {
      check_id: 'rules.SEM005',
      path: 'src/a.js',
      start: { line: 1, col: 1 },
      end: { line: 1, col: 12 },
      extra: {
        message: 'Shell injection',
        metadata: { cwe: 'CWE-78', severity: 'high', fix: 'Validate input' },
      },
    },
  ],
  errors: [],
};
const sarif = {
  runs: [
    {
      tool: {
        driver: {
          rules: [
            {
              id: 'js/code-injection',
              shortDescription: { text: 'Code injection' },
              fullDescription: { text: 'Validate input' },
              helpUri: 'https://codeql.github.com/example',
              properties: {
                tags: ['external/cwe/cwe-094'],
                'security-severity': '9.1',
              },
            },
          ],
        },
      },
      results: [
        {
          ruleId: 'js/code-injection',
          message: { text: 'must not echo raw credential' },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: 'src/a.js' },
                region: { startLine: 1, startColumn: 1, endColumn: 12 },
              },
            },
          ],
        },
      ],
    },
  ],
};

test('analyzer stage copies only code and rejects traversal, ADS and reserved names', async () => {
  for (const name of [
    '../outside.js',
    '/absolute.js',
    'C:/outside.js',
    'a\\b.js',
    'file.js:secret',
    'CON.js',
    'a/../b.js',
  ])
    assert.throws(() => safeSourcePath(process.cwd(), name));
  const stage = await createStage(
    new Map([
      ...files,
      ['package.json', '{"scripts":{"preinstall":"bad"}}'],
      ['.semgrep.yml', 'bad'],
      ['types.d.ts', 'declare const x: string;'],
    ]),
  );
  assert.equal(
    await readFile(join(stage.source, 'src/a.js'), 'utf8'),
    files.get('src/a.js'),
  );
  for (const excluded of ['package.json', '.semgrep.yml', 'types.d.ts'])
    await assert.rejects(access(join(stage.source, excluded)));
  await stage.cleanup();
  await assert.rejects(access(stage.directory));
});
test('JSON and SARIF keep verified source locations, severity, rule links and safe descriptions', () => {
  assert.equal(
    semgrepResults(semgrep, process.cwd(), files)[0].ruleId,
    'SEM005',
  );
  const result = sarifResults(sarif, process.cwd(), files, 'codeql')[0];
  assert.equal(result.severity, 'critical');
  assert.equal(result.cwe, 'CWE-94');
  assert.ok(result.helpUrl.startsWith('https:'));
  assert.ok(!JSON.stringify(result).includes('raw credential'));
  for (const uri of [
    '../../secret.js',
    'https://example.com/src/a.js',
    pathToFileURL(join(process.cwd(), 'outside.js')).href,
  ]) {
    const invalid = structuredClone(sarif);
    invalid.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri =
      uri;
    assert.deepEqual(sarifResults(invalid, process.cwd(), files, 'codeql'), []);
  }
  const invalid = structuredClone(semgrep);
  invalid.results[0].start.line = 999;
  assert.deepEqual(semgrepResults(invalid, process.cwd(), files), []);
  assert.throws(() => sarifResults({}, process.cwd(), files, 'codeql'));
  assert.throws(() => semgrepResults({}, process.cwd(), files));
});
test('SARIF retains Snyk cwe properties and every CodeQL CWE tag', () => {
  const input = structuredClone(sarif);
  const rule = input.runs[0].tool.driver.rules[0];
  rule.properties.tags = ['security'];
  rule.properties.cwe = ['CWE-022', 'CWE-73', 'CWE-22'];
  const snyk = sarifResults(input, process.cwd(), files, 'snyk-code')[0];
  assert.equal(snyk.cwe, 'CWE-22');
  assert.deepEqual(snyk.cwes, ['CWE-22', 'CWE-73']);
  rule.properties.tags = ['external/cwe/cwe-078', 'external/cwe/cwe-471'];
  delete rule.properties.cwe;
  const codeql = sarifResults(input, process.cwd(), files, 'codeql')[0];
  assert.deepEqual(codeql.cwes, ['CWE-78', 'CWE-471']);
});
test('private/unknown repository scope skips CodeQL; missing Snyk permission never uploads code', async () => {
  for (const repositoryPrivate of [true, undefined]) {
    const calls = [];
    const result = await externalAnalysis(files, {
      runtime,
      repositoryPrivate,
      runner: async (exe, args, options) => {
        calls.push(exe);
        assert.ok(args.includes('--metrics=off'));
        assert.ok(args.includes('--disable-nosem'));
        return { code: 0, stdout: JSON.stringify(semgrep), stderr: '' };
      },
    });
    assert.deepEqual(calls, ['fake-semgrep']);
    assert.equal(result.engines.semgrep.status, 'completed');
    assert.equal(result.engines.codeql.status, 'not-run');
    assert.equal(result.engines.snykCode.status, 'not-run');
  }
});
test('analyzer failure does not discard findings from another engine; partial results stay partial', async () => {
  const result = await externalAnalysis(files, {
    runtime,
    repositoryPrivate: false,
    runner: async (exe) =>
      exe === 'fake-codeql'
        ? { code: 2, stdout: '', stderr: 'extractor failed' }
        : {
            code: 0,
            stdout: JSON.stringify({
              ...semgrep,
              errors: [{ type: 'Timeout' }],
            }),
            stderr: '',
          },
  });
  assert.equal(result.findings.length, 1);
  assert.equal(result.engines.semgrep.status, 'partial');
  assert.equal(result.engines.codeql.status, 'failed');
  assert.equal(result.diagnostics.length, 2);
});

test('explicit Snyk opt-in imports SARIF and passes the token only to its own process', async () => {
  const previous = process.env.SNYK_TOKEN;
  const previousApi = process.env.SNYK_API;
  process.env.SNYK_TOKEN = 'synthetic-test-token';
  process.env.SNYK_API = 'https://api.eu.snyk.io';
  try {
    const result = await externalAnalysis(files, {
      runtime: { ...runtime, semgrep: null, codeql: null, snykReady: true },
      analysis: { snykCode: true },
      runner: async (executable, args, options) => {
        assert.equal(options.env.SNYK_TOKEN, 'synthetic-test-token');
        assert.equal(options.env.SNYK_API, 'https://api.eu.snyk.io');
        assert.equal(executable, process.execPath);
        assert.deepEqual(args.slice(0, 3), ['fake-snyk', 'code', 'test']);
        await writeFile(
          args
            .find((a) => a.startsWith('--sarif-file-output='))
            .slice('--sarif-file-output='.length),
          JSON.stringify(sarif),
        );
        return { code: 1, stdout: '', stderr: '' };
      },
    });
    assert.equal(result.engines.snykCode.status, 'completed');
    assert.equal(result.findings[0].engine, 'snyk-code');
    assert.ok(result.findings[0].ruleId.startsWith('SNYK:'));
  } finally {
    if (previous === undefined) delete process.env.SNYK_TOKEN;
    else process.env.SNYK_TOKEN = previous;
    if (previousApi === undefined) delete process.env.SNYK_API;
    else process.env.SNYK_API = previousApi;
  }
});
test('aborted scans propagate cancellation and remove staged source', async () => {
  const controller = new AbortController();
  let directory;
  await assert.rejects(
    externalAnalysis(files, {
      runtime,
      signal: controller.signal,
      runner: async (exe, args, options) => {
        directory = options.cwd;
        controller.abort();
        throw Error('aborted');
      },
    }),
    /CANCELLED/,
  );
  await assert.rejects(access(directory));
});
const lock = JSON.stringify({
  lockfileVersion: 3,
  packages: {
    '': {
      dependencies: { lodash: '4.17.20' },
      scripts: { preinstall: 'do-not-run' },
    },
    'node_modules/lodash': {
      version: '4.17.20',
      resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz',
    },
  },
});
test('npm audit exit 1 supplies SCA without a second query and keeps update suggestions/meta parents', async () => {
  let directory;
  const audit = await auditNpmLock(
    lock,
    'npm-cli.js',
    undefined,
    async (exe, args, options) => {
      directory = options.cwd;
      assert.equal(exe, process.execPath);
      for (const flag of [
        '--ignore-scripts',
        '--ignore-extension',
        '--package-lock-only',
      ])
        assert.ok(args.includes(flag));
      assert.equal(
        JSON.parse(await readFile(join(directory, 'package.json'), 'utf8'))
          .scripts,
        undefined,
      );
      return {
        code: 1,
        stderr: '',
        stdout: JSON.stringify({
          auditReportVersion: 2,
          vulnerabilities: {
            lodash: {
              via: [
                {
                  source: 123,
                  name: 'lodash',
                  url: 'https://github.com/advisories/GHSA-test',
                  title: 'Fixture',
                  severity: 'high',
                  range: '<4.17.21',
                },
              ],
              fixAvailable: {
                name: 'lodash',
                version: '4.17.21',
                isSemVerMajor: false,
              },
            },
            parent: { via: ['lodash'], fixAvailable: false },
          },
        }),
      };
    },
  );
  const result = await analyzeDependencies(lock, [], {
    advisories: audit.advisories,
    fetch: async () => {
      throw Error('duplicate query');
    },
  });
  assert.equal(result.findings.length, 1);
  assert.equal(audit.fixes.get('lodash').version, '4.17.21');
  assert.deepEqual(audit.metaPackages, ['parent']);
  await assert.rejects(access(directory));
});
test('invalid audit responses are failures, not successful empty reports', async () => {
  for (const stdout of [
    '{}',
    '{"auditReportVersion":2,"vulnerabilities":{},"error":{}}',
    'not JSON',
  ])
    await assert.rejects(
      auditNpmLock(lock, 'npm-cli.js', undefined, async () => ({
        code: 1,
        stdout,
        stderr: '',
      })),
    );
});
test('external processes receive no unrelated secrets or NODE_OPTIONS', async () => {
  process.env.NODERG_TEST_SECRET = 'must-not-leak';
  try {
    const result = await runTool(
      process.execPath,
      [
        '-e',
        'console.log(JSON.stringify({secret:process.env.NODERG_TEST_SECRET,nodeOptions:process.env.NODE_OPTIONS,metrics:process.env.SEMGREP_SEND_METRICS}))',
      ],
      { cwd: process.cwd() },
    );
    assert.equal(result.code, 0);
    assert.deepEqual(JSON.parse(result.stdout), { metrics: 'off' });
  } finally {
    delete process.env.NODERG_TEST_SECRET;
  }
});
test('CodeQL creates a database without target builds, imports SARIF and cleans its stage', async () => {
  let directory;
  const commands = [];
  const result = await externalAnalysis(files, {
    repositoryPrivate: false,
    runtime: { ...runtime, semgrep: null },
    runner: async (executable, args, options) => {
      directory = options.cwd;
      commands.push(args);
      if (args[1] === 'create') {
        assert.ok(args.includes('--build-mode=none'));
        assert.ok(args.includes('--no-run-unnecessary-builds'));
      } else
        await writeFile(
          args.find((a) => a.startsWith('--output=')).slice('--output='.length),
          JSON.stringify(sarif),
        );
      return { code: 0, stdout: '', stderr: '' };
    },
  });
  assert.equal(commands.length, 2);
  assert.equal(result.engines.codeql.status, 'completed');
  assert.equal(result.findings.length, 1);
  await assert.rejects(access(directory));
});
test('disabled or unavailable external analyzers never spawn a process', async () => {
  for (const configuration of [
    { ...runtime, disabled: true },
    { ...runtime, semgrep: null, codeql: null, snyk: null },
  ]) {
    const result = await externalAnalysis(files, {
      runtime: configuration,
      runner: async () => {
        throw Error('must not run');
      },
    });
    assert.deepEqual(
      Object.values(result.engines).map((e) => e.status),
      ['not-run', 'not-run', 'not-run'],
    );
  }
});
test('external output limits and process launch failures are explicit errors', async () => {
  await assert.rejects(
    runTool(
      process.execPath,
      [
        '-e',
        'process.stdout.write("x".repeat(33*1024*1024));setInterval(()=>{},1000)',
      ],
      { cwd: process.cwd() },
    ),
    /ANALYZER_OUTPUT_LIMIT/,
  );
  await assert.rejects(
    runTool(join(process.cwd(), 'does-not-exist.exe'), [], {
      cwd: process.cwd(),
    }),
    /ENOENT/,
  );
});
test('process time limits and pre-aborted signals terminate analysis', async () => {
  await assert.rejects(
    runTool(process.execPath, ['-e', 'setInterval(()=>{},1000)'], {
      cwd: process.cwd(),
      timeoutMs: 100,
    }),
    /ANALYZER_TIMEOUT/,
  );
  await assert.rejects(
    runTool(process.execPath, [], {
      cwd: process.cwd(),
      signal: AbortSignal.abort(),
    }),
    /CANCELLED/,
  );
});
