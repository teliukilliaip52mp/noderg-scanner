import assert from 'node:assert/strict';
import { test } from 'node:test';
import { gzipSync } from 'node:zlib';
import { Header } from 'tar';
import { readArchive } from '../lib/archive.ts';
import { analyzeRepository } from '../lib/analyze-repository.ts';
process.env.NODERG_EXTERNAL_ANALYZERS = '0';
import {
  yarnClassic,
  yarnBerry,
  pnpm9,
} from '../../../tests/fixtures/lockfiles.mjs';

function archive(entries) {
  const blocks = [];
  for (const item of entries) {
    const body = Buffer.from(item.content || '');
    const header = new Header({
      path: item.path,
      size: body.length,
      mode: 0o644,
      type: item.type || 'File',
      linkpath: item.linkpath || '',
    });
    header.encode();
    blocks.push(
      header.block,
      body,
      Buffer.alloc((512 - (body.length % 512)) % 512),
    );
  }
  return gzipSync(Buffer.concat([...blocks, Buffer.alloc(1024)]));
}
test('archive reading never extracts code and excludes generated files and links', async () => {
  const result = await readArchive(
    archive([
      { path: 'repo/server.js', content: 'eval(input)' },
      { path: 'repo/node_modules/a.js', content: 'eval(input)' },
      { path: 'repo/link.js', type: 'SymbolicLink', linkpath: '/secret' },
    ]),
  );
  assert.equal(result.files.get('server.js'), 'eval(input)');
  assert.equal(result.files.has('node_modules/a.js'), false);
  assert.deepEqual(result.skipped, ['link.js']);
});
test('archive traversal and duplicate normalized paths are rejected', async () => {
  await assert.rejects(
    readArchive(archive([{ path: 'repo/../../secret.js', content: 'x' }])),
  );
  await assert.rejects(
    readArchive(
      archive([
        { path: 'repo/a.js', content: 'x' },
        { path: 'repo/a.js', content: 'y' },
      ]),
    ),
  );
});
test('full repository analysis combines AST with multiple npm lockfiles', async (t) => {
  t.mock.method(
    globalThis,
    'fetch',
    async () =>
      new Response(
        JSON.stringify({
          lodash: [
            {
              id: 123,
              url: 'https://github.com/advisories/GHSA-test',
              title: 'Test advisory',
              severity: 'high',
              vulnerable_versions: '<4.17.21',
            },
          ],
        }),
      ),
  );
  const lock = JSON.stringify({
    lockfileVersion: 3,
    packages: {
      '': { dependencies: { lodash: '4.17.20' } },
      'node_modules/lodash': { version: '4.17.20' },
    },
  });
  const files = new Map([
    [
      'server.js',
      `import { template } from 'lodash'; template(page); eval(input);`,
    ],
    ['package-lock.json', lock],
    ['packages/worker/index.ts', 'new Function(body)'],
    ['packages/worker/package-lock.json', lock],
  ]);
  const result = await analyzeRepository(
    { files, totalFiles: 4, skipped: [] },
    'owner/repo@commit',
    { ai: false, locale: 'en', progress() {} },
  );
  assert.equal(result.report.summary.code, 2);
  assert.equal(result.report.engines.eslintSecurity.status, 'completed');
  assert.ok(
    result.report.findings.some((f) =>
      f.detectors?.some((d) => d.ruleId === 'ESL005'),
    ),
  );
  assert.equal(result.report.summary.dependencies, 1);
  assert.equal(
    result.report.findings.find((f) => f.kind === 'dependency').paths.length,
    2,
  );
  assert.equal(result.report.engines.dependencies.status, 'completed');
  assert.deepEqual(result.report.coverage.lockfiles, [
    'package-lock.json',
    'packages/worker/package-lock.json',
  ]);
  assert.equal(result.ai.status, 'not-requested');
});

for (const [name, lockfile, content] of [
  ['Yarn Classic', 'yarn.lock', yarnClassic],
  ['Yarn Berry', 'yarn.lock', yarnBerry],
  ['pnpm', 'pnpm-lock.yaml', pnpm9],
]) {
  test(`repository using ${name} checks dependency versions and JSX in .js`, async (t) => {
    t.mock.method(
      globalThis,
      'fetch',
      async () =>
        new Response(
          JSON.stringify({
            lodash: [
              {
                id: 42,
                url: 'https://github.com/advisories/GHSA-fixture',
                title: 'Fixture',
                severity: 'high',
                vulnerable_versions: '<4.17.21',
              },
            ],
          }),
        ),
    );
    const result = await analyzeRepository(
      {
        files: new Map([
          [
            'client/src/App.js',
            `import lodash from 'lodash'; const view = <div/>; eval(input);`,
          ],
          ['client/' + lockfile, content],
          [
            'client/package.json',
            JSON.stringify({ dependencies: { lodash: '^4.17.20' } }),
          ],
          ['server/' + lockfile, content],
        ]),
        totalFiles: 4,
        skipped: [],
      },
      'owner/repo@commit',
      { ai: false, locale: 'uk', progress() {} },
    );
    assert.deepEqual(result.report.diagnostics, []);
    assert.equal(result.report.engines.code.status, 'completed');
    assert.equal(result.report.engines.dependencies.status, 'completed');
    assert.equal(result.report.summary.code, 1);
    assert.equal(result.report.engines.eslintSecurity.filesScanned, 1);
    assert.equal(result.report.summary.dependencies, 1);
    assert.ok(
      result.report.findings
        .filter((f) => f.kind === 'dependency')
        .every((f) =>
          f.paths.every((path) => /^(?:client|server)\//.test(path)),
        ),
    );
    assert.equal(result.report.coverage.lockfiles.length, 2);
  });
}

test('repositories without a lockfile still complete code analysis without errors', async (t) => {
  t.mock.method(globalThis, 'fetch', async () => {
    throw new Error('must not fetch');
  });
  const result = await analyzeRepository(
    {
      files: new Map([['App.js', 'const view = <div/>; eval(input);']]),
      totalFiles: 1,
      skipped: [],
    },
    'owner/repo@commit',
    { ai: false, locale: 'uk', progress() {} },
  );
  assert.equal(result.report.engines.code.status, 'completed');
  assert.equal(result.report.engines.dependencies.status, 'not-run');
  assert.deepEqual(result.report.diagnostics, []);
  assert.equal(result.report.summary.code, 1);
});

test('a malformed lockfile fails only SCA, while unsupported versions remain coverage warnings', async () => {
  for (const [content, status, level] of [
    ['lockfileVersion: [', 'failed', 'error'],
    ['lockfileVersion: 100', 'not-run', 'warning'],
  ]) {
    const result = await analyzeRepository(
      {
        files: new Map([
          ['App.js', 'const view = <div/>;'],
          ['pnpm-lock.yaml', content],
        ]),
        totalFiles: 2,
        skipped: [],
      },
      'owner/repo@commit',
      { ai: false, locale: 'uk', progress() {} },
    );
    assert.equal(result.report.engines.code.status, 'completed');
    assert.equal(result.report.engines.dependencies.status, status);
    assert.equal(result.report.diagnostics[0].level, level);
  }
});
