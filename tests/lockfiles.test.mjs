import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve, sep } from 'node:path';
import {
  analyzeDependencies,
  analyzeSource,
  scanPath,
  scanSources,
  getExitCode,
} from '../dist/index.js';
import {
  yarnClassic,
  yarnBerry,
  pnpm9,
  pnpm6,
  pnpm5,
} from './fixtures/lockfiles.mjs';
import { readLockfile } from '../dist/lockfiles.js';

const advisory = {
  lodash: [
    {
      id: 1,
      url: 'https://github.com/advisories/GHSA-fixture',
      title: 'Fixture advisory',
      severity: 'high',
      vulnerable_versions: '<4.17.21',
    },
  ],
};
const manifest = {
  dependencies: { lodash: '^4.17.20', alias: 'npm:lodash@~4.17.20' },
};
const usage = [
  {
    packageName: 'lodash',
    module: 'lodash',
    type: 'import',
    file: 'App.js',
    line: 1,
    column: 1,
  },
];

test('long Yarn comment headers and scoped npm paths are parsed without nested regex repetition', () => {
  const source = '# ordinary comment\r\n'.repeat(12000) + yarnClassic;
  assert.deepEqual(
    readLockfile(source, 'yarn.lock').packages.map((entry) => entry.name),
    ['lodash', 'lodash', '@scope/name'],
  );
  const inventory = readLockfile(
    {
      lockfileVersion: 3,
      packages: {
        '': {},
        'node_modules/@scope/outer/node_modules/@scope/inner': {
          version: '1.0.0',
        },
        'node_modules/outer/node_modules/plain': { version: '2.0.0' },
        'notnode_modules/fake': { version: '3.0.0' },
        'node_modules/@bad/too/many': { version: '4.0.0' },
        'node_modules/': { version: '5.0.0' },
      },
    },
    'package-lock.json',
  );
  assert.deepEqual(
    inventory.packages.map((entry) => entry.installedName),
    ['@scope/inner', 'plain'],
  );
});

test('npm v1 inventories nested exact versions, hoisted transitives and aliases without installation', async () => {
  const lock = {
    lockfileVersion: 1,
    dependencies: {
      lodash: { version: '4.17.20' },
      alias: { version: 'npm:lodash@4.17.20' },
      parent: {
        version: '1.0.0',
        dependencies: { lodash: { version: '4.17.20' } },
      },
      hoisted: { version: '2.0.0' },
      local: {
        version: 'file:../local',
        dependencies: { child: { version: '3.0.0' } },
      },
    },
  };
  const inventory = readLockfile(lock, 'package-lock.json', manifest);
  assert.equal(inventory.packages.length, 6);
  assert.deepEqual(inventory.skipped, ['node_modules/local']);
  assert.equal(
    inventory.packages.find((p) => p.installedName === 'alias').name,
    'lodash',
  );
  assert.equal(
    inventory.packages.find((p) => p.installedName === 'hoisted').direct,
    false,
  );
  assert.equal(
    inventory.packages.find(
      (p) => p.path === 'node_modules/parent/node_modules/lodash',
    ).direct,
    false,
  );
  assert.equal(
    inventory.packages.find((p) => p.installedName === 'lodash').direct,
    true,
  );
  const result = await analyzeDependencies(
    lock,
    usage,
    { advisories: advisory },
    'package-lock.json',
    manifest,
  );
  assert.equal(result.engine.status, 'partial');
  assert.equal(result.engine.packagesScanned, 4);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].paths.length, 3);
  assert.equal(result.findings[0].dependencyType, 'direct');
  assert.equal(result.findings[0].usage.status, 'observed');
});

test('npm v1 without a manifest does not mistake hoisting for a direct declaration', () => {
  const inventory = readLockfile(
    {
      lockfileVersion: 1,
      dependencies: {
        lodash: { version: '4.17.20' },
        '@scope/pkg': { version: '2.0.0' },
      },
    },
    'npm-shrinkwrap.json',
  );
  assert.equal(inventory.packages.length, 2);
  assert.ok(inventory.packages.every((p) => p.direct === undefined));
  assert.equal(inventory.packages[1].path, 'node_modules/@scope/pkg');
  assert.deepEqual(
    readLockfile({ lockfileVersion: 1, dependencies: {} }, 'package-lock.json')
      .packages,
    [],
  );
});

test('npm v1 rejects malformed trees and bounds depth and count before contacting a registry', async () => {
  for (const dependencies of [
    null,
    [],
    { '../bad': { version: '1.0.0' } },
    { valid: null },
    { valid: { version: '1.0.0', dependencies: [] } },
  ]) {
    assert.throws(() =>
      readLockfile({ lockfileVersion: 1, dependencies }, 'package-lock.json'),
    );
  }
  const deep = { lockfileVersion: 1, dependencies: {} };
  let cursor = deep.dependencies;
  for (let i = 0; i < 130; i++) {
    cursor.child = { version: '1.0.0', dependencies: {} };
    cursor = cursor.child.dependencies;
  }
  assert.throws(() => readLockfile(deep, 'package-lock.json'), /128-level/);
  const wide = {
    lockfileVersion: 1,
    dependencies: Object.fromEntries(
      Array.from({ length: 20001 }, (_, i) => [
        'pkg' + i,
        { version: '1.0.0' },
      ]),
    ),
  };
  assert.throws(() => readLockfile(wide, 'package-lock.json'), /20,000-entry/);
  const result = await analyzeDependencies(deep, [], {
    fetch: async () => {
      throw Error('must not query malformed inventory');
    },
  });
  assert.equal(result.engine.status, 'failed');
  assert.equal(result.diagnostics[0].code, 'LOCKFILE_ERROR');
});
for (const [format, file, content] of [
  ['Yarn Classic', 'yarn.lock', yarnClassic],
  ['Yarn Berry', 'yarn.lock', yarnBerry],
  ['pnpm 9', 'pnpm-lock.yaml', pnpm9],
  ['pnpm 6', 'pnpm-lock.yaml', pnpm6],
  ['pnpm 5.4', 'pnpm-lock.yaml', pnpm5],
])
  test(`${format}: exact locked versions are checked against npm advisories`, async () => {
    let payload;
    const result = await analyzeDependencies(
      content,
      usage,
      {
        fetch: async (url, request) => {
          assert.equal(
            url,
            'https://registry.npmjs.org/-/npm/v1/security/advisories/bulk',
          );
          payload = JSON.parse(request.body);
          return new Response(JSON.stringify(advisory));
        },
      },
      file,
      manifest,
    );
    assert.deepEqual(result.diagnostics, []);
    assert.equal(result.engine.status, 'completed');
    assert.deepEqual(payload.lodash, ['4.17.20']);
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0].dependencyType, 'direct');
    assert.equal(result.findings[0].usage.status, 'observed');
    assert.ok(
      result.findings[0].paths.every((path) => path.startsWith(file + '#')),
    );
  });

test('Yarn without a manifest reports unknown directness and deduplicates grouped selectors', async () => {
  const result = await analyzeDependencies(
    yarnClassic,
    [],
    { fetch: async () => new Response(JSON.stringify(advisory)) },
    'yarn.lock',
  );
  assert.equal(result.findings[0].dependencyType, 'unknown');
  assert.equal(
    new Set(result.findings[0].paths).size,
    result.findings[0].paths.length,
  );
});

test('Yarn npm aliases use the real registry name and retain alias usage', async () => {
  const result = await analyzeDependencies(
    yarnBerry,
    [{ ...usage[0], packageName: 'alias' }],
    { fetch: async () => new Response(JSON.stringify(advisory)) },
    'yarn.lock',
    manifest,
  );
  assert.equal(result.findings[0].packageName, 'lodash');
  assert.equal(result.findings[0].usage.status, 'observed');
});

test('linked or patched Yarn entries are coverage warnings and never sent as registry versions', async () => {
  const content =
    yarnBerry +
    `\n"local@workspace:*":\n  version: 0.0.0-use.local\n  resolution: "local@workspace:packages/local"\n`;
  const result = await analyzeDependencies(
    content,
    [],
    {
      fetch: async (url, request) => {
        assert.equal(Object.hasOwn(JSON.parse(request.body), 'local'), false);
        return new Response('{}');
      },
    },
    'yarn.lock',
  );
  assert.equal(result.engine.status, 'partial');
  assert.equal(result.diagnostics[0].code, 'UNSUPPORTED_DEPENDENCY');
  assert.equal(result.diagnostics[0].level, 'warning');
});

test('malformed YAML, duplicate keys and aliases fail without contacting the registry', async () => {
  for (const content of [
    'lockfileVersion: [',
    'lockfileVersion: 9\nlockfileVersion: 9',
    'lockfileVersion: 9\npackages: &p { x: 1 }\nimporters: *p',
  ]) {
    const result = await analyzeDependencies(
      content,
      [],
      {
        fetch: async () => {
          throw new Error('must not fetch');
        },
      },
      'pnpm-lock.yaml',
    );
    assert.equal(result.engine.status, 'failed', content);
    assert.equal(result.diagnostics[0].code, 'LOCKFILE_ERROR');
  }
});

test('unknown lockfile versions are skipped with a warning while JSX analysis completes', async () => {
  const report = await scanSources(
    [
      {
        file: 'client/src/App.js',
        source: 'const view = <div/>; eval(input);',
      },
    ],
    {
      lockfile: 'lockfileVersion: 100\npackages: {}',
      lockfileName: 'pnpm-lock.yaml',
      fetch: async () => {
        throw new Error('must not fetch');
      },
    },
  );
  assert.equal(report.engines.code.status, 'completed');
  assert.equal(report.engines.dependencies.status, 'not-run');
  assert.equal(report.diagnostics[0].code, 'UNSUPPORTED_LOCKFILE');
  assert.equal(report.diagnostics[0].level, 'warning');
  assert.equal(getExitCode(report), 1);
});

test('JSX in JavaScript parses, while TypeScript angle assertions and real syntax errors remain distinct', () => {
  for (const file of ['App.js', 'index.jsx', 'module.mjs', 'legacy.cjs']) {
    const result = analyzeSource(
      'const view = <div dangerouslySetInnerHTML={{__html:html}}/>;',
      file,
    );
    assert.deepEqual(result.diagnostics, []);
    assert.equal(result.findings[0].ruleId, 'JS024');
  }
  assert.deepEqual(
    analyzeSource('const x = <string>value;', 'types.ts').diagnostics,
    [],
  );
  assert.equal(
    analyzeSource('const view = <div>;', 'App.js').diagnostics[0].code,
    'PARSE_ERROR',
  );
});

test('directory scans discover Yarn and honor packageManager when npm lockfiles also exist', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'nodescope-yarn-'));
  try {
    await writeFile(join(directory, 'App.js'), 'const view = <div/>;');
    await writeFile(join(directory, 'yarn.lock'), yarnClassic);
    await writeFile(join(directory, 'package-lock.json'), 'not-json');
    await writeFile(
      join(directory, 'package.json'),
      JSON.stringify({ ...manifest, packageManager: 'yarn@1.22.22' }),
    );
    const report = await scanPath(directory, {
      fetch: async () => new Response(JSON.stringify(advisory)),
    });
    assert.equal(report.engines.code.status, 'completed');
    assert.equal(report.engines.dependencies.status, 'completed');
    assert.equal(report.summary.dependencies, 1);
  } finally {
    assert.ok(resolve(directory).startsWith(resolve(tmpdir()) + sep));
    await rm(directory, { recursive: true, force: true });
  }
});
