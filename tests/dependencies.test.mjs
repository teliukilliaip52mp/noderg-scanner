import assert from 'node:assert/strict';
import { test } from 'node:test';
import { scanSources, getExitCode } from '../dist/index.js';

const lockfile = {
  lockfileVersion: 3,
  packages: {
    '': { dependencies: { lodash: '4.17.20', parent: '1.0.0' } },
    'node_modules/lodash': { version: '4.17.20' },
    'node_modules/parent': { version: '1.0.0' },
    'node_modules/parent/node_modules/lodash': { version: '4.17.20' },
    'node_modules/parent/node_modules/nested': { version: '1.0.0' },
    'node_modules/parent/node_modules/patched': { version: '4.17.21' },
  },
};
const item = (id, range = '<4.17.21') => ({
  id,
  title: 'Known test advisory',
  url: 'https://github.com/advisories/GHSA-example',
  severity: 'high',
  vulnerable_versions: range,
});
const source = [
  {
    file: 'server.js',
    source: `import { template } from 'lodash'; template(page);`,
  },
];
const transport = (data) => async () =>
  new Response(JSON.stringify(data), { status: 200 });

test('SCA matches exact ranges, deduplicates paths/advisories and retains unknown usage', async () => {
  let payload;
  const report = await scanSources(source, {
    lockfile,
    fetch: async (url, options) => {
      assert.equal(
        url,
        'https://registry.npmjs.org/-/npm/v1/security/advisories/bulk',
      );
      payload = JSON.parse(options.body);
      return new Response(
        JSON.stringify({
          lodash: [item(1), item(1)],
          nested: [item(2, '<2.0.0')],
          patched: [item(3)],
        }),
      );
    },
  });
  assert.deepEqual(payload.lodash, ['4.17.20']);
  assert.equal(JSON.stringify(payload).includes('template(page)'), false);
  assert.equal(report.engines.dependencies.status, 'completed');
  assert.equal(report.engines.dependencies.packagesScanned, 4);
  assert.equal(report.findings.length, 2);
  const lodash = report.findings.find((item) => item.packageName === 'lodash');
  assert.equal(lodash.dependencyType, 'direct');
  assert.equal(lodash.paths.length, 2);
  assert.deepEqual(
    lodash.usage.evidence.map((item) => item.type),
    ['import', 'call'],
  );
  const nested = report.findings.find((item) => item.packageName === 'nested');
  assert.equal(nested.dependencyType, 'transitive');
  assert.equal(nested.usage.status, 'unknown');
  assert.equal(getExitCode(report), 1);
  assert.equal(getExitCode(report, 'critical'), 0);
});

test('SCA errors never become a clean report and AST findings survive', async () => {
  for (const fetch of [
    async () => {
      throw new Error('network unavailable');
    },
    async () => new Response('{}', { status: 503 }),
    transport({ lodash: [{ broken: true }] }),
    transport([]),
  ]) {
    const report = await scanSources(
      [{ file: 'input.js', source: 'eval(value)' }],
      { lockfile, fetch },
    );
    assert.equal(report.findings[0].ruleId, 'JS001');
    assert.equal(report.engines.code.status, 'completed');
    assert.equal(report.engines.dependencies.status, 'failed');
    assert.equal(report.diagnostics[0].code, 'SCA_ERROR');
    assert.equal(getExitCode(report), 2);
  }
});

test('unsupported lockfiles fail explicitly; offline and missing lockfiles never call registry', async () => {
  const invalid = await scanSources(source, {
    lockfile: { lockfileVersion: 1 },
    fetch: transport({}),
  });
  assert.equal(invalid.diagnostics[0].code, 'LOCKFILE_ERROR');
  assert.equal(getExitCode(invalid), 2);
  for (const options of [{}, { lockfile, dependencies: false }]) {
    const report = await scanSources(source, {
      ...options,
      fetch: async () => {
        throw new Error('must not fetch');
      },
    });
    assert.equal(report.engines.dependencies.status, 'not-run');
    assert.equal(report.diagnostics.length, 0);
  }
});

test('linked packages make SCA partial rather than silently claiming complete coverage', async () => {
  const report = await scanSources(source, {
    lockfile: {
      ...lockfile,
      packages: {
        ...lockfile.packages,
        'node_modules/local': { link: true, resolved: '../local' },
      },
    },
    fetch: transport({}),
  });
  assert.equal(report.engines.dependencies.status, 'partial');
  assert.equal(getExitCode(report), 2);
});

test('inventory retains clean versions, installation paths and skipped local links', async () => {
  const report = await scanSources(source, {
    lockfile: {
      ...lockfile,
      packages: {
        ...lockfile.packages,
        '../local': { name: 'local-package', version: '0.2.0' },
        'node_modules/local': { link: true, resolved: '../local' },
      },
    },
    fetch: transport({}),
  });
  const engine = report.engines.dependencies;
  assert.equal(report.findings.length, 0);
  assert.equal(engine.packagesScanned, 4);
  assert.equal(engine.inventory.packages.length, 4);
  assert.deepEqual(engine.inventory.skipped, ['node_modules/local']);
  assert.deepEqual(engine.inventory.links, [
    { path: 'node_modules/local', target: '../local', name: 'local-package' },
  ]);
  assert.equal(
    engine.inventory.packages.find((pkg) => pkg.name === 'lodash').paths.length,
    2,
  );
  assert.ok(engine.inventory.packages.some((pkg) => pkg.name === 'patched'));
});

test('failed registry queries preserve the read inventory without claiming it was checked', async () => {
  const report = await scanSources(source, {
    lockfile,
    fetch: async () => {
      throw Error('offline');
    },
  });
  assert.equal(report.engines.dependencies.status, 'failed');
  assert.equal(report.engines.dependencies.packagesScanned, 0);
  assert.equal(report.engines.dependencies.inventory.packages.length, 4);
});
