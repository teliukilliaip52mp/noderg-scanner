import assert from 'node:assert/strict';
import { test } from 'node:test';
import { reconcileDependencyLinks } from '../lib/dependency-coverage.ts';

const record = (file, target, name = 'local') => ({
  file,
  status: target ? 'partial' : 'completed',
  packagesScanned: 0,
  inventory: {
    packages: [],
    skipped: target ? ['node_modules/local'] : [],
    links: target ? [{ path: 'node_modules/local', target, name }] : [],
  },
});

test('local link chains resolve independently of archive order without double-counting registry versions', () => {
  const root = record('package-lock.json');
  const middle = record('packages/middle/package-lock.json', '../..', 'root');
  const child = record(
    'apps/web/package-lock.json',
    '../../packages/middle',
    'middle',
  );
  const engine = { packagesScanned: 0, lockfiles: [child, middle, root] };
  reconcileDependencyLinks(
    engine,
    new Map([
      ['package.json', '{"name":"root"}'],
      ['packages/middle/package.json', '{"name":"middle"}'],
    ]),
  );
  assert.equal(engine.packagesScanned, 0);
  assert.ok(engine.lockfiles.every((lock) => lock.status === 'completed'));
  assert.equal(child.inventory.links[0].coveredBy, middle.file);
  assert.equal(middle.inventory.links[0].coveredBy, root.file);
});

test('outside paths, mismatched packages, malformed manifests, partial/failed targets and cycles remain visible gaps', () => {
  for (const target of [
    '../../../outside',
    '/absolute',
    'C:/host',
    '..\\..',
    'https://example.com/pkg',
    '\0bad',
  ]) {
    const child = record('apps/web/package-lock.json', target);
    reconcileDependencyLinks(
      { lockfiles: [child, record('package-lock.json')] },
      new Map([['package.json', '{"name":"local"}']]),
    );
    assert.equal(child.status, 'partial', target);
    assert.equal(child.inventory.skipped.length, 1);
  }
  for (const source of ['{"name":"wrong"}', 'null', 'broken', '{}']) {
    const child = record('apps/web/package-lock.json', '../..');
    reconcileDependencyLinks(
      { lockfiles: [child, record('package-lock.json')] },
      new Map([['package.json', source]]),
    );
    assert.equal(child.status, 'partial', source);
  }
  for (const status of ['partial', 'failed', 'not-run']) {
    const child = record('apps/web/package-lock.json', '../..');
    const root = { ...record('package-lock.json'), status };
    reconcileDependencyLinks(
      { lockfiles: [child, root] },
      new Map([['package.json', '{"name":"local"}']]),
    );
    assert.equal(child.status, 'partial', status);
  }
  const a = record('a/package-lock.json', '../b');
  const b = record('b/package-lock.json', '../a');
  reconcileDependencyLinks(
    { lockfiles: [a, b] },
    new Map([
      ['a/package.json', '{"name":"local"}'],
      ['b/package.json', '{"name":"local"}'],
    ]),
  );
  assert.equal(a.status, 'partial');
  assert.equal(b.status, 'partial');
});
