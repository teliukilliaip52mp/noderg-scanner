import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { scanPath } from '../dist/index.js';

const cli = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
const fixture = (name) =>
  fileURLToPath(new URL(`../examples/${name}`, import.meta.url));
const run = (...args) =>
  spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8' });

test('CLI emits valid JSON and exits 1 for a finding', () => {
  const result = run('scan', fixture('unsafe.js'), '--format', 'json');
  assert.equal(result.status, 1, result.stderr);
  const report = JSON.parse(result.stdout);
  assert.equal(report.findings.length, 1);
  assert.equal(report.engines.dependencies.status, 'not-run');
  assert.equal(report.engines.code.status, 'completed');
});

test('CLI exits 0 for a successfully scanned fixture without findings', () => {
  const result = run('scan', fixture('safe.js'), '--format', 'json');
  assert.equal(result.status, 0, result.stderr);
  assert.equal(JSON.parse(result.stdout).findings.length, 0);
});

test('CLI reports missing files as a failed scan with exit 2', () => {
  const result = run('scan', fixture('does-not-exist.js'), '--format', 'json');
  assert.equal(result.status, 2);
  const report = JSON.parse(result.stdout);
  assert.equal(report.engines.code.status, 'failed');
  assert.equal(report.diagnostics[0].code, 'READ_ERROR');
});

test('CLI rejects invalid formats and extra arguments', () => {
  assert.equal(run('scan', fixture('safe.js'), '--format', 'yaml').status, 2);
  assert.equal(run('scan', fixture('safe.js'), 'extra').status, 2);
});

test('directory scan skips generated code and reports parse errors as partial', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'node-vuln-test-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(join(root, 'node_modules'));
  await mkdir(join(root, 'dist'));
  await writeFile(join(root, 'node_modules', 'ignored.js'), 'eval(input);');
  await writeFile(join(root, 'dist', 'ignored.js'), 'eval(input);');
  await writeFile(join(root, 'ignored.d.ts'), 'declare const eval: unknown;');
  await writeFile(join(root, 'safe.ts'), 'const value: string = "ok";');
  await writeFile(join(root, 'broken.js'), 'function {');
  await writeFile(join(root, 'unsafe.js'), 'eval(input);');
  const report = await scanPath(root);
  assert.equal(report.engines.code.filesScanned, 2);
  assert.equal(report.engines.code.status, 'partial');
  assert.equal(report.findings.length, 1);
  assert.equal(report.diagnostics.length, 1);
  assert.equal(report.diagnostics[0].code, 'PARSE_ERROR');
  const result = run('scan', root, '--format', 'json');
  assert.equal(result.status, 2);
});

test('an empty directory is an incomplete scan, not a clean bill of health', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'node-vuln-empty-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const result = run('scan', root, '--format', 'json');
  assert.equal(result.status, 2);
  const report = JSON.parse(result.stdout);
  assert.equal(report.diagnostics[0].code, 'NO_SOURCE_FILES');
});

test('CLI selects rules, sets CI threshold and saves the full JSON report', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'node-vuln-output-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const source = join(root, 'input.js');
  const output = join(root, 'report.json');
  await writeFile(source, 'eval(input); new Function(body);');
  const result = run(
    'scan',
    source,
    '--offline',
    '--rules',
    'JS002',
    '--fail-on',
    'high',
    '--format',
    'json',
    '--output',
    output,
  );
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, '');
  const report = JSON.parse(await readFile(output, 'utf8'));
  assert.deepEqual(
    report.findings.map((item) => item.ruleId),
    ['JS002'],
  );
  assert.equal(report.summary.total, 1);
  assert.equal(run('scan', source, '--rules', 'INVALID').status, 2);
  assert.equal(run('scan', source, '--fail-on', 'INVALID').status, 2);
});

test('explicit directory exclusions and malformed locks remain visible', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'node-vuln-lock-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(join(root, 'fixtures'));
  await writeFile(join(root, 'fixtures', 'risky.js'), 'eval(input)');
  await writeFile(join(root, 'server.js'), 'const value = 1;');
  await writeFile(join(root, 'package-lock.json'), '{');
  const offline = await scanPath(root, {
    dependencies: false,
    exclude: ['fixtures'],
  });
  assert.equal(offline.findings.length, 0);
  assert.equal(offline.engines.dependencies.status, 'not-run');
  const result = run('scan', root, '--format', 'json', '--exclude', 'fixtures');
  assert.equal(result.status, 2);
  const report = JSON.parse(result.stdout);
  assert.equal(report.engines.code.status, 'completed');
  assert.equal(report.engines.dependencies.status, 'failed');
  assert.equal(report.diagnostics[0].code, 'LOCKFILE_ERROR');
});
