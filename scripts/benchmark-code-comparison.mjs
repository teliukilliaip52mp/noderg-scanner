// Scan public, pinned SecBench.js package versions. Never install or execute targets.
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { resolve, join } from 'node:path';
import { createHash } from 'node:crypto';
import { gunzipSync } from 'node:zlib';
import { scanSources } from '../dist/index.js';
import { analyzeEslintSecurity } from '../dist/eslint-security.js';
import { runTool } from '../apps/web/lib/tool-process.ts';
import { analyzerRuntime } from '../apps/web/lib/analyzer-runtime.ts';

const option = (name, fallback) => process.argv.find((arg) => arg.startsWith(name + '='))?.slice(name.length + 1) ?? fallback;
const root = resolve(option('--root', 'benchmarks/secbench-code'));
const output = resolve(option('--output', 'reports/code-comparison'));
const toolTimeoutMs = Number(option('--tool-timeout-ms', '600000'));
const codeqlRam = Number(option('--codeql-ram', '3072'));
const codeqlThreads = Number(option('--codeql-threads', '2'));
const semgrepJobs = Number(option('--semgrep-jobs', '2'));
if (!Number.isInteger(codeqlRam) || codeqlRam < 1024 || codeqlRam > 16384 || !Number.isInteger(codeqlThreads) || codeqlThreads < 1 || codeqlThreads > 8)
  throw Error('Invalid CodeQL resource limits');
if (!Number.isFinite(toolTimeoutMs) || toolTimeoutMs < 1000 || toolTimeoutMs > 3600000)
  throw Error('Tool timeout must be between 1000 and 3600000 milliseconds');
let source = join(root, 'source');
await mkdir(source, { recursive: true });
await mkdir(join(output, 'raw'), { recursive: true });
const sha = (value) => createHash('sha256').update(value).digest('hex');
async function get(url, binary = false) {
  const response = await fetch(url, { signal: AbortSignal.timeout(60000) });
  if (!response.ok) throw Error('HTTP ' + response.status + ': ' + url);
  return binary ? Buffer.from(await response.arrayBuffer()) : response.json();
}
function unpack(bytes, accept) {
  const tar = gunzipSync(bytes, { maxOutputLength: 400 * 1024 * 1024 });
  const files = [];
  for (let offset = 0; offset + 512 <= tar.length;) {
    const str = (start, length) =>
      tar
        .subarray(offset + start, offset + start + length)
        .toString()
        .split('\0')[0];
    const name = [str(345, 155), str(0, 100)]
      .filter(Boolean)
      .join('/')
      .replace(/^[^/]+\//, '');
    const size = parseInt(str(124, 12).trim(), 8) || 0;
    const type = tar[offset + 156];
    if (
      (type === 0 || type === 48) &&
      size <= 2 * 1024 * 1024 &&
      !name.split('/').includes('..') &&
      accept(name)
    )
      files.push({
        file: name,
        source: tar
          .subarray(offset + 512, offset + 512 + size)
          .toString('utf8'),
      });
    offset += 512 + Math.ceil(size / 512) * 512;
  }
  return files;
}
let manifest;
try {
  manifest = JSON.parse(await readFile(join(root, 'manifest.json'), 'utf8'));
} catch {
  const pilot = JSON.parse(
    await readFile('benchmarks/secbench-pilot/manifest.json', 'utf8'),
  );
  const cases = [];
  for (const item of pilot.cases) {
    for (const [variant, version] of [
      ['vulnerable', item.vulnerableVersion],
      ['fixed', item.metadata.fixedVersion],
    ]) {
      const metadata = await get(
        'https://registry.npmjs.org/' +
          encodeURIComponent(item.package) +
          '/' +
          version,
      );
      const bytes = await get(metadata.dist.tarball, true);
      const files = unpack(
        bytes,
        (name) =>
          /\.[cm]?[jt]s$/.test(name) &&
          !/(?:^|\/)(?:test|tests|node_modules|examples)\//.test(name) &&
          !/\.min\.js$|\.d\.ts$/.test(name),
      );
      const directory =
        item.package.replace(/[^a-z0-9.-]/gi, '_') + '/' + variant;
      for (const file of files) {
        const path = join(source, directory, file.file);
        await mkdir(resolve(path, '..'), { recursive: true });
        await writeFile(path, file.source);
      }
      cases.push({
        id: item.metadata.id,
        family: item.family,
        package: item.package,
        variant,
        version,
        directory,
        sink: item.metadata.sinkLocation,
        metadataPath: item.metadataPath,
        fixCommit: item.metadata.fixCommit,
        tarball: metadata.dist.tarball,
        tarSha256: sha(bytes),
        files: files.map((f) => ({ path: f.file, sha256: sha(f.source) })),
      });
      console.log(
        'Prepared ' + directory + ': ' + files.length + ' source files',
      );
    }
  }
  const upstream = await get(
    'https://api.github.com/repos/semgrep/semgrep-rules/commits/develop',
  );
  const archive = await get(
    'https://codeload.github.com/semgrep/semgrep-rules/tar.gz/' + upstream.sha,
    true,
  );
  const rules = unpack(archive, (name) =>
    /^(javascript|typescript)\/.*security\/.*\.ya?ml$/.test(name),
  );
  const config = join(root, 'semgrep-community');
  for (const file of rules) {
    const path = join(config, file.file);
    await mkdir(resolve(path, '..'), { recursive: true });
    await writeFile(path, file.source);
  }
  manifest = {
    preparedAt: new Date().toISOString(),
    secbenchCommit: pilot.benchmarkCommit,
    selection: pilot.selection,
    scope:
      'Same nine CVEs and vulnerable/fixed npm versions as the prior dependency pilot; source analysis evaluated separately. Not a random or held-out sample.',
    source,
    semgrepRules: {
      repository: 'semgrep/semgrep-rules',
      commit: upstream.sha,
      archiveSha256: sha(archive),
      files: rules.length,
      config,
    },
    cases,
  };
  await writeFile(
    join(root, 'manifest.json'),
    JSON.stringify(manifest, null, 2),
  );
}
source = resolve(manifest.source);
if (process.argv.includes('--prepare-only')) process.exit(0);
const runtime = analyzerRuntime();
const selected = process.argv
  .find((arg) => arg.startsWith('--only='))
  ?.slice(7);
const want = (name) => !selected || selected.split(',').includes(name);
async function recorded(name, executable, args, timeoutMs = toolTimeoutMs, env = {}) {
  const started = performance.now();
  let result;
  try {
    result = await runTool(executable, args, {
      cwd: resolve('.'),
      timeoutMs,
      env,
    });
  } catch (error) {
    result = { code: -1, stdout: '', stderr: error.message };
  }
  await writeFile(join(output, 'raw', name + '.stdout'), result.stdout);
  await writeFile(join(output, 'raw', name + '.stderr'), result.stderr);
  const row = {
    name,
    executable,
    args,
    measuredAt: new Date().toISOString(),
    durationMs: Math.round(performance.now() - started),
    exitCode: result.code,
  };
  await writeFile(
    join(output, name + '-run.json'),
    JSON.stringify(row, null, 2),
  );
  console.log(JSON.stringify(row));
  return result;
}
const jobs = [];
if (want('eslint'))
  jobs.push(
    (async () => {
      const result = {
        findings: [],
        diagnostics: [],
        filesScanned: 0,
        durationMs: 0,
      };
      const start = performance.now();
      for (const item of manifest.cases)
        for (const file of item.files) {
          const name = item.directory + '/' + file.path;
          const scan = analyzeEslintSecurity(
            await readFile(join(source, name), 'utf8'),
            name,
          );
          result.findings.push(...scan.findings);
          result.diagnostics.push(...scan.diagnostics);
          if (!scan.diagnostics.length) result.filesScanned++;
        }
      result.durationMs = Math.round(performance.now() - start);
      await writeFile(
        join(output, 'raw', 'eslint-standalone.json'),
        JSON.stringify(result, null, 2),
      );
      console.log(
        'Standalone ESLint: ' +
          result.findings.length +
          ' findings, ' +
          result.diagnostics.length +
          ' diagnostics',
      );
    })(),
  );
if (want('noderg'))
  jobs.push(
    (async () => {
      const inputs = [];
      for (const item of manifest.cases)
        for (const file of item.files) {
          const path = item.directory + '/' + file.path;
          inputs.push({
            file: path,
            source: await readFile(join(source, path), 'utf8'),
          });
        }
      const report = await scanSources(inputs, {
        dependencies: false,
        eslintSecurity: true,
      });
      await writeFile(
        join(output, 'raw', 'noderg-core.json'),
        JSON.stringify(report, null, 2),
      );
      console.log(
        'NodeRG core: ' +
          report.findings.length +
          ' findings, ' +
          report.diagnostics.length +
          ' diagnostics',
      );
    })(),
  );
for (const [name, config] of [
  ['semgrep-community', manifest.semgrepRules.config],
  ['semgrep-noderg', resolve('apps/web/analyzers/semgrep.yml')],
]) {
  if (want(name))
    jobs.push(
      recorded(name, runtime.semgrep, [
        'scan',
        '--config',
        config,
        '--json',
        '--quiet',
        '--metrics=off',
        '--disable-version-check',
        '--disable-nosem',
        '--no-git-ignore',
        '--jobs=' + semgrepJobs,
        ...(process.argv.includes('--all-manifest-files') ? ['--x-ignore-semgrepignore-files', '--max-target-bytes=2097152'] : []),
        '--timeout=20',
        '--max-memory=1024',
        source,
      ]),
    );
}
if (want('codeql'))
  jobs.push(
    (async () => {
      const database = join(root, 'codeql-db');
      if (
        !database.startsWith(root + String.fromCharCode(92)) &&
        !database.startsWith(root + '/')
      )
        throw Error('Database must remain inside the benchmark directory');
      let created;
      if (process.argv.includes('--reuse-codeql-db')) {
        const receipt = JSON.parse(await readFile(join(output, 'codeql-create-run.json'), 'utf8'));
        if (receipt.exitCode !== 0 || !receipt.args.includes('--source-root=' + source) || !receipt.args.includes(database))
          throw Error('Refusing to reuse a database without a matching successful creation receipt');
        created = { code: 0 };
      } else created = await recorded('codeql-create', runtime.codeql, [
        'database',
        'create',
        database,
        '--overwrite',
        '--language=javascript-typescript',
        '--source-root=' + source,
        '--build-mode=none',
        '--no-run-unnecessary-builds',
        '--threads=' + codeqlThreads,
        '--ram=' + codeqlRam,
      ]);
      if (created.code === 0)
        await recorded('codeql', runtime.codeql, [
          'database',
          'analyze',
          database,
          'javascript-security-extended.qls',
          '--format=sarifv2.1.0',
          '--output=' + join(output, 'raw', 'codeql.sarif'),
          '--threads=' + codeqlThreads,
          '--ram=' + codeqlRam,
        ]);
    })(),
  );
if (want('snyk'))
  jobs.push(
    recorded(
      'snyk',
      process.execPath,
      [
        runtime.snyk,
        'code',
        'test',
        source,
        '--sarif-file-output=' + join(output, 'raw', 'snyk.sarif'),
      ],
      toolTimeoutMs,
      process.env.SNYK_TOKEN ? { SNYK_TOKEN: process.env.SNYK_TOKEN } : {},
    ),
  );
for (const result of await Promise.allSettled(jobs))
  if (result.status === 'rejected') console.error(result.reason);
