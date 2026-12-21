// Public package manifests only; never install dependencies or execute target code.
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { resolve, join } from 'node:path';
import { createHash } from 'node:crypto';
import { runTool } from '../apps/web/lib/tool-process.ts';
import { analyzerRuntime } from '../apps/web/lib/analyzer-runtime.ts';
import { scanSources } from '../dist/index.js';
const manifest = JSON.parse(
  await readFile('benchmarks/secbench-code/manifest.json', 'utf8'),
);
const output = resolve('reports/source-vs-dependencies');
await mkdir(output, { recursive: true });
const get = async (c) => {
  const response = await fetch(
    'https://registry.npmjs.org/' +
      encodeURIComponent(c.package) +
      '/' +
      c.version,
    { signal: AbortSignal.timeout(30000) },
  );
  if (!response.ok) throw Error('Registry HTTP ' + response.status);
  return response.json();
};
const passports = [];
for (let offset = 0; offset < manifest.cases.length; offset += 4) {
  const batch = manifest.cases.slice(offset, offset + 4);
  const results = await Promise.allSettled(batch.map(get));
  for (let n = 0; n < results.length; n++) {
    if (results[n].status !== 'fulfilled') throw results[n].reason;
    const c = batch[n],
      m = results[n].value;
    passports.push({
      ...c,
      repository:
        typeof m.repository === 'string' ? m.repository : m.repository?.url,
      gitHead: m.gitHead ?? null,
      productionDependencies: m.dependencies ?? {},
      npmIntegrity: m.dist.integrity,
    });
    if (c.package === 'hot-formula-parser')
      await writeFile(
        join(output, c.variant + '-registry.json'),
        JSON.stringify(m, null, 2),
      );
  }
}
await writeFile(
  join(output, 'repository-passports.json'),
  JSON.stringify(passports, null, 2),
);
const runtime = analyzerRuntime();
const rows = [];
for (const c of passports.filter((c) => c.package === 'hot-formula-parser')) {
  const directory = join(output, c.variant);
  await mkdir(directory, { recursive: true });
  await writeFile(
    join(directory, 'package.json'),
    JSON.stringify(
      {
        name: c.package,
        version: c.version,
        private: true,
        dependencies: c.productionDependencies,
      },
      null,
      2,
    ),
  );
  const locked = await runTool(
    process.execPath,
    [
      runtime.npm,
      'install',
      '--package-lock-only',
      '--ignore-scripts',
      '--omit=dev',
      '--audit=false',
      '--fund=false',
    ],
    { cwd: directory, timeoutMs: 120000 },
  );
  await writeFile(
    join(directory, 'lock-run.json'),
    JSON.stringify(locked, null, 2),
  );
  if (locked.code !== 0)
    throw Error(
      'Could not resolve public dependency lock: ' + locked.stderr.slice(-250),
    );
  const audited = await runTool(
    process.execPath,
    [
      runtime.npm,
      'audit',
      '--json',
      '--ignore-scripts',
      '--omit=dev',
      '--package-lock-only',
    ],
    { cwd: directory, timeoutMs: 120000 },
  );
  await writeFile(
    join(directory, 'audit-run.json'),
    JSON.stringify(audited, null, 2),
  );
  if (![0, 1].includes(audited.code)) throw Error('npm audit did not complete');
  const audit = JSON.parse(audited.stdout);
  await writeFile(
    join(directory, 'audit.json'),
    JSON.stringify(audit, null, 2),
  );
  const sources = [];
  for (const f of c.files)
    sources.push({
      file: f.path,
      source: await readFile(
        join(manifest.source, c.directory, f.path),
        'utf8',
      ),
    });
  const code = await scanSources(sources, {
    dependencies: false,
    eslintSecurity: true,
  });
  await writeFile(
    join(directory, 'noderg-source.json'),
    JSON.stringify(code, null, 2),
  );
  const lock = JSON.parse(
    await readFile(join(directory, 'package-lock.json'), 'utf8'),
  );
  const target = code.findings.filter(
    (f) =>
      f.file === 'lib/grammar-parser/grammar-parser.js' &&
      f.line >= 255 &&
      f.line <= (c.variant === 'vulnerable' ? 265 : 259) &&
      f.cwe === 'CWE-95',
  );
  const dependencyTree = Object.entries(lock.packages)
    .filter(([p]) => p)
    .map(([p, v]) => ({ path: p, version: v.version, integrity: v.integrity }));
  rows.push({
    package: c.package,
    version: c.version,
    variant: c.variant,
    repository: c.repository,
    gitHead: c.gitHead,
    expectedTarget: c.variant === 'vulnerable',
    sourceFiles: c.files.length,
    productionDependencies: c.productionDependencies,
    dependencyTree,
    dependencyTreeSha256: createHash('sha256')
      .update(JSON.stringify(dependencyTree))
      .digest('hex'),
    npmAuditVulnerabilities: audit.metadata.vulnerabilities,
    npmAuditTargetDetected: JSON.stringify(
      audit.vulnerabilities ?? {},
    ).includes('CVE-2020-6836'),
    nodeRGSourceTargetDetected: target.length > 0,
    targetFindings: target,
  });
}
const result = {
  measuredAt: new Date().toISOString(),
  scope:
    'Own package root source versus its production dependencies. Root CVE is not a dependency advisory. Fresh lock resolution, not the historical release lock; no package is installed or executed.',
  sameProductionDependencies:
    JSON.stringify(rows[0].productionDependencies) ===
    JSON.stringify(rows[1].productionDependencies),
  sameDependencyTree:
    rows[0].dependencyTreeSha256 === rows[1].dependencyTreeSha256,
  rows,
};
await writeFile(join(output, 'results.json'), JSON.stringify(result, null, 2));
console.log(JSON.stringify(result, null, 2));
