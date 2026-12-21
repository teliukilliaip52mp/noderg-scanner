// Public package metadata and source only. Never installs or executes target packages.
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { gunzipSync } from 'node:zlib';
import { scanSources, analyzeDependencies } from '../dist/index.js';
import { auditNpmLock } from '../apps/web/lib/npm-audit.ts';
import { analyzerRuntime } from '../apps/web/lib/analyzer-runtime.ts';

const selected = JSON.parse(
  await readFile('benchmarks/secbench-pilot/manifest.json', 'utf8'),
);
const directory = 'reports/secbench-pilot';
await mkdir(directory, { recursive: true });
const raw = directory + '/raw';
await mkdir(raw, { recursive: true });
const get = async (url, body) => {
  const response = await fetch(url, {
    signal: AbortSignal.timeout(25000),
    ...(body
      ? {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(body),
        }
      : {}),
  });
  if (!response.ok) throw Error('HTTP ' + response.status + ' ' + url);
  return response.json();
};
function sourceFiles(bytes) {
  const tar = gunzipSync(bytes, { maxOutputLength: 100 * 1024 * 1024 });
  const files = [];
  for (let offset = 0; offset + 512 <= tar.length;) {
    const name = tar
      .subarray(offset, offset + 100)
      .toString()
      .split('\0')[0]
      .replace(/^package\//, '');
    const size =
      parseInt(
        tar
          .subarray(offset + 124, offset + 136)
          .toString()
          .replace(/\0/g, '')
          .trim(),
        8,
      ) || 0;
    const type = tar[offset + 156];
    if (
      (type === 0 || type === 48) &&
      size <= 2 * 1024 * 1024 &&
      /\.[cm]?[jt]s$/.test(name) &&
      !/(?:^|\/)(?:test|tests|node_modules|examples)\//.test(name) &&
      !/\.min\.js$|\.d\.ts$/.test(name) &&
      !name.includes('..')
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
const results = [];
for (const item of selected.cases) {
  for (const [variant, version] of [
    ['vulnerable', item.vulnerableVersion],
    ['fixed', item.metadata.fixedVersion],
  ]) {
    const stem = item.package.replace(/[^a-z0-9.-]/gi, '_') + '-' + version;
    try {
      const metadata = await get(
        'https://registry.npmjs.org/' +
          encodeURIComponent(item.package) +
          '/' +
          version,
      );
      const tarResponse = await fetch(metadata.dist.tarball, {
        signal: AbortSignal.timeout(25000),
      });
      if (!tarResponse.ok) throw Error('Tarball HTTP ' + tarResponse.status);
      const bytes = Buffer.from(await tarResponse.arrayBuffer());
      const sources = sourceFiles(bytes);
      const lock = {
        name: 'noderg-secbench-pilot',
        version: '1.0.0',
        lockfileVersion: 3,
        packages: {
          '': {
            name: 'noderg-secbench-pilot',
            version: '1.0.0',
            dependencies: { [item.package]: version },
          },
          ['node_modules/' + item.package]: {
            version,
            resolved: metadata.dist.tarball,
            integrity: metadata.dist.integrity,
          },
        },
      };
      const bulk = await get(
        'https://registry.npmjs.org/-/npm/v1/security/advisories/bulk',
        { [item.package]: [version] },
      );
      const osv = await get('https://api.osv.dev/v1/query', {
        package: { name: item.package, ecosystem: 'npm' },
        version,
      });
      const start = performance.now();
      const sca = await analyzeDependencies(lock, [], { advisories: bulk });
      const scaMs = performance.now() - start;
      const code = await scanSources(sources, {
        dependencies: false,
        eslintSecurity: true,
      });
      let npmAudit, npmError;
      const auditStart = performance.now();
      try {
        npmAudit = await auditNpmLock(
          JSON.stringify(lock),
          analyzerRuntime().npm,
        );
      } catch (error) {
        npmError = error.message;
      }
      const auditMs = performance.now() - auditStart;
      const ids = new Set([
        item.metadata.id,
        ...(JSON.stringify(item.metadata.links).match(/GHSA-[a-z0-9-]+/gi) ??
          []),
      ]);
      for (const vulnerability of osv.vulns ?? []) {
        if (
          [vulnerability.id, ...(vulnerability.aliases ?? [])].some((id) =>
            ids.has(id),
          )
        )
          for (const id of [vulnerability.id, ...(vulnerability.aliases ?? [])])
            ids.add(id);
      }
      const matches = (value) =>
        [...ids].some((id) =>
          [
            String(value.advisoryId ?? value.id ?? ''),
            value.url,
            ...(value.aliases ?? []),
          ].some((field) => field === id || field?.endsWith('/' + id)),
        );
      const findingTargets = sca.findings.filter(matches);
      const auditTargets = (npmAudit?.advisories[item.package] ?? []).filter(
        matches,
      );
      const osvTargets = (osv.vulns ?? []).filter(matches);
      const sink = item.metadata.sinkLocation.replace(/:\d+:\d+$/, '');
      const sinkFiles = sources.filter(
        (s) => s.file === sink || s.file.endsWith('/' + sink),
      );
      const row = {
        package: item.package,
        version,
        variant,
        family: item.family,
        id: item.metadata.id,
        expectedTarget: variant === 'vulnerable',
        identifiers: [...ids],
        nodeRG: findingTargets.length > 0,
        npmAudit: npmError ? null : auditTargets.length > 0,
        osv: osvTargets.length > 0,
        npmError,
        scaMs,
        auditMs,
        sourceFiles: sources.length,
        sinkLocation: item.metadata.sinkLocation,
        sinkFiles: sinkFiles.map((s) => s.file),
        tarSha256: createHash('sha256').update(bytes).digest('hex'),
        astFindings: code.findings.filter((f) => (f.engine ?? 'ast') === 'ast'),
        eslintFindings: code.findings.filter(
          (f) => f.engine === 'eslint-security',
        ),
        codeDiagnostics: code.diagnostics,
      };
      await writeFile(
        raw + '/' + stem + '.json',
        JSON.stringify(
          {
            lock,
            metadata: item.metadata,
            bulk,
            osv,
            sca,
            npmAudit,
            sources: sinkFiles,
            code,
          },
          null,
          2,
        ),
      );
      results.push(row);
      console.log(
        JSON.stringify({
          package: item.package,
          version,
          variant,
          nodeRG: row.nodeRG,
          npmAudit: row.npmAudit,
          osv: row.osv,
          files: sources.length,
        }),
      );
    } catch (error) {
      results.push({
        package: item.package,
        version,
        variant,
        error: error.message,
      });
      console.log('FAILED ' + stem + ': ' + error.message);
    }
    await writeFile(
      directory + '/results.json',
      JSON.stringify(
        { measuredAt: new Date().toISOString(), ...selected, results },
        null,
        2,
      ),
    );
  }
}
const metrics = {};
for (const name of ['nodeRG', 'npmAudit', 'osv']) {
  const valid = results.filter((r) => !r.error && r[name] !== null);
  const TP = valid.filter((r) => r.expectedTarget && r[name]).length;
  const FP = valid.filter((r) => !r.expectedTarget && r[name]).length;
  const FN = valid.filter((r) => r.expectedTarget && !r[name]).length;
  const TN = valid.filter((r) => !r.expectedTarget && !r[name]).length;
  metrics[name] = {
    observations: valid.length,
    TP,
    FP,
    FN,
    TN,
    precision: TP + FP ? TP / (TP + FP) : null,
    recall: TP + FN ? TP / (TP + FN) : null,
    f1: 2 * TP + FP + FN ? (2 * TP) / (2 * TP + FP + FN) : null,
  };
}
await writeFile(
  directory + '/metrics.json',
  JSON.stringify(
    {
      scope:
        'Target-advisory classification per exact package version. Other advisories and unannotated source alerts are not false positives. A pilot, not a general accuracy claim. Independent package managers share advisory sources.',
      metrics,
    },
    null,
    2,
  ),
);
console.log(JSON.stringify(metrics, null, 2));
