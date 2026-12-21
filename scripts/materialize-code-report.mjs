// Replay real NodeRG normalizers and aggregation against the recorded CLI outputs.
import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import {
  semgrepResults,
  sarifResults,
} from '../apps/web/lib/external-results.ts';
import { aggregateFindings } from '../dist/aggregate.js';
const read = async (p) => JSON.parse(await readFile(p, 'utf8'));
const option = (name, fallback) => process.argv.find((arg) => arg.startsWith(name + '='))?.slice(name.length + 1) ?? fallback;
const manifest = await read(join(option('--root', 'benchmarks/secbench-code'), 'manifest.json'));
const files = new Map();
for (const c of manifest.cases)
  for (const f of c.files) {
    const name = c.directory + '/' + f.path;
    files.set(name, await readFile(join(manifest.source, name), 'utf8'));
  }
const base = join(option('--output', 'reports/code-comparison'), 'raw') + '/';
const core = await read(base + 'noderg-core.json');
const semgrep = semgrepResults(
  await read(base + 'semgrep-noderg.stdout'),
  manifest.source,
  files,
);
const codeql = sarifResults(
  await read(base + 'codeql.sarif'),
  manifest.source,
  files,
  'codeql',
);
const snyk = sarifResults(
  await read(base + 'snyk.sarif'),
  manifest.source,
  files,
  'snyk-code',
);
for (const [name, extra] of [
  ['local', [...semgrep, ...codeql]],
  ['integrated', [...semgrep, ...codeql, ...snyk]],
]) {
  const report = structuredClone(core);
  const merged = aggregateFindings([...report.findings, ...extra]);
  report.findings = merged.findings;
  report.aggregation = merged.aggregation;
  report.summary.total = report.findings.length;
  report.summary.code = report.findings.length;
  report.summary.bySeverity = { low: 0, medium: 0, high: 0, critical: 0 };
  for (const finding of report.findings)
    report.summary.bySeverity[finding.severity]++;
  report.engines.external = Object.fromEntries(
    [
      ['semgrep', semgrep],
      ['codeql', codeql],
      ...(name === 'integrated' ? [['snykCode', snyk]] : []),
    ].map(([engine, findings]) => [
      engine,
      { status: 'completed', provider: engine, findings: findings.length },
    ]),
  );
  await writeFile(
    base + 'noderg-' + name + '.json',
    JSON.stringify(report, null, 2),
  );
  console.log(name + ': ' + JSON.stringify(merged.aggregation));
}
