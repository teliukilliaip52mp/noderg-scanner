// Reproducible code-only smoke benchmark. Target projects are never installed or run.
import { mkdir, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { scanSources } from 'node-vulnerability-analyzer-prototype/sources';
import { downloadArchive, readArchive } from '../lib/archive.ts';
const targets = [
  ['OWASP/NodeGoat', 'c5cb68a7084e4ae7dcc60e6a98768720a81841e8'],
  ['appsecco/dvna', '9ba473add536f66ac9007966acb2a775dd31277a'],
] as const;
const results = [];
for (const [repository, commit] of targets) {
  const archive = await readArchive(await downloadArchive(repository, commit));
  const sources = [...archive.files]
    .filter(([file]) => /\.(?:[cm]?[jt]s|[jt]sx)$/i.test(file))
    .map(([file, source]) => ({ file, source }));
  const report = await scanSources(sources, {
    dependencies: false,
    target: repository + '@' + commit,
  });
  results.push({
    repository,
    commit,
    summary: report.summary,
    engines: report.engines,
    findings: report.findings,
    diagnostics: report.diagnostics,
  });
  console.log(
    repository +
      ': ' +
      report.summary.code +
      ' AST findings; ' +
      report.engines.code.filesScanned +
      ' files; ' +
      report.diagnostics.length +
      ' diagnostics',
  );
}
const directory = fileURLToPath(new URL('../../../reports/', import.meta.url));
await mkdir(directory, { recursive: true });
await writeFile(
  directory + 'ast-benchmarks.json',
  JSON.stringify(results, null, 2),
);
