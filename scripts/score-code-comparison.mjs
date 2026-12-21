import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
const base = 'reports/code-comparison/';
const read = async (file) => JSON.parse(await readFile(file, 'utf8'));
for (const [name, accepted] of [
  ['semgrep-community', [0, 1]],
  ['semgrep-noderg', [0, 1]],
  ['codeql-create', [0]],
  ['codeql', [0]],
  ['snyk', [0, 1]],
]) {
  const receipt = await read(base + name + '-run.json');
  if (!accepted.includes(receipt.exitCode))
    throw Error(
      name +
        ' did not finish successfully; do not score an error as a clean scan',
    );
}
const labels = await read('benchmarks/secbench-code/labels.json');
const manifest = await read('benchmarks/secbench-code/manifest.json');
const normalize = (p) =>
  decodeURIComponent(p)
    .split(String.fromCharCode(92))
    .join('/')
    .replace(/^file:\/\//, '');
const root = normalize(manifest.source) + '/';
const path = (p) =>
  normalize(p)
    .replace(root, '')
    .replace(/^\/([A-Z]:)/, '$1');
const cwes = (value) =>
  [...String(value ?? '').matchAll(/(?:CWE[-/]|cwe-)(\d+)/gi)].map((m) =>
    Number(m[1]),
  );
const engines = {};
const core = await read(base + 'raw/noderg-core.json');
const standaloneEslint = await read(base + 'raw/eslint-standalone.json');
for (const target of labels.targets)
  for (const variant of ['vulnerable', 'fixed']) {
    const file = target.package + '/' + variant + '/' + target.file;
    const source = await readFile(resolve(manifest.source, file), 'utf8');
    if (!(
      target[variant][0] > 0 &&
      target[variant][1] >= target[variant][0] &&
      target[variant][1] <= source.split(/\r?\n/).length
    ))
      throw Error('Invalid target region: ' + file);
  }
for (const [name, engine] of [
  ['NodeRG AST', 'ast'],
  ['ESLint Security', 'eslint-security'],
])
  engines[name] = core.findings
    .filter((f) => (f.engine ?? 'ast') === engine)
    .map((f) => ({
      file: path(f.file),
      line: f.line,
      endLine: f.endLine ?? f.line,
      cwes: cwes(f.cwe),
      rule: f.ruleId,
    }));
engines['ESLint Security'] = standaloneEslint.findings.map((f) => ({
  file: path(f.file),
  line: f.line,
  endLine: f.endLine ?? f.line,
  cwes: cwes(f.cwe),
  rule: f.ruleId,
}));
for (const [name, file] of [
  ['Semgrep CE community', 'semgrep-community.stdout'],
  ['NodeRG Semgrep rules', 'semgrep-noderg.stdout'],
]) {
  const data = await read(base + 'raw/' + file);
  engines[name] = data.results.map((f) => ({
    file: path(f.path),
    line: f.start.line,
    endLine: f.end.line,
    cwes: cwes(f.extra.metadata.cwe),
    rule: f.check_id,
  }));
}
for (const [name, file] of [
  ['CodeQL security-extended', 'codeql.sarif'],
  ['Snyk Code', 'snyk.sarif'],
]) {
  try {
    const data = await read(base + 'raw/' + file);
    engines[name] = [];
    for (const run of data.runs) {
      const rules = new Map(
        (run.tool.driver.rules ?? []).map((r) => [r.id, r]),
      );
      for (const result of run.results ?? []) {
        const rule = rules.get(result.ruleId);
        const cw = cwes([
          ...(rule?.properties?.tags ?? []),
          ...(rule?.properties?.cwe ?? []),
          ...(result.properties?.tags ?? []),
          ...(result.properties?.cwe ?? []),
        ]);
        for (const loc of result.locations ?? []) {
          const physical = loc.physicalLocation;
          if (physical?.artifactLocation?.uri)
            engines[name].push({
              file: path(physical.artifactLocation.uri),
              line: physical.region?.startLine ?? 1,
              endLine:
                physical.region?.endLine ?? physical.region?.startLine ?? 1,
              cwes: cw,
              rule: result.ruleId,
            });
        }
      }
    }
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
}
engines['NodeRG core (AST + ESLint)'] = core.findings.map((f) => ({
  file: path(f.file),
  line: f.line,
  endLine: f.endLine ?? f.line,
  cwes: cwes(f.cwe),
  rule: f.ruleId,
}));
const external = [
  'NodeRG Semgrep rules',
  'CodeQL security-extended',
  'Snyk Code',
].filter((n) => engines[n]);
for (const name of ['local', 'integrated']) {
  const report = await read(base + 'raw/noderg-' + name + '.json');
  engines['NodeRG ' + name] = report.findings.map((f) => ({
    file: path(f.file),
    line: f.line,
    endLine: f.endLine ?? f.line,
    cwes: cwes([f.cwe, ...(f.cwes ?? [])]),
    rule: f.ruleId,
  }));
}
const rows = [];
for (const target of labels.targets)
  for (const variant of ['vulnerable', 'fixed']) {
    const region = target[variant],
      file = target.package + '/' + variant + '/' + target.file;
    const row = {
      id: target.id,
      package: target.package,
      variant,
      file,
      region,
      expected: variant === 'vulnerable',
      predictions: {},
      evidence: {},
    };
    for (const [name, findings] of Object.entries(engines)) {
      if (
        name === 'ESLint Security' &&
        core.diagnostics.some(
          (d) => d.code === 'ESLINT_ERROR' && d.file === file,
        )
      ) {
        row.predictions[name] = null;
        row.evidence[name] = [];
        continue;
      }
      const hits = findings.filter(
        (f) =>
          f.file === file &&
          f.line <= region[1] &&
          f.endLine >= region[0] &&
          f.cwes.some((c) => target.cwes.includes(c)),
      );
      row.predictions[name] = !!hits.length;
      row.evidence[name] = hits;
    }
    rows.push(row);
  }
const metrics = {};
for (const name of Object.keys(engines)) {
  const valid = rows.filter((r) => r.predictions[name] !== null);
  const TP = valid.filter((r) => r.expected && r.predictions[name]).length;
  const FP = valid.filter((r) => !r.expected && r.predictions[name]).length;
  const FN = valid.filter((r) => r.expected && !r.predictions[name]).length;
  const TN = valid.filter((r) => !r.expected && !r.predictions[name]).length;
  metrics[name] = {
    TP,
    FP,
    FN,
    TN,
    evaluatedLabels: valid.length,
    excludedLabels: rows.length - valid.length,
    precision: TP + FP ? TP / (TP + FP) : null,
    recall: TP / (TP + FN),
    f1: 2 * TP + FP + FN ? (2 * TP) / (2 * TP + FP + FN) : null,
    totalAlerts: engines[name].length,
  };
}
const full = metrics['NodeRG integrated'],
  baseline = metrics['Semgrep CE community'];
await writeFile(
  base + 'metrics.json',
  JSON.stringify(
    {
      measuredAt: new Date().toISOString(),
      scope: labels,
      integratedEngines: ['NodeRG AST', 'ESLint Security', ...external],
      improvement: {
        baseline: 'Semgrep CE community',
        metric: 'target-level F1',
        relativePercent: (full.f1 / baseline.f1 - 1) * 100,
        percentagePoints: (full.f1 - baseline.f1) * 100,
      },
      metrics,
      rows,
    },
    null,
    2,
  ),
);
console.log(JSON.stringify(metrics, null, 2));
console.log(
  rows
    .map(
      (r) =>
        r.package +
        '/' +
        r.variant +
        ': ' +
        Object.entries(r.predictions)
          .filter(([, v]) => v)
          .map(([k]) => k)
          .join(', '),
    )
    .join('\n'),
);
