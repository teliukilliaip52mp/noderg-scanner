import { readFile, writeFile } from 'node:fs/promises';
const root = 'reports/secbench-pilot';
const data = JSON.parse(await readFile(root + '/results.json', 'utf8'));
for (const row of data.results) {
  if (row.error) continue;
  const stem = row.package.replace(/[^a-z0-9.-]/gi, '_') + '-' + row.version;
  const raw = JSON.parse(
    await readFile(root + '/raw/' + stem + '.json', 'utf8'),
  );
  const ids = new Set([
    raw.metadata.id,
    ...(JSON.stringify(raw.metadata.links).match(/GHSA-[a-z0-9-]+/gi) ?? []),
  ]);
  for (const v of raw.osv.vulns ?? []) {
    const aliases = [v.id, ...(v.aliases ?? [])];
    if (aliases.some((id) => ids.has(id)))
      for (const id of aliases) ids.add(id);
  }
  const target = (value) =>
    typeof value === 'string' &&
    [...ids].some((id) => value === id || value.endsWith('/' + id));
  row.nodeRG = raw.sca.findings.some(
    (f) => target(f.advisoryId) || target(f.url),
  );
  row.npmAudit = raw.npmAudit
    ? (raw.npmAudit.advisories[row.package] ?? []).some(
        (f) => target(String(f.id)) || target(f.url),
      )
    : null;
  row.osv = (raw.osv.vulns ?? []).some((v) =>
    [v.id, ...(v.aliases ?? [])].some(target),
  );
}
const metrics = {};
for (const name of ['nodeRG', 'npmAudit', 'osv']) {
  const valid = data.results.filter((r) => !r.error && r[name] !== null);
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
await writeFile(root + '/results.json', JSON.stringify(data, null, 2));
await writeFile(
  root + '/metrics.json',
  JSON.stringify(
    {
      scope:
        'Target-advisory classification per exact package version on a pilot of 9 independently selected CVEs. Other advisory IDs and unannotated source alerts are not false positives. npm audit and OSV query are native advisory paths, not an invocation of the OSV-Scanner CLI.',
      metrics,
    },
    null,
    2,
  ),
);
console.log(JSON.stringify(metrics, null, 2));
